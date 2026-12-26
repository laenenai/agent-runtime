// Package modelkeys reads the per-app LiteLLM model keys and the runtime's
// tenancy-tag secret from OpenBao's KV v2 API.
//
// Every secret is fetched with the runtime's own OpenBao identity, cached for
// five minutes and used for at most fifteen minutes after its last successful
// read. Failure is fail-closed: an unreadable secret returns ErrKeyUnavailable
// and a model call is refused rather than falling back to a deployment key or
// sending a call without metadata. Secret values never appear in an error, a
// log line or a span.
package modelkeys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/laenenai/agent-runtime/internal/baoauth"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	// DefaultRefresh is how often a cached secret is re-read (5 minutes).
	DefaultRefresh = 5 * time.Minute
	// DefaultMaxAge is the longest a value is used after its last successful
	// read (15 minutes, MET-3/MET-6).
	DefaultMaxAge = 15 * time.Minute
	// requestTimeout bounds one OpenBao read.
	requestTimeout = 5 * time.Second
	maxResponse    = 1 << 20

	mountModelKeys = "model-keys"
	mountRuntime   = "runtime"
	pathTenancyTag = "telemetry/tenancy-tag"
	fieldKey       = "key"
)

// ErrKeyUnavailable is returned when a required secret could not be read or is
// too old. It carries no secret value and never a URL with credentials.
var ErrKeyUnavailable = errors.New("modelkeys: secret unavailable")

// Config configures a Resolver.
type Config struct {
	Address         string
	Token           string
	TokenSource     baoauth.TokenSource
	HTTPClient      *http.Client
	ModelKeysMount  string
	RuntimeMount    string
	Now             func() time.Time
	RefreshInterval time.Duration
	MaxAge          time.Duration
}

// Resolver reads and caches the model-key and tenancy-tag secrets. It is safe
// for concurrent use.
type Resolver struct {
	address        string
	tokens         baoauth.TokenSource
	client         *http.Client
	modelKeysMount string
	runtimeMount   string
	now            func() time.Time
	refresh        time.Duration
	maxAge         time.Duration

	mu    sync.Mutex
	cache map[string]cachedSecret
}

type cachedSecret struct {
	value   string
	version int
	lastOK  time.Time
	// derived holds the HKDF subkeys of this version, by info string.
	derived map[string][]byte
}

// New builds a resolver. Address must be an http or https URL. TokenSource is
// the runtime's own OpenBao identity; Token remains the static-token shorthand.
func New(cfg Config) (*Resolver, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.Address))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("modelkeys: OpenBao address must be an http or https URL")
	}
	tokens := cfg.TokenSource
	if tokens == nil {
		if strings.TrimSpace(cfg.Token) == "" {
			return nil, errors.New("modelkeys: OpenBao token is required")
		}
		tokens = baoauth.StaticToken(cfg.Token)
	}
	client := cfg.HTTPClient
	if client == nil {
		var err error
		client, err = baoauth.NewHTTPClient(os.Getenv("OPENBAO_CACERT"), requestTimeout)
		if err != nil {
			return nil, fmt.Errorf("modelkeys: OpenBao HTTP client: %w", err)
		}
	}
	modelKeysMount, err := mountOrDefault(cfg.ModelKeysMount, mountModelKeys)
	if err != nil {
		return nil, fmt.Errorf("modelkeys: OPENBAO_MODEL_KEYS_MOUNT: %w", err)
	}
	runtimeMount, err := mountOrDefault(cfg.RuntimeMount, mountRuntime)
	if err != nil {
		return nil, fmt.Errorf("modelkeys: OPENBAO_RUNTIME_MOUNT: %w", err)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	refresh := cfg.RefreshInterval
	if refresh <= 0 {
		refresh = DefaultRefresh
	}
	maxAge := cfg.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}
	return &Resolver{
		address:        strings.TrimRight(u.String(), "/"),
		tokens:         tokens,
		client:         client,
		modelKeysMount: modelKeysMount,
		runtimeMount:   runtimeMount,
		now:            now,
		refresh:        refresh,
		maxAge:         maxAge,
		cache:          make(map[string]cachedSecret),
	}, nil
}

func mountOrDefault(configured, fallback string) (string, error) {
	if strings.TrimSpace(configured) == "" {
		configured = fallback
	}
	return baoauth.EscapeMount(configured)
}

// ModelKey reads the model key named by a litellm_key_ref (model-keys/<name>).
func (r *Resolver) ModelKey(ctx context.Context, ref string) (string, error) {
	name, ok := strings.CutPrefix(ref, mountModelKeys+"/")
	if !ok || name == "" || strings.ContainsAny(name, "/\\.\x00") || name == "." || name == ".." {
		return "", fmt.Errorf("%w: invalid model key reference", ErrKeyUnavailable)
	}
	value, _, err := r.secret(ctx, mountModelKeys+"/"+name, r.modelKeysMount, name)
	if err != nil {
		return "", err
	}
	return value, nil
}

// secret returns a cached secret value and its KV v2 version, refreshing it
// after RefreshInterval and failing closed once it is older than MaxAge without
// a successful read.
func (r *Resolver) secret(ctx context.Context, cacheKey, mount, path string) (string, int, error) {
	now := r.now()
	r.mu.Lock()
	entry, ok := r.cache[cacheKey]
	if ok && now.Sub(entry.lastOK) < r.refresh {
		r.mu.Unlock()
		return entry.value, entry.version, nil
	}
	r.mu.Unlock()

	value, version, err := r.readKV(ctx, mount, path)
	if err == nil {
		r.mu.Lock()
		next := cachedSecret{value: value, version: version, lastOK: now}
		if prev, had := r.cache[cacheKey]; had && prev.version == version && prev.value == value {
			// Same secret version: keep its derived subkeys.
			next.derived = prev.derived
		}
		r.cache[cacheKey] = next
		r.mu.Unlock()
		return value, version, nil
	}
	if ok && now.Sub(entry.lastOK) < r.maxAge {
		return entry.value, entry.version, nil
	}
	return "", 0, fmt.Errorf("%w: %w", ErrKeyUnavailable, err)
}

// readKV reads one KV v2 secret at mount/path. The response's key value is
// never part of an error or log line.
func (r *Resolver) readKV(ctx context.Context, mount, path string) (string, int, error) {
	segments := strings.Split(path, "/")
	for i := range segments {
		segments[i] = url.PathEscape(segments[i])
	}
	endpoint := r.address + "/v1/" + mount + "/data/" + strings.Join(segments, "/")
	reqCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", 0, errors.New("request build failed")
	}
	res, err := baoauth.Do(r.client, req, r.tokens)
	if err != nil {
		// The transport error may carry the URL; keep only a fixed message.
		return "", 0, errors.New("request failed")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(body) > maxResponse {
		return "", 0, errors.New("response read failed")
	}
	var doc struct {
		Data struct {
			Data     map[string]string `json:"data"`
			Metadata struct {
				Version int `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", 0, errors.New("response decode failed")
	}
	value := doc.Data.Data[fieldKey]
	if value == "" || doc.Data.Metadata.Version < 1 {
		return "", 0, errors.New("secret missing")
	}
	return value, doc.Data.Metadata.Version, nil
}

// TenancyTag computes the keyed per-app tenancy tag for one model call:
// tm<v>_ + the first 32 lowercase hex characters of HMAC-SHA256 under the
// runtime's tenancy-tag secret, over the u32 big-endian length-prefixed
// "tenancy-metadata", app name and tenancy key (design §2.2, MET-4).
func (r *Resolver) TenancyTag(ctx context.Context, app telemetry.AppName, tk tenancy.Key) (string, error) {
	if app.IsZero() || tk.IsZero() {
		return "", fmt.Errorf("%w: app and tenancy are required", ErrKeyUnavailable)
	}
	secret, version, err := r.secret(ctx, mountRuntime+"/"+pathTenancyTag, r.runtimeMount, pathTenancyTag)
	if err != nil {
		return "", err
	}
	return tenancyTagWith(secret, version, app.String(), tk.String()), nil
}
