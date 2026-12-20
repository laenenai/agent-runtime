package restateadmin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// Proxy bounds.
const (
	// maxRequestBytes bounds a client's request body; the only valid body is
	// {"query_id": "<id>"}.
	maxRequestBytes = 1 << 10
	// maxResponseBytes bounds the admin API's answer passed back.
	maxResponseBytes = 4 << 20
	// upstreamTimeout bounds one admin API call.
	upstreamTimeout = 15 * time.Second
	// upstreamSlotWait bounds a request's wait for the one upstream slot.
	//
	// Rule: upstreamSlotWait + upstreamTimeout < ServerWriteTimeout, so a
	// request that waits for the slot and then for the admin API can still
	// write its answer before the server's write deadline
	// (TestUpstreamWaitFitsWriteTimeout).
	upstreamSlotWait = 5 * time.Second
	// ServerWriteTimeout is the proxy server's write timeout
	// (restatequeryproxy uses it); see the rule above.
	ServerWriteTimeout = 30 * time.Second
	// CacheTTL is how long a good admin answer is reused: requests inside it
	// never reach the admin API.
	CacheTTL = 30 * time.Second
)

// ProxyConfig configures a Proxy.
type ProxyConfig struct {
	// AdminURL is the Restate admin API's base URL, with no userinfo. Only
	// the proxy holds it; it is never logged.
	AdminURL string
	// AdminToken, when set, is sent to the admin API as a bearer token. It
	// is never logged.
	AdminToken string
	// ClientToken is the bearer token every client (the exporter) must
	// present. Required; compared in constant time; never logged.
	ClientToken string
	// AllowedHosts are the Host header values the proxy answers: its bound
	// address. Any other Host is refused (a DNS-rebinding guard). Required.
	AllowedHosts []string
	// Client calls the admin API; nil is a client with upstreamTimeout, its
	// own transport that ignores HTTP(S)_PROXY, and no redirects.
	Client *http.Client
	// Logger receives the fixed refusal and upstream-failure lines; nil is
	// slog.Default().
	Logger *slog.Logger
	// Refused counts refusals; nil is the counter on the global meter
	// provider.
	Refused *telemetry.QueryProxyRefusedCounter
	// Now is the cache's clock; nil is time.Now.
	Now func() time.Time
}

// cached is one good admin answer and when it stops being reused.
type cached struct {
	answer  []byte
	expires time.Time
}

// Proxy forwards the allow-listed admin queries and refuses everything else.
type Proxy struct {
	query      string
	adminToken string
	// clientTokenHash is SHA-256("Bearer " + client token); the token itself
	// is not kept.
	clientTokenHash [sha256.Size]byte
	hosts           map[string]bool
	client          *http.Client
	log             *slog.Logger
	refused         telemetry.QueryProxyRefusedCounter
	now             func() time.Time

	// flight collapses concurrent requests for one query into one admin
	// call; upstream caps admin calls in flight at one across all queries.
	flight   singleflight.Group
	upstream chan struct{}

	mu    sync.Mutex
	cache map[string]cached
}

// NewProxy validates cfg and returns a Proxy.
func NewProxy(cfg ProxyConfig) (*Proxy, error) {
	base, err := baseURL("the Restate admin URL", cfg.AdminURL)
	if err != nil {
		return nil, err
	}
	if cfg.ClientToken == "" {
		return nil, fmt.Errorf("%w: the client token is required", ErrInvalidConfig)
	}
	if len(cfg.AllowedHosts) == 0 {
		return nil, fmt.Errorf("%w: the allowed Host values are required", ErrInvalidConfig)
	}
	hosts := make(map[string]bool, len(cfg.AllowedHosts))
	for _, h := range cfg.AllowedHosts {
		hosts[strings.ToLower(h)] = true
	}
	client := cfg.Client
	if client == nil {
		client = newHTTPClient(upstreamTimeout, nil)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	refused := telemetry.NewQueryProxyRefusedCounter(nil)
	if cfg.Refused != nil {
		refused = *cfg.Refused
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Proxy{
		query:           joinQuery(base),
		adminToken:      cfg.AdminToken,
		clientTokenHash: sha256.Sum256([]byte("Bearer " + cfg.ClientToken)),
		hosts:           hosts,
		client:          client,
		log:             logger,
		refused:         refused,
		now:             now,
		upstream:        make(chan struct{}, 1),
		cache:           make(map[string]cached),
	}, nil
}

// newHTTPClient is a client with its own transport that never uses a proxy
// from the environment (HTTP_PROXY, HTTPS_PROXY), so a bearer token never
// goes through one, and never follows a redirect.
func newHTTPClient(timeout time.Duration, tlsCfg *tls.Config) *http.Client {
	base, ok := http.DefaultTransport.(*http.Transport)
	var tr *http.Transport
	if ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = nil
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// constantTimeCompare is subtle.ConstantTimeCompare; a test spies on it.
var constantTimeCompare = subtle.ConstantTimeCompare

// tokenMatches reports whether auth is "Bearer <client token>". It compares
// SHA-256 digests in constant time: both inputs are always 32 bytes, so
// neither the comparison's time nor its early exit on a length mismatch
// tells a caller anything about the token's length.
func (p *Proxy) tokenMatches(auth string) bool {
	got := sha256.Sum256([]byte(auth))
	return constantTimeCompare(got[:], p.clientTokenHash[:]) == 1
}

// queryRequest is the only body the proxy accepts.
type queryRequest struct {
	QueryID string `json:"query_id"`
}

// ServeHTTP forwards POST /query {"query_id": <allowed id>} from a client
// with the token, on the bound Host, as JSON, and refuses anything else with
// 403.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.hosts[strings.ToLower(r.Host)] {
		p.refuse(w, r, telemetry.QueryProxyRefusedHost)
		return
	}
	if !p.tokenMatches(r.Header.Get("Authorization")) {
		p.refuse(w, r, telemetry.QueryProxyRefusedAuth)
		return
	}
	if r.Method != http.MethodPost {
		p.refuse(w, r, telemetry.QueryProxyRefusedMethod)
		return
	}
	if r.URL.Path != "/query" || r.URL.RawQuery != "" || r.URL.RawPath != "" {
		p.refuse(w, r, telemetry.QueryProxyRefusedPath)
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		p.refuse(w, r, telemetry.QueryProxyRefusedContentType)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	if err != nil || len(body) > maxRequestBytes {
		p.refuse(w, r, telemetry.QueryProxyRefusedBody)
		return
	}
	var req queryRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		p.refuse(w, r, telemetry.QueryProxyRefusedBody)
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		p.refuse(w, r, telemetry.QueryProxyRefusedBody)
		return
	}
	sql, ok := allowedQueries[req.QueryID]
	if !ok {
		p.refuse(w, r, telemetry.QueryProxyRefusedQueryID)
		return
	}
	answer, err := p.answer(r.Context(), req.QueryID, sql)
	if err != nil {
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(answer)
}

func (p *Proxy) refuse(w http.ResponseWriter, r *http.Request, reason telemetry.QueryProxyRefusal) {
	p.refused.Add(r.Context(), reason)
	p.log.WarnContext(r.Context(), "restate query proxy: refused", "reason", string(reason))
	http.Error(w, "forbidden", http.StatusForbidden)
}

// answer returns the cached answer for id while it is fresh, and otherwise
// makes one admin call that every concurrent request for id shares. Only a
// good answer is cached.
func (p *Proxy) answer(ctx context.Context, id, sql string) ([]byte, error) {
	if a, ok := p.cached(id); ok {
		return a, nil
	}
	v, err, _ := p.flight.Do(id, func() (any, error) {
		if a, ok := p.cached(id); ok {
			return a, nil
		}
		// The shared call must not die with the first caller's request.
		callCtx := context.WithoutCancel(ctx)
		select {
		case p.upstream <- struct{}{}:
		case <-time.After(upstreamSlotWait):
			return nil, errors.New("admin API busy")
		}
		defer func() { <-p.upstream }()
		a, status, err := p.forward(callCtx, sql)
		if err != nil {
			// The error may name the admin address; log only the status.
			p.log.WarnContext(ctx, "restate query proxy: upstream failed", "http.response.status_code", status)
			return nil, err
		}
		p.mu.Lock()
		p.cache[id] = cached{answer: a, expires: p.now().Add(CacheTTL)}
		p.mu.Unlock()
		return a, nil
	})
	if err != nil {
		return nil, err
	}
	a, ok := v.([]byte)
	if !ok {
		return nil, errors.New("admin answer has an unexpected type")
	}
	return a, nil
}

func (p *Proxy) cached(id string) ([]byte, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.cache[id]
	if !ok || !p.now().Before(c.expires) {
		return nil, false
	}
	return c.answer, true
}

// forward sends sql to the admin API's POST /query and returns a 200 answer.
func (p *Proxy) forward(ctx context.Context, sql string) ([]byte, int, error) {
	payload, err := json.Marshal(struct {
		Query string `json:"query"`
	}{Query: sql})
	if err != nil {
		return nil, 0, fmt.Errorf("encode: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, upstreamTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.query, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	// Restate answers Arrow unless JSON is asked for.
	req.Header.Set("Accept", "application/json")
	if p.adminToken != "" {
		req.Header.Set("Authorization", "Bearer "+p.adminToken)
	}
	res, err := p.client.Do(req)
	if err != nil {
		return nil, 0, errors.New("admin API unreachable")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, res.StatusCode, errors.New("admin API refused the query")
	}
	answer, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return nil, res.StatusCode, errors.New("admin API answer unreadable")
	}
	if len(answer) > maxResponseBytes {
		return nil, res.StatusCode, errors.New("admin API answer too large")
	}
	return answer, res.StatusCode, nil
}
