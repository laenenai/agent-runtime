// Package inputfetch fetches the input files a caller names by presigned GET
// URL and seals them into the thread's temporary workspace.
//
// The URL is a bearer credential. It is used once, in memory, and never
// appears in an error, a log line, an event or a journal entry: every error
// leaving this package is an *Error carrying only the file's name and a Kind.
// The underlying cause is dropped rather than wrapped, because net/http's
// *url.Error embeds the whole URL.
//
// A file is read in one pass — optional age decryption, then the byte limit,
// SHA-256 and a count — into natsx.SealedStore.Put. The plaintext never reaches
// a temporary file. A request that fails part-way deletes every object it
// already stored, so a refused intake leaves nothing staged.
package inputfetch

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/netguard"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	defaultMaxFiles      = 20
	defaultMaxBytes      = int64(100 << 20)
	defaultMaxTotalBytes = int64(500 << 20)
	defaultTimeout       = 2 * time.Minute

	// maxNameBytes matches the API gateway's cap on a file's base name.
	maxNameBytes = 255

	// cleanupTimeout bounds the deletes a failed intake performs. They run on
	// a context detached from the caller's cancellation so a timed-out request
	// still cleans up after itself.
	cleanupTimeout = 10 * time.Second
)

// Config is the input intake policy. New applies the documented defaults to
// the zero values.
type Config struct {
	AllowedHosts []string // INPUT_URL_HOSTS, exact host names
	// AllowPrivate is INPUT_ALLOW_PRIVATE, the development escape hatch.
	// False (the default) requires https and refuses loopback, link-local,
	// unspecified and multicast answers, while allowing private RFC1918/ULA
	// storage reachable over https. True permits any address and plain http.
	AllowPrivate  bool
	MaxFiles      int                 // default 20
	MaxBytes      int64               // per file, default 100 MiB
	MaxTotalBytes int64               // per request, default 500 MiB
	Timeout       time.Duration       // per file, default 2m
	Identity      *age.X25519Identity // optional: decrypts inputs encrypted to the runtime
}

// File is one requested input: a workspace name, a presigned GET URL and an
// optional hex SHA-256 of the plaintext.
type File struct{ Name, URL, SHA256 string }

// Stored is one input that landed in sealed storage. SHA256 is the hex digest
// of the plaintext, so an age-encrypted input reports the digest of what the
// sandbox will see.
type Stored struct {
	Name, ObjectKey, SHA256 string
	Size                    int64
}

// Fetcher validates and fetches inputs under one policy. It is safe for
// concurrent use; its HTTP client creates a fresh connection per request and
// follows no redirects.
type Fetcher struct {
	cfg    Config
	client *http.Client
}

// New returns a Fetcher with the documented defaults applied. An empty
// AllowedHosts refuses every input URL, which is the fail-closed default.
func New(cfg Config) *Fetcher {
	if cfg.MaxFiles <= 0 {
		cfg.MaxFiles = defaultMaxFiles
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = defaultMaxBytes
	}
	if cfg.MaxTotalBytes <= 0 {
		cfg.MaxTotalBytes = defaultMaxTotalBytes
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}

	allow := netguard.NotLocal
	if cfg.AllowPrivate {
		allow = func(netip.Addr) bool { return true }
	}
	client := netguard.ClientWithPolicy(cfg.Timeout, allow)
	// A redirect is a refusal, not a second request: following one would let
	// an allowed host become a proxy for another destination.
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &Fetcher{cfg: cfg, client: client}
}

// ConfigFromEnv reads the INPUT_* variables. A malformed value is an error, not
// a silent fallback: a limit the operator did not intend is a surprise later.
// INPUT_URL_HOSTS is comma-separated; an empty value refuses every input URL.
func ConfigFromEnv() (Config, error) {
	var cfg Config
	if raw := strings.TrimSpace(os.Getenv("INPUT_URL_HOSTS")); raw != "" {
		for _, host := range strings.Split(raw, ",") {
			if host = strings.TrimSpace(host); host != "" {
				cfg.AllowedHosts = append(cfg.AllowedHosts, host)
			}
		}
	}

	if raw := strings.TrimSpace(os.Getenv("INPUT_ALLOW_PRIVATE")); raw != "" {
		allow, err := strconv.ParseBool(raw)
		if err != nil {
			return Config{}, errors.New("inputfetch: INPUT_ALLOW_PRIVATE must be true or false")
		}
		cfg.AllowPrivate = allow
	}
	if cfg.AllowPrivate {
		slog.Warn("inputfetch: INPUT_ALLOW_PRIVATE is enabled; it also lifts the metadata-address block",
			"address_policy", "allow_all")
	}

	var err error
	if cfg.MaxFiles, err = envInt("INPUT_MAX_FILES", defaultMaxFiles); err != nil {
		return Config{}, err
	}
	if cfg.MaxBytes, err = envBytes("INPUT_MAX_BYTES", defaultMaxBytes); err != nil {
		return Config{}, err
	}
	if cfg.MaxTotalBytes, err = envBytes("INPUT_MAX_TOTAL_BYTES", defaultMaxTotalBytes); err != nil {
		return Config{}, err
	}
	if cfg.Timeout, err = envDuration("INPUT_FETCH_TIMEOUT", defaultTimeout); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func envInt(name string, def int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("inputfetch: %s must be a positive integer", name)
	}
	return n, nil
}

func envBytes(name string, def int64) (int64, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("inputfetch: %s must be a positive number of bytes", name)
	}
	return n, nil
}

func envDuration(name string, def time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("inputfetch: %s must be a positive duration", name)
	}
	return d, nil
}

// Validate checks every file without touching the network: count, name, hash,
// URL shape, scheme, userinfo and host allowlist. Fetch calls it before the
// first request, so a malformed list costs no download.
func (f *Fetcher) Validate(files []File) error {
	if len(files) > f.cfg.MaxFiles {
		file := ""
		if f.cfg.MaxFiles >= 0 && f.cfg.MaxFiles < len(files) {
			file = files[f.cfg.MaxFiles].Name
		}
		return &Error{File: file, Kind: KindInvalid, detail: "too many files"}
	}

	allowed := make(map[string]struct{}, len(f.cfg.AllowedHosts))
	for _, host := range f.cfg.AllowedHosts {
		allowed[normalizeHost(host)] = struct{}{}
	}

	seen := make(map[string]struct{}, len(files))
	for _, file := range files {
		if !validName(file.Name) {
			return &Error{File: file.Name, Kind: KindInvalid, detail: "invalid file name"}
		}
		if _, dup := seen[file.Name]; dup {
			return &Error{File: file.Name, Kind: KindInvalid, detail: "duplicate file name"}
		}
		seen[file.Name] = struct{}{}

		if !validSHA256(file.SHA256) {
			return &Error{File: file.Name, Kind: KindInvalid, detail: "invalid sha256"}
		}

		parsed, err := parseInputURL(file.URL, f.cfg.AllowPrivate)
		if err != nil {
			return &Error{File: file.Name, Kind: KindInvalid, detail: err.Error()}
		}
		if _, ok := allowed[normalizeHost(parsed.Hostname())]; !ok {
			return &Error{File: file.Name, Kind: KindHostNotAllowed}
		}
	}
	return nil
}

// Fetch validates files, downloads them one at a time and stores each under
// prefix + <random> + "/" + name. On any failure it deletes every object this
// call stored and returns an *Error; nothing is left staged.
func (f *Fetcher) Fetch(ctx context.Context, store *natsx.SealedStore, tenantKey tenancy.Key, thread, prefix string, files []File) ([]Stored, error) {
	return f.FetchForApp(ctx, telemetry.AppName{}, store, tenantKey, thread, prefix, files)
}

// FetchForApp is Fetch with the verified app's label for the input fetch
// metric. The label is recorded per successfully fetched file.
func (f *Fetcher) FetchForApp(ctx context.Context, app telemetry.AppName, store *natsx.SealedStore, tenantKey tenancy.Key, thread, prefix string, files []File) ([]Stored, error) {
	if err := f.Validate(files); err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, nil
	}

	stored := make([]Stored, 0, len(files))
	keys := make([]string, 0, len(files))
	var total int64
	for _, file := range files {
		one, err := f.fetchOne(ctx, app, store, tenantKey, thread, prefix, file, total)
		if err != nil {
			f.cleanup(ctx, store, tenantKey, thread, keys)
			return nil, err
		}
		stored = append(stored, one)
		keys = append(keys, one.ObjectKey)
		total += one.Size
	}
	return stored, nil
}

// fetchOne runs one download and returns only after the object is sealed, its
// hash checked and its size inside both budgets.
func (f *Fetcher) fetchOne(
	ctx context.Context,
	app telemetry.AppName,
	store *natsx.SealedStore,
	tenantKey tenancy.Key,
	thread, prefix string,
	file File,
	total int64,
) (Stored, error) {
	limit := f.cfg.MaxBytes
	if remaining := f.cfg.MaxTotalBytes - total; remaining < limit {
		limit = remaining
	}
	if limit < 0 {
		limit = 0
	}

	fileCtx, cancel := context.WithTimeout(ctx, f.cfg.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(fileCtx, http.MethodGet, file.URL, nil)
	if err != nil {
		return Stored{}, &Error{File: file.Name, Kind: KindInvalid, detail: "invalid url"}
	}
	res, err := f.do(req)
	if err != nil {
		return Stored{}, &Error{File: file.Name, Kind: KindUnavailable}
	}
	defer func() { _ = res.Body.Close() }()

	switch {
	case res.StatusCode >= 300 && res.StatusCode < 400:
		return Stored{}, &Error{File: file.Name, Kind: KindRefused}
	case res.StatusCode == http.StatusBadRequest,
		res.StatusCode == http.StatusUnauthorized,
		res.StatusCode == http.StatusForbidden,
		res.StatusCode == http.StatusNotFound:
		return Stored{}, &Error{File: file.Name, Kind: KindRefused}
	case res.StatusCode < 200 || res.StatusCode >= 300:
		return Stored{}, &Error{File: file.Name, Kind: KindUnavailable}
	}
	if res.ContentLength > limit {
		return Stored{}, &Error{File: file.Name, Kind: KindTooLarge, limit: limit}
	}

	plaintext, err := agex.DecryptReader(res.Body, f.cfg.Identity)
	if err != nil {
		return Stored{}, &Error{File: file.Name, Kind: KindUndecryptable}
	}

	hasher := sha256.New()
	var size int64
	body := io.TeeReader(io.LimitReader(plaintext, limit+1), io.MultiWriter(hasher, &countingWriter{size: &size}))

	key, err := objectKey(prefix, file.Name)
	if err != nil {
		return Stored{}, &Error{File: file.Name, Kind: KindUnavailable}
	}
	_, putErr := store.Put(fileCtx, tenantKey, thread, key, body)
	if size > limit {
		f.delete(ctx, store, tenantKey, thread, key)
		return Stored{}, &Error{File: file.Name, Kind: KindTooLarge, limit: limit}
	}
	if putErr != nil {
		f.delete(ctx, store, tenantKey, thread, key)
		return Stored{}, &Error{File: file.Name, Kind: KindUnavailable}
	}

	digest := hex.EncodeToString(hasher.Sum(nil))
	if file.SHA256 != "" && !strings.EqualFold(file.SHA256, digest) {
		f.delete(ctx, store, tenantKey, thread, key)
		return Stored{}, &Error{File: file.Name, Kind: KindHashMismatch}
	}
	telemetry.Metrics().InputFetchBytes.Record(ctx, app, size)
	return Stored{Name: file.Name, ObjectKey: key, SHA256: digest, Size: size}, nil
}

// do runs one request through the guarded transport wrapped for telemetry. The
// wrap happens per call so a test that swaps the client's transport (to trust
// an ephemeral certificate) is still the transport underneath. The presigned
// URL is a bearer credential: otelhttp adds url.full, path and query, and
// telemetry's export allow-list is what drops them; the span name names the
// intake step, not the URL.
func (f *Fetcher) do(req *http.Request) (*http.Response, error) {
	client := *f.client
	client.Transport = otelhttp.NewTransport(f.client.Transport,
		otelhttp.WithSpanNameFormatter(func(string, *http.Request) string { return "inputfetch.get" }))
	return client.Do(req)
}

// cleanup deletes the objects stored earlier in a request that has failed. It
// is best effort and runs detached from the caller's cancellation.
func (f *Fetcher) cleanup(ctx context.Context, store *natsx.SealedStore, tenantKey tenancy.Key, thread string, keys []string) {
	if len(keys) == 0 {
		return
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	for _, key := range keys {
		_ = store.Delete(cleanupCtx, tenantKey, thread, key)
	}
}

func (f *Fetcher) delete(ctx context.Context, store *natsx.SealedStore, tenantKey tenancy.Key, thread, key string) {
	f.cleanup(ctx, store, tenantKey, thread, []string{key})
}

// countingWriter counts the plaintext bytes the sealed store consumed.
type countingWriter struct {
	size *int64
}

func (w *countingWriter) Write(p []byte) (int, error) {
	*w.size += int64(len(p))
	return len(p), nil
}

// objectKey builds the one key an input is stored under. The random directory
// keeps two requests with the same file name from colliding even before the
// names-unique check at the API.
func objectKey(prefix, name string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errors.New("inputfetch: random object directory")
	}
	return prefix + hex.EncodeToString(b[:]) + "/" + name, nil
}

// parseInputURL is the URL half of Validate. The error text is a fixed phrase;
// it never echoes the URL.
func parseInputURL(raw string, allowPrivate bool) (*urlParts, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("invalid url")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.Opaque != "" {
		return nil, errors.New("invalid url")
	}
	if parsed.User != nil {
		return nil, errors.New("url must not carry userinfo")
	}
	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !allowPrivate {
			return nil, errors.New("url must use https")
		}
	default:
		return nil, errors.New("url must use https")
	}
	if normalizeHost(parsed.Hostname()) == "" {
		return nil, errors.New("invalid url")
	}
	return (*urlParts)(parsed), nil
}

// urlParts is url.URL with only the fields Validate needs, kept behind a named
// type so the package does not hand a URL to anything that might print it.
type urlParts url.URL

func (u *urlParts) Hostname() string { return (*url.URL)(u).Hostname() }

// normalizeHost is the exact host comparison: lowercased, one trailing dot
// removed, no port (url.Hostname already dropped it).
func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// validName accepts one path segment only. Unlike the dev-file path, it does
// not reduce "../x" to "x": an input name that tries to be a path is refused.
func validName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > maxNameBytes {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return false
		}
	}
	return true
}

// validSHA256 accepts the empty string (no check) or 64 hex characters.
func validSHA256(sum string) bool {
	if sum == "" {
		return true
	}
	if len(sum) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(sum)
	return err == nil
}
