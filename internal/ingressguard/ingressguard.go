// Package ingressguard is the default-deny edge in front of the Restate
// ingress (R3 Task 16h).
//
// Why it exists: on Restate 1.8.1 the ingress's /restate/awakeables/{id}/
// resolve and /reject address signals by index, and index 1 is every
// invocation's built-in cancel signal, so a caller who knows an invocation id
// can cancel that invocation (pinned by internal/sandbox/session
// TestKnownPlatformBehaviourAwakeableIndex1Cancels). No handler code can
// defend against that, and Restate's own guidance is a gateway in front of
// the ingress.
//
// Invariants:
//   - Default deny. The guard forwards only POST to the exact paths
//     "/<Service>/<Handler>" and "/<Service>/<Handler>/send" of the routes it
//     is built with (the signed public gates, restatereg.GuardRoutes), with no
//     query and no escaped characters. Every /restate/* route (awakeables,
//     signals, invocation, attach, output) and every other method or path is
//     a 403, and the upstream is never contacted.
//   - Only Content-Type, X-Internal-Caller and Idempotency-Key reach
//     Restate; every other inbound header is dropped. Only Content-Type comes
//     back.
//   - A body over MaxBodyBytes (the ingress's own 16 MiB limit) is a 413
//     before the upstream is contacted.
//   - No log line names a path, a header value or a body: a path can carry
//     an awakeable id, which embeds an invocation id.
package ingressguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/laenenai/agent-runtime/internal/callerauth"
)

// MaxBodyBytes is the largest request body the guard forwards: the Restate
// ingress's configured request-size-limit (docs/runbooks/restate.md).
const MaxBodyBytes = 16 << 20

// UpstreamTimeout bounds one forwarded call; it matches the ingress clients'
// own request timeout (restatex), so a call the client still waits for is
// never cut short by the guard.
const UpstreamTimeout = 2 * time.Minute

// ErrInvalidConfig is returned by New for a configuration it refuses.
var ErrInvalidConfig = errors.New("ingressguard: invalid configuration")

// forwardedHeaders are the only inbound headers that reach Restate, in their
// canonical form.
var forwardedHeaders = []string{"Content-Type", callerauth.Header, "Idempotency-Key"}

// Refusal is the reason a request was refused, as logged.
type Refusal string

// The refusal reasons.
const (
	RefusedMethod Refusal = "method"
	RefusedPath   Refusal = "path"
	RefusedHeader Refusal = "header"
	RefusedBody   Refusal = "body"
	RefusedSize   Refusal = "body_too_large"
)

// Config configures a Guard.
type Config struct {
	// Upstream is the Restate ingress base URL: absolute http(s), no
	// userinfo, path, query or fragment.
	Upstream string
	// Routes are the "Service/Handler" pairs the guard forwards. Required:
	// a guard that forwards nothing is a misconfiguration, not a policy.
	Routes []string
	// Client calls the upstream; nil is a client with UpstreamTimeout, its
	// own transport that ignores HTTP(S)_PROXY, sends no compression or
	// user-agent header, and never follows a redirect.
	Client *http.Client
	// Logger receives the fixed refusal and upstream-failure lines; nil is
	// slog.Default().
	Logger *slog.Logger
}

// Guard is the ingress guard's HTTP handler.
type Guard struct {
	upstream string
	paths    map[string]bool
	client   *http.Client
	log      *slog.Logger
}

// New validates cfg and returns a Guard.
func New(cfg Config) (*Guard, error) {
	u, err := url.Parse(cfg.Upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.User != nil {
		return nil, fmt.Errorf("%w: the upstream must be an absolute http(s) URL with no userinfo, path, query or fragment", ErrInvalidConfig)
	}
	if len(cfg.Routes) == 0 {
		return nil, fmt.Errorf("%w: no routes", ErrInvalidConfig)
	}
	paths := make(map[string]bool, 2*len(cfg.Routes))
	for _, r := range cfg.Routes {
		svc, h, ok := strings.Cut(r, "/")
		if !ok || !callerauth.ValidAudience(r) || svc == "restate" || url.PathEscape(svc) != svc || url.PathEscape(h) != h {
			return nil, fmt.Errorf("%w: route %q is not Service/Handler", ErrInvalidConfig, r)
		}
		paths["/"+r] = true
		paths["/"+r+"/send"] = true
	}
	client := cfg.Client
	if client == nil {
		client = newHTTPClient()
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Guard{
		upstream: strings.TrimSuffix(u.Scheme+"://"+u.Host, "/"),
		paths:    paths,
		client:   client,
		log:      logger,
	}, nil
}

// newHTTPClient is the upstream client: its own transport that never uses
// a proxy from the environment, adds no Accept-Encoding, and a client that
// never follows a redirect.
func newHTTPClient() *http.Client {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = nil
	tr.DisableCompression = true
	return &http.Client{
		Timeout:       UpstreamTimeout,
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Paths returns every path the guard forwards, sorted.
func (g *Guard) Paths() []string {
	out := make([]string, 0, len(g.paths))
	for p := range g.paths {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// ServeHTTP forwards an allowed POST and refuses everything else.
func (g *Guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		g.refuse(w, r, RefusedMethod, http.StatusForbidden)
		return
	}
	// The path is compared exactly, unescaped and unescaped-equal: an
	// escaped form (RawPath set), a query or a fragment is refused, so no
	// encoding of a /restate/ route can match an allowed one.
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || !g.paths[r.URL.Path] {
		g.refuse(w, r, RefusedPath, http.StatusForbidden)
		return
	}
	path := r.URL.Path
	headers := http.Header{}
	for _, name := range forwardedHeaders {
		vs := r.Header.Values(name)
		if len(vs) > 1 {
			g.refuse(w, r, RefusedHeader, http.StatusForbidden)
			return
		}
		if len(vs) == 1 {
			headers.Set(name, vs[0])
		}
	}
	if r.ContentLength > MaxBodyBytes {
		g.refuse(w, r, RefusedSize, http.StatusRequestEntityTooLarge)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			g.refuse(w, r, RefusedSize, http.StatusRequestEntityTooLarge)
			return
		}
		g.refuse(w, r, RefusedBody, http.StatusBadRequest)
		return
	}
	g.forward(r.Context(), w, path, headers, body)
}

// forward sends the request upstream and copies the status, Content-Type and
// body back.
func (g *Guard) forward(ctx context.Context, w http.ResponseWriter, path string, headers http.Header, body []byte) {
	ctx, cancel := context.WithTimeout(ctx, UpstreamTimeout)
	defer cancel()
	// The URL is the operator's upstream and a path from the fixed route
	// set, never the client's request target.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.upstream+path, bytes.NewReader(body)) //nolint:gosec // G704: see above
	if err != nil {
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	req.Header = headers
	// An explicitly empty User-Agent sends none.
	req.Header.Set("User-Agent", "")
	res, err := g.client.Do(req) //nolint:gosec // G704: the operator's upstream and a fixed route path
	if err != nil {
		// The error names the upstream URL and the path; log neither.
		g.log.WarnContext(ctx, "restate ingress guard: upstream unreachable")
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer func() { _ = res.Body.Close() }()
	if ct := res.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(res.Body, MaxBodyBytes))
}

func (g *Guard) refuse(w http.ResponseWriter, r *http.Request, reason Refusal, status int) {
	g.log.WarnContext(r.Context(), "restate ingress guard: refused", "reason", string(reason))
	http.Error(w, http.StatusText(status), status)
}
