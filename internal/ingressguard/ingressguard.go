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
//   - Default deny. The guard forwards only POST to the exact path
//     "/<Service>/<Handler>" of the routes it is built with (the signed public
//     gates, restatereg.GuardRoutes), with no query and no escaped
//     characters. No /send form (it returns an invocation id and, with an
//     Idempotency-Key, attaches without the gate running), and no /restate/*
//     route (awakeables, signals, invocation, attach, output). Everything
//     else is a 403, and the upstream is never contacted.
//   - Only Content-Type, X-Internal-Caller, a well-formed W3C traceparent
//     and, on a route that declares it, Idempotency-Key reach Restate, and
//     none that the Connection header names (hop-by-hop). Only Content-Type
//     comes back.
//   - A body over MaxBodyBytes (the ingress's own 16 MiB limit) is a 413
//     before the upstream is contacted, and at most MaxInFlight requests are
//     held at once (each may buffer a whole body); one more is a 503.
//   - No log line names a path, a header value or a body: a path can carry
//     an awakeable id, which embeds an invocation id. Refusals are counted
//     (agentruntime.restate.ingress_guard.refused{reason}) and logged at most
//     once per reason per LogEvery.
package ingressguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// MaxBodyBytes is the largest request body the guard forwards: the Restate
// ingress's configured request-size-limit (docs/runbooks/restate.md).
const MaxBodyBytes = 16 << 20

// UpstreamTimeout bounds one forwarded call; it matches the ingress clients'
// own request timeout (restatex), so a call the client still waits for is
// never cut short by the guard.
const UpstreamTimeout = 2 * time.Minute

// DefaultMaxInFlight bounds the requests the guard holds at once, so buffered
// bodies stay under DefaultMaxInFlight x MaxBodyBytes (512 MiB).
const DefaultMaxInFlight = 32

// DefaultLogEvery is how often one refusal reason is logged at most.
const DefaultLogEvery = 10 * time.Second

// ErrInvalidConfig is returned by New for a configuration it refuses.
var ErrInvalidConfig = errors.New("ingressguard: invalid configuration")

// Forwarded header names, canonical.
const (
	headerContentType    = "Content-Type"
	headerIdempotencyKey = "Idempotency-Key"
	headerTraceparent    = "Traceparent"
)

// traceparentPattern is the W3C trace-context version 00 traceparent:
// version, 32 hex trace id, 16 hex parent id, 2 hex flags, lower case.
var traceparentPattern = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)

// validTraceparent reports whether v is a well-formed version-00 traceparent
// whose trace and parent ids are not all zeros.
func validTraceparent(v string) bool {
	return traceparentPattern.MatchString(v) &&
		v[3:35] != strings.Repeat("0", 32) && v[36:52] != strings.Repeat("0", 16)
}

// Route is one handler the guard forwards.
type Route struct {
	// Handler is "Service/Handler".
	Handler string
	// IdempotencyKey forwards the Idempotency-Key header on this route; on
	// every other route it is dropped.
	IdempotencyKey bool
}

// Config configures a Guard.
type Config struct {
	// Upstream is the Restate ingress base URL: absolute http(s), no
	// userinfo, path, query or fragment.
	Upstream string
	// Routes are the handlers the guard forwards. Required: a guard that
	// forwards nothing is a misconfiguration, not a policy.
	Routes []Route
	// MaxInFlight bounds the requests held at once; 0 is DefaultMaxInFlight.
	MaxInFlight int
	// Client calls the upstream; nil is a client with UpstreamTimeout, its
	// own transport that ignores HTTP(S)_PROXY, sends no compression or
	// user-agent header, and never follows a redirect.
	Client *http.Client
	// Logger receives the fixed refusal and upstream-failure lines; nil is
	// slog.Default().
	Logger *slog.Logger
	// LogEvery is how often one refusal reason is logged at most; 0 is
	// DefaultLogEvery. Every refusal is counted.
	LogEvery time.Duration
	// Refused counts refusals; nil is the counter on the global meter
	// provider.
	Refused *telemetry.IngressGuardRefusedCounter
	// Now is the log limiter's clock; nil is time.Now.
	Now func() time.Time
}

// Guard is the ingress guard's HTTP handler.
type Guard struct {
	upstream string
	routes   map[string]Route
	slots    chan struct{}
	client   *http.Client
	log      *slog.Logger
	refused  telemetry.IngressGuardRefusedCounter
	logEvery time.Duration
	now      func() time.Time

	mu         sync.Mutex
	lastLog    map[telemetry.IngressGuardRefusal]time.Time
	suppressed map[telemetry.IngressGuardRefusal]int64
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
	routes := make(map[string]Route, len(cfg.Routes))
	for _, r := range cfg.Routes {
		svc, h, ok := strings.Cut(r.Handler, "/")
		if !ok || !callerauth.ValidAudience(r.Handler) || svc == "restate" || url.PathEscape(svc) != svc || url.PathEscape(h) != h {
			return nil, fmt.Errorf("%w: route %q is not Service/Handler", ErrInvalidConfig, r.Handler)
		}
		routes["/"+r.Handler] = r
	}
	maxInFlight := cfg.MaxInFlight
	if maxInFlight <= 0 {
		maxInFlight = DefaultMaxInFlight
	}
	client := cfg.Client
	if client == nil {
		client = newHTTPClient()
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	refused := telemetry.NewIngressGuardRefusedCounter(nil)
	if cfg.Refused != nil {
		refused = *cfg.Refused
	}
	logEvery := cfg.LogEvery
	if logEvery <= 0 {
		logEvery = DefaultLogEvery
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Guard{
		upstream:   strings.TrimSuffix(u.Scheme+"://"+u.Host, "/"),
		routes:     routes,
		slots:      make(chan struct{}, maxInFlight),
		client:     client,
		log:        logger,
		refused:    refused,
		logEvery:   logEvery,
		now:        now,
		lastLog:    map[telemetry.IngressGuardRefusal]time.Time{},
		suppressed: map[telemetry.IngressGuardRefusal]int64{},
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
	out := make([]string, 0, len(g.routes))
	for p := range g.routes {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// ServeHTTP forwards an allowed POST and refuses everything else.
func (g *Guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		g.refuse(w, r, telemetry.IngressGuardRefusedMethod, http.StatusForbidden)
		return
	}
	// The path is compared exactly: an escaped form (RawPath set), a query
	// or a fragment is refused, so no encoding of a /restate/ route can match
	// an allowed one.
	route, ok := g.routes[r.URL.Path]
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || !ok {
		g.refuse(w, r, telemetry.IngressGuardRefusedPath, http.StatusForbidden)
		return
	}
	headers, ok := forwardHeaders(r.Header, route)
	if !ok {
		g.refuse(w, r, telemetry.IngressGuardRefusedHeader, http.StatusForbidden)
		return
	}
	if r.ContentLength > MaxBodyBytes {
		g.refuse(w, r, telemetry.IngressGuardRefusedSize, http.StatusRequestEntityTooLarge)
		return
	}
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		g.refuse(w, r, telemetry.IngressGuardRefusedBusy, http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			g.refuse(w, r, telemetry.IngressGuardRefusedSize, http.StatusRequestEntityTooLarge)
			return
		}
		g.refuse(w, r, telemetry.IngressGuardRefusedBody, http.StatusBadRequest)
		return
	}
	g.forward(r.Context(), w, "/"+route.Handler, headers, body)
}

// forwardHeaders picks the headers that reach Restate: Content-Type,
// X-Internal-Caller, a valid traceparent, and Idempotency-Key on a route that
// declares it; none that the Connection header names. A repeated one of
// these is refused (ok false).
func forwardHeaders(in http.Header, route Route) (http.Header, bool) {
	hop := map[string]bool{}
	for _, v := range in.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			hop[textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(name))] = true
		}
	}
	names := []string{headerContentType, callerauth.Header, headerTraceparent}
	if route.IdempotencyKey {
		names = append(names, headerIdempotencyKey)
	}
	out := http.Header{}
	for _, name := range names {
		vs := in.Values(name)
		if len(vs) > 1 {
			return nil, false
		}
		if len(vs) == 0 || hop[name] {
			continue
		}
		if name == headerTraceparent && !validTraceparent(vs[0]) {
			continue
		}
		out.Set(name, vs[0])
	}
	return out, true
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

// refuse counts the refusal, logs it at most once per reason per logEvery
// (with how many were not logged since), and answers status.
func (g *Guard) refuse(w http.ResponseWriter, r *http.Request, reason telemetry.IngressGuardRefusal, status int) {
	g.refused.Add(r.Context(), reason)
	now := g.now()
	g.mu.Lock()
	last, seen := g.lastLog[reason]
	logIt := !seen || now.Sub(last) >= g.logEvery
	var suppressed int64
	if logIt {
		suppressed = g.suppressed[reason]
		g.suppressed[reason] = 0
		g.lastLog[reason] = now
	} else {
		g.suppressed[reason]++
	}
	g.mu.Unlock()
	if logIt {
		g.log.WarnContext(r.Context(), "restate ingress guard: refused", "reason", string(reason), "suppressed", suppressed)
	}
	http.Error(w, http.StatusText(status), status)
}
