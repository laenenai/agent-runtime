package ingressguard_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/ingressguard"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// fakeUpstream records every request that reaches it.
type fakeUpstream struct {
	mu   sync.Mutex
	reqs []seenRequest
	srv  *httptest.Server
}

type seenRequest struct {
	method, path, host string
	header             http.Header
	body               []byte
}

func newUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	u := &fakeUpstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.reqs = append(u.reqs, seenRequest{method: r.Method, path: r.URL.EscapedPath(), host: r.Host, header: r.Header.Clone(), body: b})
		u.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Restate-Id", "inv_1SECRETINVOCATION")
		w.Header().Set("Set-Cookie", "x=y")
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *fakeUpstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.reqs)
}

func (u *fakeUpstream) last() seenRequest {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.reqs[len(u.reqs)-1]
}

// testRoutes stand in for restatereg.GuardRoutes in the unit tests;
// cmd/runtime's guardrail pins the real set.
// SandboxGate/DeliverResult declares its Idempotency-Key, as in production.
var testRoutes = []ingressguard.Route{
	{Handler: "ThreadGate/Send"},
	{Handler: "RunSignalsGate/Transition"},
	{Handler: "SandboxGate/DeliverResult", IdempotencyKey: true},
}

func newGuard(t *testing.T, up *fakeUpstream) (*ingressguard.Guard, string) {
	t.Helper()
	g, err := ingressguard.New(ingressguard.Config{
		Upstream: up.srv.URL,
		Routes:   testRoutes,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return g, srv.URL
}

// rawRequest sends method and the literal request target to addr over a
// raw connection, so no client library cleans or re-encodes the path, and
// returns the status code.
func rawRequest(t *testing.T, base, method, target string, headers map[string]string, body string) int {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	var b strings.Builder
	b.WriteString(method + " " + target + " HTTP/1.1\r\nHost: " + u.Host + "\r\nConnection: close\r\n")
	for k, v := range headers {
		b.WriteString(k + ": " + v + "\r\n")
	}
	b.WriteString("Content-Length: " + itoa(len(body)) + "\r\n\r\n" + body)
	if _, err := io.WriteString(conn, b.String()); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufioReader(conn), nil)
	if err != nil {
		t.Fatalf("%s %s: read response: %v", method, target, err)
	}
	_ = res.Body.Close()
	return res.StatusCode
}

// craftedAwakeableID builds an awakeable-shaped id for signal idx of an
// invocation, the way internal/sandbox/session's probe does: "sign_1" +
// base64url(invocation id bytes + big-endian uint32 index).
func craftedAwakeableID(invocation []byte, idx uint32) string {
	b := append([]byte{}, invocation...)
	b = binary.BigEndian.AppendUint32(b, idx)
	return "sign_1" + base64.RawURLEncoding.EncodeToString(b)
}

// TestGuardRefusesEveryRestateRoute (R3 Task 16h): every /restate/* route,
// the index-1 (cancel) awakeable resolve and reject included, under every
// method and every encoding trick, is a 403 and the upstream is never
// contacted.
func TestGuardRefusesEveryRestateRoute(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	_, base := newGuard(t, up)
	inv := bytes.Repeat([]byte{0x5a}, 24)
	cancelID := craftedAwakeableID(inv, 1)
	var paths []string
	for idx := uint32(0); idx < 20; idx++ {
		id := craftedAwakeableID(inv, idx)
		paths = append(paths, "/restate/awakeables/"+id+"/resolve", "/restate/awakeables/"+id+"/reject")
	}
	paths = append(paths,
		"/restate/awakeables/"+url.PathEscape(cancelID)+"/resolve",
		"/restate/awakeables/"+cancelID,
		"/restate/signals/inv_1abc/sig/resolve",
		"/restate/invocation/inv_1abc/cancel",
		"/restate/invocation/inv_1abc/kill",
		"/restate/invocation/inv_1abc/attach",
		"/restate/invocation/inv_1abc/output",
		"/restate/workflow/Run/r1/attach",
		"/restate/workflow/Run/r1/output",
		"/restate/health",
		"/restate/",
		"/restate",
		// Encodings and path tricks around an allowed route.
		"/%72estate/awakeables/"+cancelID+"/resolve",
		"//restate/awakeables/"+cancelID+"/resolve",
		"/restate%2Fawakeables%2F"+cancelID+"%2Fresolve",
		"/ThreadGate/Send/../../restate/awakeables/"+cancelID+"/resolve",
		"/ThreadGate/Send/%2e%2e/%2e%2e/restate/awakeables/"+cancelID+"/resolve",
		"/ThreadGate/Send?x=/restate/awakeables/"+cancelID+"/resolve",
		"/ThreadGate/Send/send/../../../restate/awakeables/"+cancelID+"/reject",
		"/Thread%47ate/Send",
		"/ThreadGate/Send?",
		"/ThreadGate/Send#frag",
		"http://evil.example/restate/awakeables/"+cancelID+"/resolve",
		"*",
	)
	headers := map[string]string{"Content-Type": "application/json"}
	for _, p := range paths {
		for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodPatch} {
			if code := rawRequest(t, base, method, p, headers, `"forged"`); code != http.StatusForbidden {
				t.Errorf("%s %s = %d, want 403", method, p, code)
			}
		}
	}
	// The index-1 resolve and reject through a normal client: 403 exactly.
	for _, verb := range []string{"resolve", "reject"} {
		res := post(t, base+"/restate/awakeables/"+cancelID+"/"+verb, nil, `"forged"`)
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("index-1 %s = %d, want 403", verb, res.StatusCode)
		}
	}
	if n := up.count(); n != 0 {
		t.Fatalf("the upstream was contacted %d times", n)
	}
}

// TestGuardRefusesOtherMethodsAndPaths (R3 Task 16h): a non-POST to an
// allowed path, and any path outside the routes (a private handler, a keyed
// path, another case, a trailing slash or segment), is a 403 with no
// upstream contact.
func TestGuardRefusesOtherMethodsAndPaths(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	_, base := newGuard(t, up)
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead, http.MethodOptions, "CONNECT", "TRACE"} {
		if code := rawRequest(t, base, method, "/ThreadGate/Send", nil, ""); code != http.StatusForbidden && (method != "CONNECT" || code != http.StatusBadRequest) {
			t.Errorf("%s /ThreadGate/Send = %d, want 403", method, code)
		}
	}
	for _, p := range []string{
		"/", "/Thread/tk/Send", "/Thread/tk/Settings", "/RunSignals/k/Enqueue", "/RunSignals/k/TransitionInternal",
		"/SandboxSession/s/DeliverResult", "/ThreadGate/k/Send", "/ThreadGate/Send/", "/ThreadGate/Send/extra",
		"/ThreadGate/Send/send/x", "/threadgate/send", "/ThreadGate", "/ThreadGate/End", "/Run/r1/Cancel",
		"/ApprovalDelivery/Deliver",
		// No /send form: it returns an invocation id and, with an
		// Idempotency-Key, attaches without the gate running.
		"/ThreadGate/Send/send", "/SandboxGate/DeliverResult/send", "/RunSignalsGate/Transition/send",
	} {
		if res := post(t, base+p, nil, `{}`); res.StatusCode != http.StatusForbidden {
			t.Errorf("POST %s = %d, want 403", p, res.StatusCode)
		}
	}
	if n := up.count(); n != 0 {
		t.Fatalf("the upstream was contacted %d times", n)
	}
}

// TestGuardForwardsOnlyAllowedHeaders (R3 Task 16h): an allowed POST reaches
// the upstream on the same path with exactly Content-Type, X-Internal-Caller,
// a well-formed traceparent and, on SandboxGate/DeliverResult only (it
// declares it), Idempotency-Key, plus the transport's Content-Length and
// Host; every other inbound header is dropped, Idempotency-Key on an
// undeclared route too. Only Content-Type comes back. A repeated forwarded
// header is refused.
func TestGuardForwardsOnlyAllowedHeaders(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	_, base := newGuard(t, up)
	in := map[string]string{
		"Content-Type":          "application/json",
		callerauth.Header:       "caller-token",
		"Idempotency-Key":       "idem-1",
		"Authorization":         "Bearer secret",
		"Cookie":                "a=b",
		"X-Forwarded-For":       "1.2.3.4",
		"X-Forwarded-Host":      "evil.example",
		"Forwarded":             "for=1.2.3.4",
		"Traceparent":           validTraceparent,
		"Tracestate":            "vendor=x",
		"Baggage":               "user=1",
		"X-Restate-Id":          "inv_1x",
		"X-Restate-Delay":       "1h",
		"Accept":                "text/plain",
		"Accept-Encoding":       "gzip",
		"User-Agent":            "curl/8",
		"Proxy-Authorization":   "Basic x",
		"X-Internal-Caller-Alt": "x",
	}
	for p, idem := range map[string]bool{"/ThreadGate/Send": false, "/SandboxGate/DeliverResult": true} {
		res := post(t, base+p, in, `{"thread_key":"tk"}`)
		if res.StatusCode != http.StatusAccepted || string(res.Body) != `{"ok":true}` {
			t.Fatalf("POST %s = %d %s, want the upstream's 202", p, res.StatusCode, res.Body)
		}
		if res.Header.Get("X-Restate-Id") != "" || res.Header.Get("Set-Cookie") != "" || res.Header.Get("Content-Type") != "application/json" {
			t.Errorf("response headers %v, want Content-Type only", res.Header)
		}
		got := up.last()
		if got.method != http.MethodPost || got.path != p || string(got.body) != `{"thread_key":"tk"}` {
			t.Errorf("upstream saw %s %s %q", got.method, got.path, got.body)
		}
		if got.host != strings.TrimPrefix(up.srv.URL, "http://") {
			t.Errorf("upstream Host = %q, want the upstream's own", got.host)
		}
		for name := range got.header {
			switch name {
			case "Content-Type", callerauth.Header, "Traceparent", "Content-Length":
			case "Idempotency-Key":
				if !idem {
					t.Errorf("%s: Idempotency-Key reached the upstream on a route that does not declare it", p)
				}
			default:
				t.Errorf("%s: header %s reached the upstream", p, name)
			}
		}
		if got.header.Get(callerauth.Header) != "caller-token" || got.header.Get("Content-Type") != "application/json" || got.header.Get("Traceparent") != validTraceparent {
			t.Errorf("%s: forwarded headers = %v", p, got.header)
		}
		if idem && got.header.Get("Idempotency-Key") != "idem-1" {
			t.Errorf("%s: Idempotency-Key = %q, want forwarded", p, got.header.Get("Idempotency-Key"))
		}
	}
	before := up.count()
	if code := rawRequest(t, base, http.MethodPost, "/ThreadGate/Send", map[string]string{callerauth.Header + ": a\r\n" + callerauth.Header: "b"}, `{}`); code != http.StatusForbidden {
		t.Errorf("a repeated %s = %d, want 403", callerauth.Header, code)
	}
	if up.count() != before {
		t.Error("a repeated caller header reached the upstream")
	}
}

const validTraceparent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"

// TestGuardTraceparent (R3 Task 16h): the guard forwards a traceparent only
// in the strict W3C version-00 form with non-zero ids; any other value is
// dropped and the request still goes through.
func TestGuardTraceparent(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	_, base := newGuard(t, up)
	for v, want := range map[string]bool{
		validTraceparent: true,
		"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00":    true,
		"01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01":    false, // unknown version
		"00-0AF7651916CD43DD8448EB211C80319C-b7ad6b7169203331-01":    false, // upper case
		"00-00000000000000000000000000000000-b7ad6b7169203331-01":    false, // zero trace id
		"00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01":    false, // zero parent id
		"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01-xx": false,
		"00-0af7651916cd43dd8448eb211c80319c-b7ad6b716920333-01":     false,
		"inv_1SECRET": false,
	} {
		if res := post(t, base+"/ThreadGate/Send", map[string]string{"Traceparent": v}, `{}`); res.StatusCode != http.StatusAccepted {
			t.Fatalf("traceparent %q: status %d", v, res.StatusCode)
		}
		if got := up.last().header.Get("Traceparent"); (got == v) != want || (!want && got != "") {
			t.Errorf("traceparent %q forwarded as %q, want forwarded %v", v, got, want)
		}
	}
}

// TestGuardDropsHopByHopHeaders (R3 Task 16h): an allowed header that the
// Connection header names is hop-by-hop and never reaches Restate.
func TestGuardDropsHopByHopHeaders(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	_, base := newGuard(t, up)
	code := rawRequest(t, base, http.MethodPost, "/SandboxGate/DeliverResult", map[string]string{
		"Content-Type":     "application/json",
		callerauth.Header:  "caller-token",
		"Idempotency-Key":  "idem-1",
		"Traceparent":      validTraceparent,
		"X-Connection-Pad": "x",
	}, `{}`)
	if code != http.StatusAccepted {
		t.Fatalf("status %d", code)
	}
	// rawRequest always sends "Connection: close"; send the hop-by-hop list
	// on its own request.
	code = rawRequestConn(t, base, "/SandboxGate/DeliverResult", "close, X-Internal-Caller, idempotency-key, Traceparent", map[string]string{
		"Content-Type":    "application/json",
		callerauth.Header: "caller-token",
		"Idempotency-Key": "idem-1",
		"Traceparent":     validTraceparent,
	}, `{}`)
	if code != http.StatusAccepted {
		t.Fatalf("status %d", code)
	}
	got := up.last().header
	if got.Get(callerauth.Header) != "" || got.Get("Idempotency-Key") != "" || got.Get("Traceparent") != "" {
		t.Errorf("hop-by-hop headers reached the upstream: %v", got)
	}
	if got.Get("Content-Type") != "application/json" {
		t.Errorf("Content-Type lost: %v", got)
	}
}

// TestGuardBoundsRequestsInFlight (R3 Task 16h): with every slot held by a
// request the upstream has not answered, one more request is a 503 before
// its body is read, and the upstream sees only the held ones.
func TestGuardBoundsRequestsInFlight(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	var mu sync.Mutex
	arrived := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		arrived++
		mu.Unlock()
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	g, err := ingressguard.New(ingressguard.Config{
		Upstream: upstream.URL, Routes: testRoutes, MaxInFlight: 2,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	// Registered last, so it runs first: the held requests finish before
	// the servers close.
	t.Cleanup(func() { close(release) })
	for range 2 {
		go func() {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/ThreadGate/Send", strings.NewReader(`{}`))
			if res, err := http.DefaultClient.Do(req); err == nil {
				_ = res.Body.Close()
			}
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := arrived
		mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d requests reached the upstream", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The request over the limit must be answered at once, not wait.
	quick := &http.Client{Timeout: 3 * time.Second}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/ThreadGate/Send", strings.NewReader(`{}`))
	res, err := quick.Do(req)
	if err != nil {
		t.Fatalf("a request over the limit was not answered at once: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("a request over the limit = %d, want 503", res.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if arrived != 2 {
		t.Errorf("upstream saw %d requests, want 2", arrived)
	}
}

// TestGuardCountsRefusalsAndLimitsLogs (R3 Task 16h): every refusal is
// counted under its bounded reason; the log line for one reason is written
// at most once per LogEvery, then again with how many were held back.
func TestGuardCountsRefusalsAndLimitsLogs(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	up := newUpstream(t)
	var logs syncBuffer
	now := time.Unix(1000, 0)
	var clock sync.Mutex
	g, err := ingressguard.New(ingressguard.Config{
		Upstream: up.srv.URL, Routes: testRoutes, LogEvery: time.Minute,
		Logger: slog.New(slog.NewTextHandler(&logs, nil)),
		Now: func() time.Time {
			clock.Lock()
			defer clock.Unlock()
			return now
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	for range 5 {
		post(t, srv.URL+"/restate/awakeables/x/resolve", nil, `{}`)
	}
	rawRequest(t, srv.URL, http.MethodGet, "/ThreadGate/Send", nil, "")
	if n := strings.Count(logs.String(), "reason=path"); n != 1 {
		t.Errorf("path refusals logged %d times within LogEvery, want 1: %s", n, logs.String())
	}
	clock.Lock()
	now = now.Add(time.Minute)
	clock.Unlock()
	post(t, srv.URL+"/restate/invocation/x/cancel", nil, `{}`)
	if !strings.Contains(logs.String(), "reason=path suppressed=4") {
		t.Errorf("the next path log does not report the 4 held back: %s", logs.String())
	}
	counts := map[string]int64{}
	for _, p := range collect() {
		if p.Name == "agentruntime.restate.ingress_guard.refused" {
			if len(p.Labels) != 1 {
				t.Errorf("labels %v, want reason only", p.Labels)
			}
			counts[p.Labels["reason"]] += p.Value
		}
	}
	if counts["path"] != 6 || counts["method"] != 1 || len(counts) != 2 {
		t.Errorf("refused counts = %v, want path 6 and method 1", counts)
	}
	if up.count() != 0 {
		t.Errorf("upstream contacted %d times", up.count())
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestGuardBodyLimit (R3 Task 16h): a body over 16 MiB is a 413 before the
// upstream is contacted, whether its length is declared or chunked; a body of
// exactly 16 MiB is forwarded.
func TestGuardBodyLimit(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	_, base := newGuard(t, up)
	big := bytes.Repeat([]byte("a"), ingressguard.MaxBodyBytes+1)
	if res := post(t, base+"/ThreadGate/Send", nil, string(big)); res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("declared over-limit body = %d, want 413", res.StatusCode)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/ThreadGate/Send", io.MultiReader(bytes.NewReader(big)))
	req.ContentLength = -1 // chunked: the guard learns the size only by reading
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("chunked POST: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("chunked over-limit body = %d, want 413", res.StatusCode)
	}
	if n := up.count(); n != 0 {
		t.Fatalf("an over-limit body reached the upstream (%d)", n)
	}
	if res := post(t, base+"/ThreadGate/Send", nil, string(big[:ingressguard.MaxBodyBytes])); res.StatusCode != http.StatusAccepted {
		t.Errorf("a 16 MiB body = %d, want forwarded", res.StatusCode)
	}
	if n := up.count(); n != 1 || len(up.last().body) != ingressguard.MaxBodyBytes {
		t.Errorf("upstream saw %d requests, want the 16 MiB one", n)
	}
}

// TestGuardUpstreamDown (R3 Task 16h): an unreachable upstream is an opaque
// 502 that names nothing.
func TestGuardUpstreamDown(t *testing.T) {
	t.Parallel()
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	var logs bytes.Buffer
	g, err := ingressguard.New(ingressguard.Config{Upstream: deadURL, Routes: testRoutes, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	res := post(t, srv.URL+"/ThreadGate/Send", nil, `{}`)
	if res.StatusCode != http.StatusBadGateway || strings.Contains(string(res.Body), deadURL) {
		t.Errorf("unreachable upstream = %d %q, want an opaque 502", res.StatusCode, res.Body)
	}
	if strings.Contains(logs.String(), "ThreadGate") || strings.Contains(logs.String(), deadURL) {
		t.Errorf("log names the path or upstream: %s", logs.String())
	}
}

// TestGuardConfig (R3 Task 16h): the guard refuses an upstream with
// userinfo, a path, a query or a non-http scheme, no routes, and a route that
// is not a plain Service/Handler (a /restate one included); Paths is exactly
// each route, with no /send form.
func TestGuardConfig(t *testing.T) {
	t.Parallel()
	for _, up := range []string{"", "ftp://h:1", "http://u:p@h:1", "http://h:1/x", "http://h:1?a=b", "h:1", "http://h:1#f"} {
		if _, err := ingressguard.New(ingressguard.Config{Upstream: up, Routes: testRoutes}); err == nil {
			t.Errorf("upstream %q accepted", up)
		}
	}
	for _, h := range []string{"", "ThreadGate", "restate/awakeables", "A/B/C", "/A/B", "A/B?x", "A%2F/B"} {
		routes := []ingressguard.Route{{Handler: h}}
		if h == "" {
			routes = nil
		}
		if _, err := ingressguard.New(ingressguard.Config{Upstream: "http://127.0.0.1:1", Routes: routes}); err == nil {
			t.Errorf("route %q accepted", h)
		}
	}
	g, err := ingressguard.New(ingressguard.Config{Upstream: "http://127.0.0.1:1/", Routes: []ingressguard.Route{{Handler: "B/H"}, {Handler: "A/H", IdempotencyKey: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(g.Paths(), " "); got != "/A/H /B/H" {
		t.Errorf("Paths = %s", got)
	}
}

// result is a response with its body already read and closed.
type result struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

func post(t *testing.T, target string, headers map[string]string, body string) result {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", target, err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return result{StatusCode: res.StatusCode, Header: res.Header, Body: b}
}

func itoa(n int) string { return strconv.Itoa(n) }

func bufioReader(r io.Reader) *bufio.Reader { return bufio.NewReader(r) }

// rawRequestConn is rawRequest (POST) with its own Connection header value.
func rawRequestConn(t *testing.T, base, target, connection string, headers map[string]string, body string) int {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	var b strings.Builder
	b.WriteString("POST " + target + " HTTP/1.1\r\nHost: " + u.Host + "\r\nConnection: " + connection + "\r\n")
	for k, v := range headers {
		b.WriteString(k + ": " + v + "\r\n")
	}
	b.WriteString("Content-Length: " + itoa(len(body)) + "\r\n\r\n" + body)
	if _, err := io.WriteString(conn, b.String()); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufioReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	_ = res.Body.Close()
	return res.StatusCode
}
