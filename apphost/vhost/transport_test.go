package vhost_test

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/ratelimit"
)

var requestIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// dialTLS dials the app listener over TLS with a caller-supplied client
// configuration. The httptest certificate is ephemeral and self-signed, so
// the callers switch verification off: what is under test is the server's
// handshake behaviour, not the certificate chain.
func dialTLS(t *testing.T, addr string, config *tls.Config) (*tls.Conn, error) {
	t.Helper()
	dialer := &tls.Dialer{Config: config}
	conn, err := dialer.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		_ = conn.Close()
		t.Fatal("the TLS dialer returned a non-TLS connection")
	}
	return tlsConn, nil
}

func TestTLS13Only(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	server := httptest.NewUnstartedServer(env.router)
	server.TLS = env.router.TLSConfig()
	server.StartTLS()
	t.Cleanup(server.Close)
	addr := server.Listener.Addr().String()

	if conn, err := dialTLS(t, addr, &tls.Config{
		ServerName:         hostA,
		InsecureSkipVerify: true, //nolint:gosec // ephemeral httptest certificate; only the negotiated version is under test
		MaxVersion:         tls.VersionTLS12,
	}); err == nil {
		_ = conn.Close()
		t.Fatal("a TLS 1.2 client completed the handshake; want the app listener to refuse it")
	}

	conn, err := dialTLS(t, addr, &tls.Config{
		ServerName:         hostA,
		InsecureSkipVerify: true, //nolint:gosec // ephemeral httptest certificate; only the negotiated version is under test
	})
	if err != nil {
		t.Fatalf("a TLS 1.3 client could not complete the handshake: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if got := conn.ConnectionState().Version; got != tls.VersionTLS13 {
		t.Fatalf("negotiated TLS version = %x; want 1.3", got)
	}
}

func TestUnknownSNIRefused(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	server := httptest.NewUnstartedServer(env.router)
	server.TLS = env.router.TLSConfig()
	server.StartTLS()
	t.Cleanup(server.Close)

	if _, err := dialTLS(t, server.Listener.Addr().String(), &tls.Config{
		ServerName:         "unknown.apphost.example.eu",
		InsecureSkipVerify: true, //nolint:gosec // ephemeral httptest certificate; only SNI selection is under test
	}); err == nil {
		t.Fatal("a client with an unknown server name completed the handshake; want it refused")
	}
}

// Defence in depth behind the handshake: ServeHTTP itself refuses a request
// whose SNI names no configured app. The TLS configuration already refuses
// an unknown SNI at the handshake, but routing inside the router may never
// fall back to a configured app either. A Host header naming a real app
// does not help — the app is fixed by the SNI alone — and neither does a
// valid token for that app: an unknown SNI reaches no handler, and the
// answer is the same fixed refusal the other transport refusals give, with
// no host value in it.
func TestServeHTTPRefusesUnknownHost(t *testing.T) {
	t.Parallel()

	// One hosted app only, so a fall-back host would land on it
	// deterministically and the test would catch it every run.
	runtime := apphosttest.NewRuntime(t, deploymentID)
	env := newEnv(t, ratelimit.Defaults, nil, []config.App{
		testApp(t, "appa", issuerA, "appa-skills", runtime),
	}, runtime)
	token := env.mintedStatus(t, "appa")

	recorder := env.do(http.MethodPost, "unknown.apphost.example.eu", hostA, statusPath, token)
	if recorder.Code != http.StatusMisdirectedRequest {
		t.Fatalf("unknown SNI: status = %d (body %q); want 421", recorder.Code, recorder.Body.String())
	}
	assertBody(t, recorder, `{"code":"misdirected"}`)
	if env.rpc.count() != 0 {
		t.Fatal("the stub was invoked on an unknown SNI")
	}

	// No SNI at all — a plain-HTTP request — is refused the same way.
	recorder = env.do(http.MethodPost, "", hostA, statusPath, token)
	if recorder.Code != http.StatusMisdirectedRequest {
		t.Fatalf("no SNI: status = %d (body %q); want 421", recorder.Code, recorder.Body.String())
	}
	assertBody(t, recorder, `{"code":"misdirected"}`)
	if env.rpc.count() != 0 {
		t.Fatal("the stub was invoked without an SNI")
	}
}

func TestHostHeaderMustMatchSNI(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	token := env.mintedStatus(t, "appa")

	misdirected := env.do(http.MethodPost, hostA, hostB, statusPath, token)
	if misdirected.Code != http.StatusMisdirectedRequest {
		t.Fatalf("status = %d; want 421", misdirected.Code)
	}
	assertBody(t, misdirected, `{"code":"misdirected"}`)
	if env.rpc.count() != 0 {
		t.Fatalf("the stub was invoked %d times on a misdirected request", env.rpc.count())
	}

	// The Host header may carry a port; the comparison strips it.
	withPort := env.do(http.MethodPost, hostA, hostA+":8443", statusPath, token)
	if withPort.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 for a matching Host header with a port", withPort.Code)
	}
}

// The Host comparison is exact: a trailing dot — the DNS-legal sibling of
// the app's host, which some resolvers treat as the same name — is not the
// app's host. The request is refused as misdirected before any handler
// runs, and the answer carries no host value.
func TestHostTrailingDotRefused(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	token := env.mintedStatus(t, "appa")

	recorder := env.do(http.MethodPost, hostA, hostA+".", statusPath, token)
	if recorder.Code != http.StatusMisdirectedRequest {
		t.Fatalf("trailing-dot Host: status = %d (body %q); want 421", recorder.Code, recorder.Body.String())
	}
	assertBody(t, recorder, `{"code":"misdirected"}`)
	if env.rpc.count() != 0 {
		t.Fatal("the stub was invoked on a trailing-dot Host")
	}

	// The same request with the exact host is accepted, so the refusal
	// above is the trailing dot's alone.
	if got := env.do(http.MethodPost, hostA, hostA, statusPath, token); got.Code != http.StatusOK {
		t.Fatalf("exact Host: status = %d; want 200", got.Code)
	}
}

func TestConnectGetRefused(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	// LSN-1: a Connect GET carries the request message in the query string.
	// It is answered before any handler runs, so the message never reaches
	// the application and never appears in a URL the application sees.
	path := statusPath + "?encoding=json&message=%7B%22refs%22%3A%5B%5D%7D"
	recorder := env.do(http.MethodGet, hostA, hostA, path, "")

	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d; want 405", recorder.Code)
	}
	if got := recorder.Header().Get("Allow"); got != http.MethodPost {
		t.Fatalf("Allow = %q; want POST", got)
	}
	assertBody(t, recorder, `{"code":"method_not_allowed"}`)
	if env.rpc.count() != 0 {
		t.Fatal("the stub was invoked on a Connect GET")
	}
}

func TestPostWithQueryRefused(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	token := env.mintedStatus(t, "appa")

	rpc := env.do(http.MethodPost, hostA, hostA, statusPath+"?encoding=json", token)
	if rpc.Code != http.StatusBadRequest {
		t.Fatalf("RPC status = %d; want 400", rpc.Code)
	}
	assertBody(t, rpc, `{"code":"invalid_argument"}`)
	if env.rpc.count() != 0 {
		t.Fatal("the stub was invoked on a POST with a query string")
	}

	fetch := env.runtime.Mint(t, env.app(t, "appa"), "skills.fetch", nil)
	bundle := env.do(http.MethodGet, hostA, hostA,
		"/skills/v1/bundles/org%2Fdemo/sha256:"+repeated("a", 64)+"?x=1", fetch)
	if bundle.Code != http.StatusBadRequest {
		t.Fatalf("bundle status = %d; want 400", bundle.Code)
	}
	assertBody(t, bundle, `{"code":"invalid_argument"}`)
	if env.bundle.count() != 0 {
		t.Fatal("the bundle stub was invoked on a GET with a query string")
	}
}

func TestEveryAnswerHasRequestID(t *testing.T) {
	t.Parallel()

	tiny := map[ratelimit.Scope]ratelimit.Limits{
		ratelimit.ScopeStatus: {PerRun: 1, PerThread: 60, PerTenant: 1500, PerRuntime: 6000},
		ratelimit.ScopeSearch: {PerRun: 15, PerThread: 30, PerTenant: 300, PerRuntime: 1200},
		ratelimit.ScopeFetch:  {PerRun: 60, PerThread: 120, PerTenant: 1500, PerRuntime: 6000},
	}
	env := newTestEnv(t, tiny)
	token := env.mintedStatus(t, "appa")

	answers := map[int]*httptest.ResponseRecorder{
		http.StatusOK:                 env.do(http.MethodPost, hostA, hostA, statusPath, token),
		http.StatusBadRequest:         env.do(http.MethodPost, hostA, hostA, statusPath+"?x=1", token),
		http.StatusUnauthorized:       env.do(http.MethodPost, hostA, hostA, statusPath, "not-a-token"),
		http.StatusNotFound:           env.do(http.MethodPost, hostA, hostA, "/skills/v1/nope", token),
		http.StatusMethodNotAllowed:   env.do(http.MethodGet, hostA, hostA, statusPath, token),
		http.StatusMisdirectedRequest: env.do(http.MethodPost, hostA, hostB, statusPath, token),
	}
	// A second status call exceeds the per-run limit of one.
	answers[http.StatusTooManyRequests] = env.do(http.MethodPost, hostA, hostA, statusPath, token)

	seen := map[string]bool{}
	for status, recorder := range answers {
		if recorder.Code != status {
			t.Fatalf("answer for %d has status %d (body %q)", status, recorder.Code, recorder.Body.String())
		}
		id := recorder.Header().Get("x-request-id")
		if !requestIDPattern.MatchString(id) {
			t.Fatalf("answer %d carries x-request-id %q; want 32 lowercase hex characters", status, id)
		}
		if seen[id] {
			t.Fatalf("answer %d reuses request id %q", status, id)
		}
		seen[id] = true
	}
	if len(seen) != len(answers) {
		t.Fatalf("%d answers gave %d distinct request ids", len(answers), len(seen))
	}
}

// The bundle download is the one GET the app listener accepts; every other
// method is refused before the bundle handler runs.
func TestBundleRouteMethodNotAllowed(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	fetch := env.runtime.Mint(t, env.app(t, "appa"), "skills.fetch", nil)
	bundlePath := "/skills/v1/bundles/org%2Fdemo/sha256:" + sixtyFourHex

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		recorder := env.do(method, hostA, hostA, bundlePath, fetch)
		if recorder.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s on the bundle route: status = %d (body %q); want 405", method, recorder.Code, recorder.Body.String())
		}
		if got := recorder.Header().Get("Allow"); got != http.MethodGet {
			t.Fatalf("%s on the bundle route: Allow = %q; want GET", method, got)
		}
		assertBody(t, recorder, `{"code":"method_not_allowed"}`)
		if env.bundle.count() != 0 {
			t.Fatalf("the bundle handler was invoked on a %s request", method)
		}
	}

	// The route itself is alive for GET, so the 405s above are the method
	// rule and not a dead route.
	if got := env.do(http.MethodGet, hostA, hostA, bundlePath, fetch); got.Code != http.StatusOK {
		t.Fatalf("GET on the bundle route: status = %d; want 200", got.Code)
	}
	if env.bundle.count() != 1 {
		t.Fatalf("the bundle handler saw %d calls; want the one GET", env.bundle.count())
	}
}

func TestInboundRequestIDNotEchoed(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, ratelimit.Defaults)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+hostA+statusPath, nil)
	request.TLS = &tls.ConnectionState{ServerName: hostA}
	request.Header.Set("x-request-id", "attacker-predictable-id-123")
	env.router.ServeHTTP(recorder, request)

	id := recorder.Header().Get("x-request-id")
	if id == "attacker-predictable-id-123" {
		t.Fatal("the inbound x-request-id was echoed")
	}
	if !requestIDPattern.MatchString(id) {
		t.Fatalf("x-request-id = %q; want 32 freshly generated hex characters", id)
	}
}

func repeated(char string, n int) string {
	out := make([]byte, 0, n)
	for len(out) < n {
		out = append(out, char[0])
	}
	return string(out)
}
