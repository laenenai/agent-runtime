package restateadmin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/restateadmin"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// fakeAdmin is a fake Restate admin API that records every request it gets.
type fakeAdmin struct {
	mu       sync.Mutex
	requests []recorded
	status   int
	body     string
	redirect string
	delay    time.Duration
}

type recorded struct {
	method, path, auth, accept string
	body                       []byte
}

func (f *fakeAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.requests = append(f.requests, recorded{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Accept"), b})
	status, body, redirect, delay := f.status, f.body, f.redirect, f.delay
	f.mu.Unlock()
	time.Sleep(delay)
	if redirect != "" {
		http.Redirect(w, r, redirect, http.StatusTemporaryRedirect)
		return
	}
	if status == 0 {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (f *fakeAdmin) hits() []recorded {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recorded(nil), f.requests...)
}

func (f *fakeAdmin) set(status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.body = status, body
}

const (
	adminToken  = "admin-token-do-not-log"
	clientToken = "client-token-do-not-log"
	allowedBody = `{"query_id":"paused_invocations"}`
)

type proxyOpts struct {
	logs *bytes.Buffer
	now  func() time.Time
}

// newProxy starts a proxy in front of admin on a loopback httptest server
// whose address is the only allowed Host.
func newProxy(t *testing.T, admin *fakeAdmin, o proxyOpts) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(admin)
	t.Cleanup(up.Close)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if o.logs != nil {
		logger = slog.New(slog.NewTextHandler(o.logs, nil))
	}
	srv := httptest.NewUnstartedServer(nil)
	p, err := restateadmin.NewProxy(restateadmin.ProxyConfig{
		AdminURL:     up.URL,
		AdminToken:   adminToken,
		ClientToken:  clientToken,
		AllowedHosts: []string{srv.Listener.Addr().String()},
		Logger:       logger,
		Now:          o.now,
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	srv.Config.Handler = p
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

// call is one request to the proxy: by default an allowed POST /query with
// the client token, JSON content type and the server's own Host.
type call struct {
	method, path, body string
	auth, ctype, host  *string
}

func str(s string) *string { return &s }

func (c call) do(t *testing.T, base string) (int, string) {
	t.Helper()
	method, path, body := c.method, c.path, c.body
	if method == "" {
		method = http.MethodPost
	}
	if path == "" {
		path = "/query"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+clientToken)
	if c.auth != nil {
		req.Header.Del("Authorization")
		if *c.auth != "" {
			req.Header.Set("Authorization", *c.auth)
		}
	}
	req.Header.Set("Content-Type", "application/json")
	if c.ctype != nil {
		req.Header.Del("Content-Type")
		if *c.ctype != "" {
			req.Header.Set("Content-Type", *c.ctype)
		}
	}
	if c.host != nil {
		req.Host = *c.host
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// TestProxyForwardsAllowedQuery (R3 Task 16e): POST /query naming the
// allowed query id, with the client token, is forwarded to the admin API's
// POST /query as the fixed SQL, with JSON accepted and the admin credential
// (never the client token), and the answer comes back.
func TestProxyForwardsAllowedQuery(t *testing.T) {
	t.Parallel()
	admin := &fakeAdmin{body: `{"rows":[{"target_service_name":"Thread","target_handler_name":"Send","paused":1}]}`}
	srv := newProxy(t, admin, proxyOpts{})

	status, body := call{body: allowedBody}.do(t, srv.URL)
	if status != http.StatusOK || body != admin.body {
		t.Fatalf("allowed query = %d %q, want 200 and the admin's answer", status, body)
	}
	hits := admin.hits()
	if len(hits) != 1 {
		t.Fatalf("admin got %d requests, want 1", len(hits))
	}
	h := hits[0]
	if h.method != http.MethodPost || h.path != "/query" {
		t.Errorf("forwarded %s %s, want POST /query", h.method, h.path)
	}
	var sent map[string]string
	if err := json.Unmarshal(h.body, &sent); err != nil || len(sent) != 1 || sent["query"] != restatex.PausedInvocationsQuery {
		t.Errorf("forwarded body %s, want exactly {\"query\": PausedInvocationsQuery}", h.body)
	}
	if h.accept != "application/json" {
		t.Errorf("forwarded Accept %q, want application/json", h.accept)
	}
	if h.auth != "Bearer "+adminToken {
		t.Errorf("forwarded Authorization %q, want the admin bearer token", h.auth)
	}
	// A content type with parameters is still JSON.
	if status, _ := (call{body: allowedBody, ctype: str("application/json; charset=utf-8")}).do(t, srv.URL); status != http.StatusOK {
		t.Errorf("application/json; charset=utf-8 = %d, want 200", status)
	}
}

// TestProxyRefusesEverythingElse (R3 Task 16e): a missing or wrong client
// token, a foreign Host header, a content type other than JSON, any other
// method, path, query id, extra field, raw SQL or malformed body is a 403
// with a fixed body; the admin API is never contacted; the refusal is
// counted by reason; and the log line names neither the body nor a token.
func TestProxyRefusesEverythingElse(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	admin := &fakeAdmin{body: `{"rows":[]}`}
	var logs bytes.Buffer
	srv := newProxy(t, admin, proxyOpts{logs: &logs})
	bound := strings.TrimPrefix(srv.URL, "http://")
	_, port, _ := strings.Cut(bound, ":")

	cases := []struct {
		name   string
		c      call
		reason string
	}{
		{"no token", call{body: allowedBody, auth: str("")}, "auth"},
		{"wrong token", call{body: allowedBody, auth: str("Bearer wrong-token")}, "auth"},
		{"token prefix", call{body: allowedBody, auth: str("Bearer " + clientToken[:len(clientToken)-1])}, "auth"},
		{"token plus", call{body: allowedBody, auth: str("Bearer " + clientToken + "x")}, "auth"},
		{"basic scheme", call{body: allowedBody, auth: str("Basic " + clientToken)}, "auth"},
		{"admin token", call{body: allowedBody, auth: str("Bearer " + adminToken)}, "auth"},
		{"rebinding host", call{body: allowedBody, host: str("attacker.example:" + port)}, "host"},
		{"other port", call{body: allowedBody, host: str("127.0.0.1:1")}, "host"},
		{"localhost alias", call{body: allowedBody, host: str("localhost:" + port)}, "host"},
		{"text plain", call{body: allowedBody, ctype: str("text/plain")}, "content_type"},
		{"form", call{body: allowedBody, ctype: str("application/x-www-form-urlencoded")}, "content_type"},
		{"no content type", call{body: allowedBody, ctype: str("")}, "content_type"},
		{"GET query", call{method: http.MethodGet}, "method"},
		{"PUT query", call{method: http.MethodPut, body: allowedBody}, "method"},
		{"DELETE invocation", call{method: http.MethodDelete, path: "/invocations/inv_1"}, "method"},
		{"POST deployments", call{path: "/deployments", body: `{"uri":"http://evil"}`}, "path"},
		{"POST query slash", call{path: "/query/", body: allowedBody}, "path"},
		{"POST query sub", call{path: "/query/paused_invocations", body: allowedBody}, "path"},
		{"POST query with params", call{path: "/query?x=1", body: allowedBody}, "path"},
		{"POST root", call{path: "/", body: allowedBody}, "path"},
		{"raw SQL", call{body: `{"query":"SELECT * FROM state"}`}, "body"},
		{"raw SQL plus id", call{body: `{"query_id":"paused_invocations","query":"SELECT 1"}`}, "body"},
		{"unknown id", call{body: `{"query_id":"all_state"}`}, "query_id"},
		{"empty id", call{body: `{"query_id":""}`}, "query_id"},
		{"id as SQL", call{body: `{"query_id":"` + strings.ReplaceAll(restatex.PausedInvocationsQuery, "'", "''") + `"}`}, "query_id"},
		{"two values", call{body: allowedBody + allowedBody}, "body"},
		{"empty body", call{}, "body"},
		{"not json", call{body: "paused_invocations"}, "body"},
		{"oversize", call{body: `{"query_id":"paused_invocations","pad":"` + strings.Repeat("x", 8<<10) + `"}`}, "body"},
	}
	for _, c := range cases {
		status, body := c.c.do(t, srv.URL)
		if status != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", c.name, status)
		}
		if strings.TrimSpace(body) != "forbidden" {
			t.Errorf("%s: body %q, want the fixed forbidden", c.name, body)
		}
	}
	if hits := admin.hits(); len(hits) != 0 {
		t.Fatalf("the admin API was contacted %d times for refused requests: %+v", len(hits), hits)
	}

	want := map[string]int64{}
	for _, c := range cases {
		want[c.reason]++
	}
	got := map[string]int64{}
	for _, p := range collect() {
		if p.Name == "agentruntime.restate.query_proxy.refused" {
			got[p.Labels["reason"]] += p.Value
		}
	}
	for reason, n := range want {
		if got[reason] != n {
			t.Errorf("refused{reason=%s} = %d, want %d (all %v)", reason, got[reason], n, got)
		}
	}
	out := logs.String()
	if strings.Count(out, "restate query proxy: refused") != len(cases) {
		t.Errorf("want one fixed refusal log line per request, got:\n%s", out)
	}
	for _, leak := range []string{"SELECT", adminToken, clientToken, "wrong-token", "attacker", "evil", "all_state", "inv_1"} {
		if strings.Contains(out, leak) {
			t.Errorf("refusal log carries %q:\n%s", leak, out)
		}
	}
}

// TestProxyCollapsesConcurrentRequests (review I1): concurrent valid
// requests make exactly one admin API call, and all get its answer.
func TestProxyCollapsesConcurrentRequests(t *testing.T) {
	t.Parallel()
	admin := &fakeAdmin{body: `{"rows":[]}`, delay: 300 * time.Millisecond}
	srv := newProxy(t, admin, proxyOpts{})
	const n = 20
	var wg sync.WaitGroup
	statuses := make([]int, n)
	bodies := make([]string, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses[i], bodies[i] = call{body: allowedBody}.do(t, srv.URL)
		}()
	}
	wg.Wait()
	for i := range n {
		if statuses[i] != http.StatusOK || bodies[i] != admin.body {
			t.Errorf("request %d = %d %q, want 200 and the answer", i, statuses[i], bodies[i])
		}
	}
	if hits := len(admin.hits()); hits != 1 {
		t.Errorf("%d concurrent requests made %d admin calls, want 1", n, hits)
	}
}

// TestProxyCachesAnswer (review I1): a good answer is reused for 30 s; a
// failed one is not cached.
func TestProxyCachesAnswer(t *testing.T) {
	t.Parallel()
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	admin := &fakeAdmin{status: http.StatusInternalServerError, body: `{}`}
	srv := newProxy(t, admin, proxyOpts{now: clk.Now})

	if status, _ := (call{body: allowedBody}).do(t, srv.URL); status != http.StatusBadGateway {
		t.Fatalf("admin 500 = %d, want 502", status)
	}
	admin.set(http.StatusOK, `{"rows":[]}`)
	for i := range 3 {
		if status, _ := (call{body: allowedBody}).do(t, srv.URL); status != http.StatusOK {
			t.Fatalf("request %d = %d, want 200", i, status)
		}
	}
	if hits := len(admin.hits()); hits != 2 {
		t.Fatalf("admin calls = %d, want 2 (the failure is not cached; the answer is)", hits)
	}
	clk.Advance(29 * time.Second)
	_, _ = call{body: allowedBody}.do(t, srv.URL)
	if hits := len(admin.hits()); hits != 2 {
		t.Errorf("admin calls 29 s later = %d, want still 2", hits)
	}
	clk.Advance(2 * time.Second)
	_, _ = call{body: allowedBody}.do(t, srv.URL)
	if hits := len(admin.hits()); hits != 3 {
		t.Errorf("admin calls 31 s later = %d, want 3", hits)
	}
}

// TestProxyUpstreamFailureIsOpaque: an admin error or redirect is a fixed 502;
// its body is not passed on and a redirect is never followed (the credential
// never goes to another address).
func TestProxyUpstreamFailureIsOpaque(t *testing.T) {
	t.Parallel()
	admin := &fakeAdmin{status: http.StatusInternalServerError, body: `{"message":"internal detail"}`}
	srv := newProxy(t, admin, proxyOpts{})
	status, body := call{body: allowedBody}.do(t, srv.URL)
	if status != http.StatusBadGateway || strings.Contains(body, "internal detail") {
		t.Errorf("admin 500 = %d %q, want an opaque 502", status, body)
	}

	elsewhere := &fakeAdmin{}
	other := httptest.NewServer(elsewhere)
	t.Cleanup(other.Close)
	redirecting := &fakeAdmin{redirect: other.URL + "/query"}
	srv2 := newProxy(t, redirecting, proxyOpts{})
	status, _ = call{body: allowedBody}.do(t, srv2.URL)
	if status != http.StatusBadGateway {
		t.Errorf("admin redirect = %d, want 502", status)
	}
	if n := len(elsewhere.hits()); n != 0 {
		t.Errorf("the proxy followed a redirect (%d requests elsewhere)", n)
	}
}

// TestNewProxyValidates: the admin URL must be an absolute http(s) URL with
// no userinfo, path, query or fragment, and the error never echoes it; the
// client token and the allowed hosts are required.
func TestNewProxyValidates(t *testing.T) {
	t.Parallel()
	good := restateadmin.ProxyConfig{AdminURL: "http://127.0.0.1:9070", ClientToken: "t", AllowedHosts: []string{"127.0.0.1:19071"}}
	for _, bad := range []string{"", "localhost:9070", "ftp://h:9070", "http://", "http://h:9070/x", "http://h:9070?a=b", "http://h:9070#f", "http://user:pw@h:9070", "http://user@h:9070"} {
		cfg := good
		cfg.AdminURL = bad
		_, err := restateadmin.NewProxy(cfg)
		if !errors.Is(err, restateadmin.ErrInvalidConfig) {
			t.Errorf("NewProxy(%q) = %v, want ErrInvalidConfig", bad, err)
		}
		if bad != "" && err != nil && (strings.Contains(err.Error(), bad) || strings.Contains(err.Error(), "pw")) {
			t.Errorf("NewProxy(%q) error echoes the URL: %v", bad, err)
		}
	}
	for _, ok := range []string{"http://127.0.0.1:9070", "https://restate-admin.internal:9070", "http://restate:9070/"} {
		cfg := good
		cfg.AdminURL = ok
		if _, err := restateadmin.NewProxy(cfg); err != nil {
			t.Errorf("NewProxy(%q) = %v, want nil", ok, err)
		}
	}
	noToken := good
	noToken.ClientToken = ""
	if _, err := restateadmin.NewProxy(noToken); !errors.Is(err, restateadmin.ErrInvalidConfig) {
		t.Errorf("NewProxy without a client token = %v, want ErrInvalidConfig", err)
	}
	noHosts := good
	noHosts.AllowedHosts = nil
	if _, err := restateadmin.NewProxy(noHosts); !errors.Is(err, restateadmin.ErrInvalidConfig) {
		t.Errorf("NewProxy without allowed hosts = %v, want ErrInvalidConfig", err)
	}
}

// TestValidateListenAddr (R3 Task 16e): the proxy binds only a loopback or
// private address on a numeric port 1-65535; an unspecified, public or
// link-local bind, a hostname other than localhost, or a missing, zero,
// named or out-of-range port is refused.
func TestValidateListenAddr(t *testing.T) {
	t.Parallel()
	ok := []string{"127.0.0.1:19071", "localhost:19071", "[::1]:19071", "10.1.2.3:19071", "172.16.0.5:1", "192.168.1.10:65535", "[fd00::1]:19071"}
	bad := []string{
		":19071", "0.0.0.0:19071", "[::]:19071", "8.8.8.8:19071", "[2001:4860::1]:19071", "169.254.1.1:19071",
		"[fe80::1]:19071", "restate-proxy.example.com:19071", "127.0.0.1", "", "100.64.0.1:19071",
		"127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:-1", "127.0.0.1:http", "127.0.0.1:", "127.0.0.1:+80", "127.0.0.1:0x50",
	}
	for _, a := range ok {
		if err := restateadmin.ValidateListenAddr(a); err != nil {
			t.Errorf("ValidateListenAddr(%q) = %v, want nil", a, err)
		}
	}
	for _, a := range bad {
		if err := restateadmin.ValidateListenAddr(a); !errors.Is(err, restateadmin.ErrInvalidConfig) {
			t.Errorf("ValidateListenAddr(%q) = %v, want ErrInvalidConfig", a, err)
		}
	}
}

// TestReadTokenFile (review M4): a token file must exist and hold a
// non-blank token; the error never carries the content.
func TestReadTokenFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if tok, err := restateadmin.ReadTokenFile("X_FILE", write("ok", "  tok-123\n")); err != nil || tok != "tok-123" {
		t.Errorf("ReadTokenFile(ok) = %q, %v; want tok-123", tok, err)
	}
	for name, path := range map[string]string{
		"unset":   "",
		"missing": filepath.Join(dir, "absent"),
		"empty":   write("empty", ""),
		"blank":   write("blank", " \n\t "),
	} {
		_, err := restateadmin.ReadTokenFile("X_FILE", path)
		if !errors.Is(err, restateadmin.ErrInvalidConfig) || !strings.Contains(err.Error(), "X_FILE") {
			t.Errorf("%s: err = %v, want ErrInvalidConfig naming X_FILE", name, err)
		}
	}
}
