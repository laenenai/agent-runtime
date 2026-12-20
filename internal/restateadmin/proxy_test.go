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
}

type recorded struct {
	method, path, auth, accept string
	body                       []byte
}

func (f *fakeAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.requests = append(f.requests, recorded{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Accept"), b})
	status, body, redirect := f.status, f.body, f.redirect
	f.mu.Unlock()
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

const adminToken = "admin-token-do-not-log"

func newProxy(t *testing.T, admin *fakeAdmin, logs *bytes.Buffer) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(admin)
	t.Cleanup(up.Close)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if logs != nil {
		logger = slog.New(slog.NewTextHandler(logs, nil))
	}
	p, err := restateadmin.NewProxy(restateadmin.ProxyConfig{
		AdminURL: up.URL,
		Token:    adminToken,
		Logger:   logger,
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv
}

func post(t *testing.T, url, contentType, body string) (int, string) {
	t.Helper()
	return do(t, http.MethodPost, url, contentType, body)
}

func do(t *testing.T, method, url, contentType, body string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// TestProxyForwardsAllowedQuery (R3 Task 16e): POST /query naming the
// allowed query id is forwarded to the admin API's POST /query as the fixed
// SQL, with JSON accepted and the admin credential, and the answer comes back.
func TestProxyForwardsAllowedQuery(t *testing.T) {
	t.Parallel()
	admin := &fakeAdmin{body: `{"rows":[{"target_service_name":"Thread","target_handler_name":"Send","paused":1}]}`}
	srv := newProxy(t, admin, nil)

	status, body := post(t, srv.URL+"/query", "application/json", `{"query_id":"paused_invocations"}`)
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
}

// TestProxyRefusesEverythingElse (R3 Task 16e): any other method, path,
// query id, extra field, raw SQL or malformed body is a 403 with a fixed
// body, the admin API is never contacted, the refusal is counted by reason,
// and the log line names neither the body nor the credential.
func TestProxyRefusesEverythingElse(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	admin := &fakeAdmin{body: `{"rows":[]}`}
	var logs bytes.Buffer
	srv := newProxy(t, admin, &logs)

	allowed := `{"query_id":"paused_invocations"}`
	cases := []struct {
		name, method, path, body string
		reason                   string
	}{
		{"GET query", http.MethodGet, "/query", "", "method"},
		{"PUT query", http.MethodPut, "/query", allowed, "method"},
		{"DELETE invocation", http.MethodDelete, "/invocations/inv_1", "", "method"},
		{"POST deployments", http.MethodPost, "/deployments", `{"uri":"http://evil"}`, "path"},
		{"POST query slash", http.MethodPost, "/query/", allowed, "path"},
		{"POST query sub", http.MethodPost, "/query/paused_invocations", allowed, "path"},
		{"POST query with params", http.MethodPost, "/query?x=1", allowed, "path"},
		{"POST root", http.MethodPost, "/", allowed, "path"},
		{"raw SQL", http.MethodPost, "/query", `{"query":"SELECT * FROM state"}`, "body"},
		{"raw SQL plus id", http.MethodPost, "/query", `{"query_id":"paused_invocations","query":"SELECT 1"}`, "body"},
		{"unknown id", http.MethodPost, "/query", `{"query_id":"all_state"}`, "query_id"},
		{"empty id", http.MethodPost, "/query", `{"query_id":""}`, "query_id"},
		{"id as SQL", http.MethodPost, "/query", `{"query_id":"` + strings.ReplaceAll(restatex.PausedInvocationsQuery, "'", "''") + `"}`, "query_id"},
		{"two values", http.MethodPost, "/query", allowed + allowed, "body"},
		{"empty body", http.MethodPost, "/query", "", "body"},
		{"not json", http.MethodPost, "/query", "paused_invocations", "body"},
		{"oversize", http.MethodPost, "/query", `{"query_id":"paused_invocations","pad":"` + strings.Repeat("x", 8<<10) + `"}`, "body"},
	}
	for _, c := range cases {
		status, body := do(t, c.method, srv.URL+c.path, "application/json", c.body)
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
	for _, leak := range []string{"SELECT", adminToken, "evil", "all_state", "inv_1"} {
		if strings.Contains(out, leak) {
			t.Errorf("refusal log carries %q:\n%s", leak, out)
		}
	}
}

// TestProxyUpstreamFailureIsOpaque: an admin error or redirect is a fixed 502;
// its body is not passed on and a redirect is never followed (the credential
// never goes to another address).
func TestProxyUpstreamFailureIsOpaque(t *testing.T) {
	t.Parallel()
	admin := &fakeAdmin{status: http.StatusInternalServerError, body: `{"message":"internal detail"}`}
	srv := newProxy(t, admin, nil)
	status, body := post(t, srv.URL+"/query", "application/json", `{"query_id":"paused_invocations"}`)
	if status != http.StatusBadGateway || strings.Contains(body, "internal detail") {
		t.Errorf("admin 500 = %d %q, want an opaque 502", status, body)
	}

	elsewhere := &fakeAdmin{}
	other := httptest.NewServer(elsewhere)
	t.Cleanup(other.Close)
	redirecting := &fakeAdmin{redirect: other.URL + "/query"}
	srv2 := newProxy(t, redirecting, nil)
	status, _ = post(t, srv2.URL+"/query", "application/json", `{"query_id":"paused_invocations"}`)
	if status != http.StatusBadGateway {
		t.Errorf("admin redirect = %d, want 502", status)
	}
	if n := len(elsewhere.hits()); n != 0 {
		t.Errorf("the proxy followed a redirect (%d requests elsewhere)", n)
	}
}

// TestNewProxyValidatesAdminURL: the admin URL must be an absolute http(s)
// URL with no path, query or fragment; the error never echoes it.
func TestNewProxyValidatesAdminURL(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"", "localhost:9070", "ftp://h:9070", "http://", "http://h:9070/x", "http://h:9070?a=b", "http://h:9070#f"} {
		_, err := restateadmin.NewProxy(restateadmin.ProxyConfig{AdminURL: bad})
		if !errors.Is(err, restateadmin.ErrInvalidConfig) {
			t.Errorf("NewProxy(%q) = %v, want ErrInvalidConfig", bad, err)
		}
		if bad != "" && err != nil && strings.Contains(err.Error(), bad) {
			t.Errorf("NewProxy(%q) error echoes the URL: %v", bad, err)
		}
	}
	for _, good := range []string{"http://127.0.0.1:9070", "https://restate-admin.internal:9070", "http://restate:9070/"} {
		if _, err := restateadmin.NewProxy(restateadmin.ProxyConfig{AdminURL: good}); err != nil {
			t.Errorf("NewProxy(%q) = %v, want nil", good, err)
		}
	}
}

// TestValidateListenAddr (R3 Task 16e): the proxy binds only a loopback or
// private address; an unspecified, public or link-local bind, or a hostname
// other than localhost, is refused.
func TestValidateListenAddr(t *testing.T) {
	t.Parallel()
	ok := []string{"127.0.0.1:19071", "localhost:19071", "[::1]:19071", "10.1.2.3:19071", "172.16.0.5:0", "192.168.1.10:19071", "[fd00::1]:19071", "127.0.0.1:0"}
	bad := []string{":19071", "0.0.0.0:19071", "[::]:19071", "8.8.8.8:19071", "[2001:4860::1]:19071", "169.254.1.1:19071", "[fe80::1]:19071", "restate-proxy.example.com:19071", "127.0.0.1", "", "100.64.0.1:19071"}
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
