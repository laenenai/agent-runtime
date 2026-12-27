package admin_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/admin"
	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/store/memstore"
)

const (
	whoamiPath = "/admin/v1/whoami"
	enrollPath = "/admin/v1/publisher-keys/enroll"
	revokePath = "/admin/v1/publisher-keys/revoke"
)

type testResponse struct {
	status int
	header http.Header
	body   string
}

func testApps() []config.App {
	return []config.App{
		{Name: "hdm", Issuer: "https://a.example"},
		{Name: "other", Issuer: "https://b.example"},
	}
}

func newTestConfig(pin string) (admin.Config, *memstore.Store) {
	registry := memstore.New()
	return admin.Config{
		Admins: []config.Admin{{
			Name: "alice", ClientCertSHA256: pin,
			Grants: map[string][]config.Role{"hdm": {config.RoleKeys}},
		}},
		Apps:   testApps(),
		Store:  registry,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    time.Now,
	}, registry
}

func newTestHandler(t *testing.T, cfg admin.Config) http.Handler {
	t.Helper()
	server, err := admin.NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer(): %v", err)
	}
	return server.Handler()
}

func performAdminRequest(t *testing.T, handler http.Handler, certificate tls.Certificate, method, path, body, contentType string) testResponse {
	t.Helper()
	request := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	request.TLS = &tls.ConnectionState{PeerCertificates: certTLSChain(certificate)}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	response := recorder.Result()
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return testResponse{status: response.StatusCode, header: response.Header, body: string(raw)}
}

func adminRequest(t *testing.T, handler http.Handler, certificate tls.Certificate, method, path, body string) testResponse {
	t.Helper()
	return performAdminRequest(t, handler, certificate, method, path, body, "application/json")
}

func certTLSChain(certificate tls.Certificate) []*x509.Certificate {
	return []*x509.Certificate{certificate.Leaf}
}

func assertResponse(t *testing.T, response testResponse, wantStatus int, wantBody string) {
	t.Helper()
	if response.status != wantStatus {
		t.Errorf("status = %d, want %d; body = %s", response.status, wantStatus, response.body)
	}
	if response.body != wantBody {
		t.Errorf("body = %q, want %q", response.body, wantBody)
	}
	assertResponseHeaders(t, response)
}

var requestIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func assertResponseHeaders(t *testing.T, response testResponse) {
	t.Helper()
	if got := response.header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := response.header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	if got := response.header.Get("x-request-id"); !requestIDPattern.MatchString(got) {
		t.Errorf("x-request-id = %q, want 32 lowercase hex characters", got)
	}
}

func TestWhoami(t *testing.T) {
	certificate, pin := apphosttest.NewClientCert(t)
	cfg, _ := newTestConfig(pin)
	cfg.Admins[0].Grants = map[string][]config.Role{
		"hdm": {config.RolePublish, config.RoleStop},
	}
	response := adminRequest(t, newTestHandler(t, cfg), certificate, http.MethodPost, whoamiPath, `{}`)
	assertResponse(t, response, http.StatusOK, `{"admin":"alice","grants":{"hdm":["publish","stop"]}}`)
}

func TestEveryAdminAnswerHasFreshRequestID(t *testing.T) {
	certificate, pin := apphosttest.NewClientCert(t)
	cfg, _ := newTestConfig(pin)
	handler := newTestHandler(t, cfg)
	const inbound = "0123456789abcdef0123456789abcdef"
	var previous string
	for range 2 {
		request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, whoamiPath, strings.NewReader(`{}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("x-request-id", inbound)
		request.TLS = &tls.ConnectionState{PeerCertificates: certTLSChain(certificate)}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		got := recorder.Header().Get("x-request-id")
		if !requestIDPattern.MatchString(got) {
			t.Fatalf("x-request-id = %q, want 32 lowercase hex characters", got)
		}
		if got == inbound {
			t.Fatal("admin endpoint echoed the inbound request id")
		}
		if got == previous {
			t.Fatal("admin endpoint reused a request id")
		}
		previous = got
	}
}
