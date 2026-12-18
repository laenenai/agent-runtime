package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/apigw"
)

// docsStatus mounts the gateway the way run does for the given DOCS_ENABLED
// and returns the status of GET path.
func docsStatus(t *testing.T, path string) int {
	t.Helper()
	enabled, err := docsEnabled()
	if err != nil {
		t.Fatalf("docsEnabled: %v", err)
	}
	srv := httptest.NewServer(apigw.New(apigw.Config{Docs: enabled}, nil, nil))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatalf("build GET %s: %v", path, err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

var docsRoutes = []string{"/docs", "/docs/scalar.js", "/openapi.yaml", "/openapi.json"}

// TestDocsDisabled proves DOCS_ENABLED=false removes every docs route.
func TestDocsDisabled(t *testing.T) {
	t.Setenv("DOCS_ENABLED", "false")
	for _, path := range docsRoutes {
		if got := docsStatus(t, path); got != http.StatusNotFound {
			t.Errorf("DOCS_ENABLED=false: GET %s = %d, want 404", path, got)
		}
	}
}

// TestDocsEnabledByDefault proves an unset DOCS_ENABLED serves the reference.
func TestDocsEnabledByDefault(t *testing.T) {
	t.Setenv("DOCS_ENABLED", "")
	for _, path := range docsRoutes {
		if got := docsStatus(t, path); got != http.StatusOK {
			t.Errorf("DOCS_ENABLED unset: GET %s = %d, want 200", path, got)
		}
	}
}

// TestDocsEnabledMalformed proves a value that is not a boolean stops start-up
// rather than silently picking one.
func TestDocsEnabledMalformed(t *testing.T) {
	t.Setenv("DOCS_ENABLED", "maybe")
	if _, err := docsEnabled(); err == nil {
		t.Errorf("DOCS_ENABLED=maybe: no error")
	}
}

// TestProductionEnv proves RUNTIME_ENV selects the production checks and that a
// misspelling stops start-up instead of quietly running in development mode.
func TestProductionEnv(t *testing.T) {
	tests := []struct {
		value      string
		production bool
		wantErr    bool
	}{
		{value: "", production: false},
		{value: "development", production: false},
		{value: "dev", production: false},
		{value: "production", production: true},
		{value: "Production", production: true},
		{value: "prod", wantErr: true},
	}
	for _, tc := range tests {
		t.Setenv("RUNTIME_ENV", tc.value)
		production, err := productionEnv()
		if (err != nil) != tc.wantErr {
			t.Errorf("RUNTIME_ENV=%q: err = %v, wantErr %v", tc.value, err, tc.wantErr)
			continue
		}
		if production != tc.production {
			t.Errorf("RUNTIME_ENV=%q: production = %v, want %v", tc.value, production, tc.production)
		}
	}
}

// TestWatchMaxStreamsEnv proves WATCH_MAX_STREAMS_PER_ISSUER defaults to 500
// and refuses a malformed or non-positive value.
func TestWatchMaxStreamsEnv(t *testing.T) {
	tests := []struct {
		value   string
		want    int
		wantErr bool
	}{
		{value: "", want: apigw.DefaultWatchMaxStreamsPerIssuer},
		{value: "25", want: 25},
		{value: "0", wantErr: true},
		{value: "-1", wantErr: true},
		{value: "many", wantErr: true},
	}
	for _, tc := range tests {
		t.Setenv("WATCH_MAX_STREAMS_PER_ISSUER", tc.value)
		got, err := watchMaxStreamsFromEnv()
		if (err != nil) != tc.wantErr {
			t.Errorf("WATCH_MAX_STREAMS_PER_ISSUER=%q: err = %v, wantErr %v", tc.value, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("WATCH_MAX_STREAMS_PER_ISSUER=%q: cap = %d, want %d", tc.value, got, tc.want)
		}
	}
}
