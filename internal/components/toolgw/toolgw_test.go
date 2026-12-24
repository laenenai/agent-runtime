package toolgw_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	component "github.com/laenenai/agent-runtime/internal/components/toolgw"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/serve"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolgw"
)

// TestServeToolgwHealth proves the toolgw component mounts its health endpoint
// and reports ready once the registry, controls and provider watches are fresh.
func TestServeToolgwHealth(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	nc, js := testenv.NATS(t)
	if _, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:  toolgw.KVProviders,
		History: 5,
		Storage: jetstream.FileStorage,
	}); err != nil {
		t.Fatalf("ensure tool_providers bucket: %v", err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(jwks.Close)

	addr := freeAddr(t)
	comp := component.New(component.Config{
		Addr:    addr,
		JWKSURL: jwks.URL,
		NATS: natsx.Options{
			URL:  nc.ConnectedUrl(),
			Name: "toolgw",
		},
		KeysNATS: natsx.Options{
			URL:  nc.ConnectedUrl(),
			Name: "toolgw-keys",
		},
	})
	if comp.Name() != "toolgw" {
		t.Fatalf("Name() = %q", comp.Name())
	}
	settings := comp.Settings()
	wantEnv := map[string]bool{
		"TOOLGW_ADDR":        false,
		"TOOLGW_JWKS_URL":    false,
		"NATS_URL":           false,
		"NATS_CA":            false,
		"NATS_USER":          false,
		"NATS_PASSWORD":      false,
		"NATS_CREDS":         false,
		"KEYS_NATS_USER":     false,
		"KEYS_NATS_PASSWORD": false,
		"KEYS_NATS_CREDS":    false,
	}
	for _, s := range settings {
		if _, ok := wantEnv[s.Env]; ok {
			wantEnv[s.Env] = true
		}
	}
	for env, found := range wantEnv {
		if !found {
			t.Errorf("component settings do not declare %s", env)
		}
	}

	errCh := make(chan error, 1)
	go func() { errCh <- serve.Run(ctx, []serve.Component{comp}) }()

	base := "http://" + addr
	eventually(t, "health endpoint ready", func() bool {
		res, err := httpGet(ctx, base+"/healthz", 500*time.Millisecond)
		if err != nil {
			return false
		}
		defer func() { _ = res.Body.Close() }()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode == http.StatusOK
	})
	for _, path := range []string{"/healthz", "/readyz"} {
		res, err := httpGet(ctx, base+path, 2*time.Second)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK || !strings.Contains(string(body), "ok") {
			t.Fatalf("GET %s = %d %q, want 200 ok", path, res.StatusCode, body)
		}
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("serve.Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve.Run did not return after cancel")
	}
}

func TestServeToolgwRequiresJWKS(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	nc, _ := testenv.NATS(t)
	comp := component.New(component.Config{
		Addr: freeAddr(t),
		NATS: natsx.Options{URL: nc.ConnectedUrl(), Name: "toolgw"},
	})
	errCh := make(chan error, 1)
	go func() { errCh <- serve.Run(ctx, []serve.Component{comp}) }()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("serve.Run succeeded without TOOLGW_JWKS_URL")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve.Run did not return")
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func httpGet(ctx context.Context, url string, timeout time.Duration) (*http.Response, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return (&http.Client{Timeout: timeout}).Do(req)
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("not within 5s: %s", what)
}
