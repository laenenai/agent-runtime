package restatequeryproxy_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/pflag"

	"github.com/laenenai/agent-runtime/internal/components/restatequeryproxy"
	"github.com/laenenai/agent-runtime/internal/restateadmin"
	"github.com/laenenai/agent-runtime/internal/serve"
	"github.com/laenenai/agent-runtime/internal/settings"
)

func flags(t *testing.T, c *restatequeryproxy.Component, args ...string) *pflag.FlagSet {
	t.Helper()
	fs := pflag.NewFlagSet("serve", pflag.ContinueOnError)
	if err := settings.Bind(fs, c.Settings()); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := fs.Parse(args); err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return fs
}

func shared(t *testing.T) *serve.Shared {
	t.Helper()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	s, err := serve.NewShared(context.Background(), serve.SharedOptions{})
	if err != nil {
		t.Fatalf("NewShared: %v", err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	return s
}

// tokenFile writes content to a 0600 file in the test's directory.
func tokenFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// freeAddr returns a loopback address with a port nothing listens on now.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// start configures and starts the component; it returns the start error.
func start(t *testing.T, args ...string) (serve.Running, error) {
	t.Helper()
	c := restatequeryproxy.New()
	if err := c.Configure(flags(t, c, args...)); err != nil {
		return nil, err
	}
	r, err := c.Start(context.Background(), shared(t))
	if r != nil {
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = r.Stop(ctx)
		})
	}
	return r, err
}

// TestProxyRefusesPublicOrUnspecifiedBind (R3 Task 16e): the component
// refuses to start on an unspecified or public address, or a port that is
// not 1-65535, before it listens.
func TestProxyRefusesPublicOrUnspecifiedBind(t *testing.T) {
	client := tokenFile(t, "client-token")
	for _, addr := range []string{"0.0.0.0:19071", ":19071", "[::]:19071", "8.8.8.8:19071", "127.0.0.1:0", "127.0.0.1:99999", "127.0.0.1:http"} {
		_, err := start(t, "--restate-query-proxy-addr", addr, "--restate-admin-url", "http://127.0.0.1:1",
			"--restate-query-proxy-token-file", client)
		if !errors.Is(err, restateadmin.ErrInvalidConfig) {
			t.Errorf("bind %q: err = %v, want ErrInvalidConfig", addr, err)
		}
	}
}

// TestProxyRequiresSettings (review I1, M4): the proxy will not start without
// the admin URL, without the client token file, with an empty client or admin
// token file, or with userinfo in the admin URL; no error names a token.
func TestProxyRequiresSettings(t *testing.T) {
	t.Setenv("RESTATE_ADMIN_URL", "")
	t.Setenv("RESTATE_QUERY_PROXY_TOKEN_FILE", "")
	client := tokenFile(t, "client-token-secret\n")
	empty := tokenFile(t, " \n\t")
	cases := map[string][]string{
		"no admin URL":       {"--restate-query-proxy-token-file", client},
		"no client token":    {"--restate-admin-url", "http://127.0.0.1:1"},
		"empty client token": {"--restate-admin-url", "http://127.0.0.1:1", "--restate-query-proxy-token-file", empty},
		"missing client token file": {
			"--restate-admin-url", "http://127.0.0.1:1", "--restate-query-proxy-token-file", filepath.Join(t.TempDir(), "absent"),
		},
		"empty admin token": {
			"--restate-admin-url", "http://127.0.0.1:1", "--restate-query-proxy-token-file", client,
			"--restate-admin-token-file", empty,
		},
		"userinfo in admin URL": {"--restate-admin-url", "http://op:hunter2@127.0.0.1:1", "--restate-query-proxy-token-file", client},
	}
	for name, args := range cases {
		_, err := start(t, append([]string{"--restate-query-proxy-addr", freeAddr(t)}, args...)...)
		if err == nil {
			t.Errorf("%s: the proxy started", name)
			continue
		}
		if strings.Contains(err.Error(), "client-token-secret") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: error names a secret: %v", name, err)
		}
	}
}

// TestProxyComponentServes: started on loopback with the admin URL, the
// admin token file and the client token file, the component forwards the
// allowed query from a client with the token and the bound Host, and refuses
// a request without the token or under another Host; it is Standalone.
func TestProxyComponentServes(t *testing.T) {
	var gotAuth atomic.Value
	var hits atomic.Int64
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotAuth.Store(r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, `{"rows":[]}`)
	}))
	t.Cleanup(admin.Close)

	c := restatequeryproxy.New()
	if !c.Standalone() || c.Name() != "restate-query-proxy" {
		t.Fatalf("name %q standalone %v", c.Name(), c.Standalone())
	}
	addr := freeAddr(t)
	r, err := start(t, "--restate-query-proxy-addr", addr, "--restate-admin-url", admin.URL,
		"--restate-admin-token-file", tokenFile(t, "file-token\n"),
		"--restate-query-proxy-token-file", tokenFile(t, "client-token\n"))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if got := r.(interface{ Addr() string }).Addr(); got != addr {
		t.Fatalf("bound %s, want %s", got, addr)
	}

	post := func(token, host string) int {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+addr+"/query", strings.NewReader(`{"query_id":"paused_invocations"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if host != "" {
			req.Host = host
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	if status := post("client-token", ""); status != http.StatusOK || gotAuth.Load() != "Bearer file-token" {
		t.Errorf("allowed query = %d with admin auth %v, want 200 and the admin token file's token", status, gotAuth.Load())
	}
	_, port, _ := net.SplitHostPort(addr)
	if p, _ := strconv.Atoi(port); p == 0 {
		t.Fatal("no port")
	}
	if status := post("", ""); status != http.StatusForbidden {
		t.Errorf("no client token = %d, want 403", status)
	}
	if status := post("client-token", "rebind.example:"+port); status != http.StatusForbidden {
		t.Errorf("foreign Host = %d, want 403", status)
	}
	if hits.Load() != 1 {
		t.Errorf("admin calls = %d, want 1", hits.Load())
	}
}
