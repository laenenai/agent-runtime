package restatequeryproxy_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

// TestProxyRefusesPublicOrUnspecifiedBind (R3 Task 16e): the component
// refuses to start on an unspecified or public address, before it listens.
func TestProxyRefusesPublicOrUnspecifiedBind(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", ":0", "[::]:0", "8.8.8.8:19071"} {
		c := restatequeryproxy.New()
		fs := flags(t, c, "--restate-query-proxy-addr", addr, "--restate-admin-url", "http://127.0.0.1:1")
		err := c.Configure(fs)
		if err == nil {
			var r serve.Running
			r, err = c.Start(context.Background(), shared(t))
			if r != nil {
				_ = r.Stop(context.Background())
			}
		}
		if !errors.Is(err, restateadmin.ErrInvalidConfig) {
			t.Errorf("bind %q: err = %v, want ErrInvalidConfig", addr, err)
		}
	}
}

// TestProxyRequiresAdminURL: the proxy will not start without the admin URL.
func TestProxyRequiresAdminURL(t *testing.T) {
	t.Setenv("RESTATE_ADMIN_URL", "")
	c := restatequeryproxy.New()
	if err := c.Configure(flags(t, c)); err == nil {
		_, err = c.Start(context.Background(), shared(t))
		if err == nil {
			t.Fatal("the proxy started with no admin URL")
		}
	}
}

// TestProxyComponentServes: started on loopback with the admin URL and a
// token file, the component forwards the allowed query with the token and
// refuses anything else, and it is Standalone.
func TestProxyComponentServes(t *testing.T) {
	var gotAuth atomic.Value
	var hits atomic.Int64
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotAuth.Store(r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, `{"rows":[]}`)
	}))
	t.Cleanup(admin.Close)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	c := restatequeryproxy.New()
	if !c.Standalone() || c.Name() != "restate-query-proxy" {
		t.Fatalf("name %q standalone %v", c.Name(), c.Standalone())
	}
	fs := flags(t, c, "--restate-query-proxy-addr", "127.0.0.1:0", "--restate-admin-url", admin.URL, "--restate-admin-token-file", tokenFile)
	if err := c.Configure(fs); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	r, err := c.Start(context.Background(), shared(t))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = r.Stop(ctx)
	})
	addr := r.(interface{ Addr() string }).Addr()

	res, err := http.Post("http://"+addr+"/query", "application/json", strings.NewReader(`{"query_id":"paused_invocations"}`)) //nolint:noctx // test
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || gotAuth.Load() != "Bearer file-token" {
		t.Errorf("allowed query = %d with auth %v, want 200 and the file's token", res.StatusCode, gotAuth.Load())
	}
	res, err = http.Get("http://" + addr + "/healthz") //nolint:noctx // test
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden || hits.Load() != 1 {
		t.Errorf("GET /healthz = %d (admin hits %d), want 403 and no admin call", res.StatusCode, hits.Load())
	}
}
