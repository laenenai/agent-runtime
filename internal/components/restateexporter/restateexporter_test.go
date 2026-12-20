package restateexporter_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/pflag"

	"github.com/laenenai/agent-runtime/internal/components/restateexporter"
	"github.com/laenenai/agent-runtime/internal/components/restatequeryproxy"
	"github.com/laenenai/agent-runtime/internal/restateadmin"
	"github.com/laenenai/agent-runtime/internal/restateadmin/restateadmintest"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/serve"
	"github.com/laenenai/agent-runtime/internal/settings"
)

// bind registers every serve setting, as cmd/agent-runtime does: the proxy's
// and the exporter's share one flag set.
func bind(t *testing.T, args ...string) *pflag.FlagSet {
	t.Helper()
	fs := pflag.NewFlagSet("serve", pflag.ContinueOnError)
	all := append(restatequeryproxy.New().Settings(), restateexporter.New().Settings()...)
	if err := settings.Bind(fs, all); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := fs.Parse(args); err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return fs
}

// TestExporterRefusesAdminSettings (R3 Task 16e): the exporter knows only the
// proxy's URL; an admin setting in its environment or on its command line
// refuses the start.
func TestExporterRefusesAdminSettings(t *testing.T) {
	t.Run("env", func(t *testing.T) {
		t.Setenv("RESTATE_ADMIN_URL", "http://127.0.0.1:1")
		c := restateexporter.New()
		if err := c.Configure(bind(t)); !errors.Is(err, restatex.ErrAdminSettingPresent) {
			t.Errorf("Configure = %v, want ErrAdminSettingPresent", err)
		}
	})
	// A variable no flag reads is caught by the environment check alone.
	t.Run("env without a flag", func(t *testing.T) {
		t.Setenv("RESTATE_ADMIN_TOKEN", "x")
		c := restateexporter.New()
		if err := c.Configure(bind(t)); !errors.Is(err, restatex.ErrAdminSettingPresent) {
			t.Errorf("Configure = %v, want ErrAdminSettingPresent", err)
		}
	})
	t.Run("flag", func(t *testing.T) {
		c := restateexporter.New()
		if err := c.Configure(bind(t, "--restate-admin-url", "http://127.0.0.1:1")); !errors.Is(err, restatex.ErrAdminSettingPresent) {
			t.Errorf("Configure = %v, want ErrAdminSettingPresent", err)
		}
	})
}

// TestExporterComponentScrapes: started with a proxy URL and a short
// interval, the component polls the proxy until stopped, and it is
// Standalone.
func TestExporterComponentScrapes(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	var hits atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer client-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		hits.Add(1)
		_, _ = io.WriteString(w, `{"rows":[]}`)
	}))
	t.Cleanup(proxy.Close)

	c := restateexporter.New()
	if !c.Standalone() || c.Name() != "restate-exporter" {
		t.Fatalf("name %q standalone %v", c.Name(), c.Standalone())
	}
	if err := c.Configure(bind(t, "--restate-query-proxy-url", proxy.URL, "--restate-exporter-interval", "20ms",
		"--restate-query-proxy-token-file", writeToken(t, "client-token\n"))); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	shared, err := serve.NewShared(context.Background(), serve.SharedOptions{})
	if err != nil {
		t.Fatalf("NewShared: %v", err)
	}
	t.Cleanup(func() { _ = shared.Shutdown(context.Background()) })
	r, err := c.Start(context.Background(), shared)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for hits.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("only %d scrapes", hits.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := r.Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	}
}

func writeToken(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestExporterRequiresToken (review I1, M4): the exporter will not start
// without the client token file, or with an empty one.
func TestExporterRequiresToken(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("RESTATE_QUERY_PROXY_TOKEN_FILE", "")
	shared, err := serve.NewShared(context.Background(), serve.SharedOptions{})
	if err != nil {
		t.Fatalf("NewShared: %v", err)
	}
	t.Cleanup(func() { _ = shared.Shutdown(context.Background()) })
	for name, args := range map[string][]string{
		"no token file":    nil,
		"empty token file": {"--restate-query-proxy-token-file", writeToken(t, "\n  ")},
	} {
		c := restateexporter.New()
		err := c.Configure(bind(t, args...))
		if err == nil {
			var r serve.Running
			r, err = c.Start(context.Background(), shared)
			if r != nil {
				_ = r.Stop(context.Background())
			}
		}
		if err == nil {
			t.Errorf("%s: the exporter started", name)
		}
	}
}

// TestExporterTLSSettings (16e TLS): an https proxy URL needs
// RESTATE_QUERY_PROXY_CA_FILE; with it the exporter starts; plain http to a
// non-loopback proxy is refused.
func TestExporterTLSSettings(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	shared, err := serve.NewShared(context.Background(), serve.SharedOptions{})
	if err != nil {
		t.Fatalf("NewShared: %v", err)
	}
	t.Cleanup(func() { _ = shared.Shutdown(context.Background()) })
	token := writeToken(t, "client-token")
	ca := restateadmintest.WriteCerts(t, net.ParseIP("10.0.0.5")).CAFile
	for name, tc := range map[string]struct {
		args []string
		ok   bool
	}{
		"https without CA": {[]string{"--restate-query-proxy-url", "https://10.0.0.5:19071"}, false},
		"https with CA":    {[]string{"--restate-query-proxy-url", "https://10.0.0.5:19071", "--restate-query-proxy-ca-file", ca}, true},
		"http to private":  {[]string{"--restate-query-proxy-url", "http://10.0.0.5:19071"}, false},
	} {
		c := restateexporter.New()
		if err := c.Configure(bind(t, append(tc.args, "--restate-query-proxy-token-file", token)...)); err != nil {
			t.Fatalf("%s: Configure: %v", name, err)
		}
		r, err := c.Start(context.Background(), shared)
		if r != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = r.Stop(ctx)
			cancel()
		}
		if (err == nil) != tc.ok {
			t.Errorf("%s: Start = %v, want ok=%v", name, err, tc.ok)
		}
		if err != nil && !errors.Is(err, restateadmin.ErrInvalidConfig) {
			t.Errorf("%s: Start = %v, want ErrInvalidConfig", name, err)
		}
	}
}
