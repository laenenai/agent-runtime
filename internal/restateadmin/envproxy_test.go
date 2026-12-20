package restateadmin_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/restateadmin"
	"github.com/laenenai/agent-runtime/internal/restateadmin/restateadmintest"
)

const envProxyChild = "RESTATEADMIN_ENVPROXY_CHILD"

// TestClientsIgnoreEnvProxy (review I2): neither the proxy's client (to the
// admin API, with the admin token) nor the exporter's client (to the proxy,
// with the client token) uses HTTP_PROXY or HTTPS_PROXY. net/http reads
// those variables once per process, so the clients run in a fresh child
// process with both set to a recording server; nothing of theirs may reach
// it. The child also sends one canary request through http.DefaultClient,
// which must reach the recorder, so the test cannot pass because the
// variables were ignored altogether.
func TestClientsIgnoreEnvProxy(t *testing.T) {
	if os.Getenv(envProxyChild) == "1" {
		envProxyChildRun(t)
		return
	}
	if testing.Short() {
		t.Skip("re-executes the test binary")
	}
	var mu sync.Mutex
	var seen []string
	recorder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Host+" auth="+r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = io.WriteString(w, "recorded")
	}))
	t.Cleanup(recorder.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestClientsIgnoreEnvProxy$", "-test.count=1", "-test.v") //nolint:gosec // re-executes this test binary
	env := []string{envProxyChild + "=1"}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(name, "HTTP_PROXY") || strings.EqualFold(name, "HTTPS_PROXY") || strings.EqualFold(name, "NO_PROXY") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "HTTP_PROXY="+recorder.URL, "HTTPS_PROXY="+recorder.URL)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	canary := 0
	for _, s := range seen {
		if strings.HasPrefix(s, "canary.invalid") {
			canary++
			continue
		}
		t.Errorf("a client went through the environment's proxy: %s", s)
	}
	if canary != 1 {
		t.Fatalf("the canary reached the recorder %d times, want 1: the child did not see the proxy variables\n%s", canary, out)
	}
}

// envProxyChildRun runs in the child: the proxy and the exporter each make
// one call to a non-loopback name (net/http never proxies loopback).
func envProxyChildRun(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := httptest.NewUnstartedServer(nil)
	p, err := restateadmin.NewProxy(restateadmin.ProxyConfig{
		AdminURL:     "http://restate-admin.invalid:9070",
		AdminToken:   adminToken,
		ClientToken:  clientToken,
		AllowedHosts: []string{srv.Listener.Addr().String()},
		Logger:       quiet,
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	srv.Config.Handler = p
	srv.Start()
	defer srv.Close()
	if status, _ := (call{body: allowedBody}).do(t, srv.URL); status != http.StatusBadGateway {
		t.Errorf("proxy to an unresolvable admin = %d, want 502", status)
	}

	e, err := restateadmin.NewExporter(restateadmin.ExporterConfig{
		ProxyURL: "https://restate-query-proxy.invalid:19071",
		CAFile:   restateadmintest.WriteCerts(t).CAFile,
		Token:    clientToken,
		Logger:   quiet,
	})
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	if err := e.Scrape(context.Background()); err == nil {
		t.Error("exporter scrape of an unresolvable proxy succeeded")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://canary.invalid/", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("canary through the environment's proxy: %v", err)
	}
	_ = res.Body.Close()
}
