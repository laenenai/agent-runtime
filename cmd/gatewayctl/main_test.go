package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"gopkg.in/yaml.v3"

	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// Paths to the dev gateway files, relative to this package's directory.
const (
	templatePath = "../../deploy/dev/agentgateway/config.tmpl.yaml"
	goldenPath   = "testdata/config.golden.yaml"
)

// TestRenderDenyList renders the real dev template from a set of switches and
// compares the result with a golden file. The fixture covers the cases that
// decide the list: a global tool, a tenant tool, the same tool stopped for
// another tenant, an expired tool, and switches that are not tools at all.
func TestRenderDenyList(t *testing.T) {
	t.Parallel()

	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("open controls bucket: %v", err)
	}

	now := time.Now()
	expired := now.Add(-time.Minute)
	putSwitch(ctx, t, kv, controls.KindTool, "mcp_tools_fx_convert", "", controls.Switch{
		State: "stopped", Reason: "global fx stop", By: "operator", At: now,
	})
	// Its mapped name sorts before the one above, so the fixture only comes
	// out sorted if DeniedTools sorts: Snapshot.All orders by scope first.
	putSwitch(ctx, t, kv, controls.KindTool, "mcp_notes_zebra_tool", "", controls.Switch{
		State: "stopped", Reason: "global zebra stop", By: "operator", At: now,
	})
	putSwitch(ctx, t, kv, controls.KindTool, "mcp_tools_time_now", "finance", controls.Switch{
		State: "stopped", Reason: "tenant time stop", By: "operator", At: now,
	})
	putSwitch(ctx, t, kv, controls.KindTool, "mcp_tools_fx_convert", "acme", controls.Switch{
		State: "stopped", Reason: "same tool, another tenant", By: "operator", At: now,
	})
	putSwitch(ctx, t, kv, controls.KindTool, "mcp_tools_fx_rates", "finance", controls.Switch{
		State: "stopped", Reason: "expired", By: "operator", At: now, Until: &expired,
	})
	putSwitch(ctx, t, kv, controls.KindTool, "python", "", controls.Switch{
		State: "stopped", Reason: "not an MCP tool", By: "operator", At: now,
	})
	putSwitch(ctx, t, kv, controls.KindModel, "zai-org/GLM-5.3", "", controls.Switch{
		State: "stopped", Reason: "not a tool", By: "operator", At: now,
	})
	putSwitch(ctx, t, kv, controls.KindSkill, "invoice-intake", "acme", controls.Switch{
		State: "stopped", Reason: "not a tool", By: "operator", At: now,
	})
	putSwitch(ctx, t, kv, controls.KindRuns, "", "acme", controls.Switch{
		State: "stopped", Reason: "not a tool", By: "operator", At: now,
	})

	watchCtx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	w, err := controls.NewWatcher(watchCtx, js)
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}
	waitReady(t, w, 5*time.Second)

	tmpl, err := parseTemplate(templatePath)
	if err != nil {
		t.Fatalf("parseTemplate(%s): %v", templatePath, err)
	}
	targets, err := gatewayTargets(tmpl)
	if err != nil {
		t.Fatalf("gatewayTargets: %v", err)
	}
	if want := []string{"notes", "tools"}; !slices.Equal(targets, want) {
		t.Fatalf("gatewayTargets = %v, want %v", targets, want)
	}

	denied := DeniedTools(w.Snapshot(), time.Now(), targets)
	want := []string{"fx_convert", "time_now", "zebra_tool"}
	if !slices.Equal(denied, want) {
		t.Errorf("DeniedTools = %v, want %v", denied, want)
	}
	got, err := RenderConfig(tmpl, denied)
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}
	golden, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden %s: %v", goldenPath, err)
	}
	if !bytes.Equal(got, golden) {
		t.Errorf("rendered config differs from %s;\n--- got ---\n%s\n--- want ---\n%s", goldenPath, got, golden)
	}
}

// TestRenderTracingWhenEnvSet proves the template renders the agentgateway
// tracing block only when the dev stack set the OTLP endpoint, and that the
// endpoint and header stay in the environment rather than the rendered file.
func TestRenderTracingWhenEnvSet(t *testing.T) {
	t.Setenv("AGENTGATEWAY_OTEL_ENDPOINT", "http://host.docker.internal:15080/api/default/v1/traces")
	tmpl, err := parseTemplate(templatePath)
	if err != nil {
		t.Fatalf("parseTemplate(%s): %v", templatePath, err)
	}
	got, err := RenderConfig(tmpl, nil)
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}
	var cfg struct {
		Config struct {
			Tracing *struct {
				RandomSampling any `yaml:"randomSampling"`
			} `yaml:"tracing"`
		} `yaml:"config"`
	}
	if err := yaml.Unmarshal(got, &cfg); err != nil {
		t.Fatalf("rendered config is not YAML: %v\n%s", err, got)
	}
	if cfg.Config.Tracing == nil || cfg.Config.Tracing.RandomSampling != true {
		t.Fatalf("rendered config has no tracing block with randomSampling: true:\n%s", got)
	}
	if bytes.Contains(got, []byte("Basic ")) {
		t.Errorf("rendered config carries the auth header:\n%s", got)
	}
}

// TestRuntimeNameToGatewayName pins the mapping between the name controls
// stores (the runtime's) and the name agentgateway authorizes on.
func TestRuntimeNameToGatewayName(t *testing.T) {
	t.Parallel()

	targets := []string{"notes", "tools", "tools_x"}
	tests := []struct {
		runtime string
		want    string
		ok      bool
	}{
		{runtime: "mcp_tools_fx_convert", want: "fx_convert", ok: true},
		{runtime: "mcp_notes_zebra_tool", want: "zebra_tool", ok: true},
		{runtime: "mcp_tools_time_now", want: "time_now", ok: true},
		// The longest target prefix wins: agentgateway applied "tools_x".
		{runtime: "mcp_tools_x_fx", want: "fx", ok: true},
		// A single-target gateway does not prefix at all.
		{runtime: "mcp_echo", want: "echo", ok: true},
		{runtime: "mcp_", ok: false},
		{runtime: "python", ok: false},
		{runtime: "fetch_url", ok: false},
		{runtime: "MCP_fx_convert", ok: false},
	}
	for _, tt := range tests {
		got, ok := RuntimeNameToGatewayName(tt.runtime, targets)
		if ok != tt.ok || got != tt.want {
			t.Errorf("RuntimeNameToGatewayName(%q) = %q, %v; want %q, %v", tt.runtime, got, ok, tt.want, tt.ok)
		}
	}
}

// TestAtomicWrite proves a concurrent reader sees a whole file, never a
// partially written one: the config is replaced by rename, not truncated in
// place.
func TestAtomicWrite(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	a := bytes.Repeat([]byte("A"), 1<<20)
	b := bytes.Repeat([]byte("B"), 1<<20)
	if err := writeAtomic(path, a); err != nil {
		t.Fatalf("initial writeAtomic: %v", err)
	}

	done := make(chan struct{})
	readErr := make(chan error, 1)
	var reader sync.WaitGroup
	reader.Add(1)
	go func() {
		defer reader.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			//nolint:gosec // the path is this test's own temporary file
			got, err := os.ReadFile(path)
			if err != nil {
				readErr <- fmt.Errorf("read: %w", err)
				return
			}
			if len(got) != len(a) {
				readErr <- fmt.Errorf("read %d bytes, want %d (partial file)", len(got), len(a))
				return
			}
			if !bytes.Equal(got, a) && !bytes.Equal(got, b) {
				readErr <- errors.New("read a file that is neither the old nor the new contents")
				return
			}
		}
	}()

	for i := 0; i < 20; i++ {
		if err := writeAtomic(path, b); err != nil {
			close(done)
			reader.Wait()
			t.Fatalf("writeAtomic(b): %v", err)
		}
		if err := writeAtomic(path, a); err != nil {
			close(done)
			reader.Wait()
			t.Fatalf("writeAtomic(a): %v", err)
		}
	}
	close(done)
	reader.Wait()
	select {
	case err := <-readErr:
		t.Fatal(err)
	default:
	}

	// A rename leaves no temporary file behind.
	leftovers, err := filepath.Glob(filepath.Join(dir, ".config.yaml.tmp-*"))
	if err != nil {
		t.Fatalf("glob leftovers: %v", err)
	}
	if len(leftovers) != 0 {
		t.Errorf("temporary files left behind: %v", leftovers)
	}
}

// TestCELListQuotesNames proves a tool name can only ever be a list element:
// quotes and backslashes are escaped, so a name cannot close the CEL string or
// the YAML scalar around it.
func TestCELListQuotesNames(t *testing.T) {
	t.Parallel()

	got := celList([]string{`a"b`, `a\b`, "plain"})
	want := `["a\"b", "a\\b", "plain"]`
	if got != want {
		t.Errorf("celList = %s, want %s", got, want)
	}
	if got := celList(nil); got != "[]" {
		t.Errorf("celList(nil) = %s, want []", got)
	}
}

// TestEnsureBaseline proves a fresh checkout gets a config to start from: the
// rendered config.yaml is not checked in, so gatewayctl writes the template
// rendered with an empty deny list when the file is missing, and keeps a file
// that already exists (it holds the last deny list).
func TestEnsureBaseline(t *testing.T) {
	t.Parallel()

	tmpl, err := parseTemplate(templatePath)
	if err != nil {
		t.Fatalf("parseTemplate(%s): %v", templatePath, err)
	}
	want, err := RenderConfig(tmpl, nil)
	if err != nil {
		t.Fatalf("RenderConfig: %v", err)
	}
	out := filepath.Join(t.TempDir(), "config.yaml")
	if err := ensureBaseline(tmpl, out); err != nil {
		t.Fatalf("ensureBaseline (missing file): %v", err)
	}
	got, err := os.ReadFile(filepath.Clean(out))
	if err != nil {
		t.Fatalf("read %s: %v", out, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("baseline = %s, want the empty-deny-list render %s", got, want)
	}

	existing := []byte("# the last rendered deny list\n")
	if err := os.WriteFile(out, existing, 0o600); err != nil {
		t.Fatalf("write %s: %v", out, err)
	}
	if err := ensureBaseline(tmpl, out); err != nil {
		t.Fatalf("ensureBaseline (existing file): %v", err)
	}
	if got, _ := os.ReadFile(filepath.Clean(out)); !bytes.Equal(got, existing) {
		t.Errorf("ensureBaseline replaced an existing config: %s", got)
	}
}

// TestHealthz proves the health endpoint is unhealthy until the first snapshot
// loads and again while the watch is disconnected.
func TestHealthz(t *testing.T) {
	t.Parallel()

	if code := healthCode(t, &controlHealth{}); code != http.StatusServiceUnavailable {
		t.Fatalf("healthz before the controls bucket is open = %d, want %d", code, http.StatusServiceUnavailable)
	}

	store := t.TempDir()
	srv := startNATS(t, store, -1)
	t.Cleanup(srv.Shutdown)

	nc, err := nats.Connect(srv.ClientURL(), nats.MaxReconnects(-1), nats.ReconnectWait(50*time.Millisecond))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatalf("jetstream: %v", err)
	}
	opCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := natsx.EnsureStreams(opCtx, js, 1); err != nil {
		t.Fatalf("ensure streams: %v", err)
	}

	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	w, err := controls.NewWatcher(ctx, js)
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}
	waitReady(t, w, 5*time.Second)

	health := &controlHealth{}
	health.set(w)
	if code := healthCode(t, health); code != http.StatusOK {
		t.Fatalf("healthz while connected = %d, want %d", code, http.StatusOK)
	}

	srv.Shutdown()
	waitFor(t, 10*time.Second, func() bool { return w.StaleSeconds() > 0 }, "staleness grows after disconnect")
	if code := healthCode(t, health); code != http.StatusServiceUnavailable {
		t.Errorf("healthz while disconnected = %d, want %d", code, http.StatusServiceUnavailable)
	}
}

func healthCode(t *testing.T, health *controlHealth) int {
	t.Helper()
	rec := httptest.NewRecorder()
	healthHandler(health).ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil))
	return rec.Code
}

func startNATS(t *testing.T, storeDir string, port int) *natsserver.Server {
	t.Helper()
	srv, err := natsserver.NewServer(&natsserver.Options{
		Host:      "127.0.0.1",
		Port:      port,
		JetStream: true,
		StoreDir:  storeDir,
		NoLog:     true,
		NoSigs:    true,
	})
	if err != nil {
		t.Fatalf("nats server: %v", err)
	}
	go srv.Start()
	if !srv.ReadyForConnections(10 * time.Second) {
		srv.Shutdown()
		t.Fatal("nats server not ready")
	}
	return srv
}

func putSwitch(ctx context.Context, t *testing.T, kv jetstream.KeyValue, kind controls.Kind, name, tenant string, sw controls.Switch) {
	t.Helper()
	k := tenancy.Key{}
	if tenant != "" {
		k = tenancy.KeyFor("https://dev.example", tenant)
	}
	key, err := controls.Key(kind, name, k)
	if err != nil {
		t.Fatalf("controls.Key(%q, %q, %q): %v", kind, name, k, err)
	}
	b, err := json.Marshal(sw)
	if err != nil {
		t.Fatalf("marshal switch: %v", err)
	}
	if _, err := kv.Put(ctx, key, b); err != nil {
		t.Fatalf("put %s: %v", key, err)
	}
}

func waitReady(t *testing.T, w *controls.Watcher, d time.Duration) {
	t.Helper()
	select {
	case <-w.Ready():
	case <-time.After(d):
		t.Fatalf("watcher not ready within %s", d)
	}
}

func waitFor(t *testing.T, d time.Duration, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for: %s", d, what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
