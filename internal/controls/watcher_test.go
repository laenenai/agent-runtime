package controls

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func TestWatcherLoadsAndFollows(t *testing.T) {
	t.Parallel()

	_, js := testenv.NATS(t)
	opCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	kv, err := js.KeyValue(opCtx, natsx.KVControls)
	if err != nil {
		t.Fatalf("open controls bucket: %v", err)
	}

	alpha := mustKey(t, KindTool, "alpha", tenancy.Key{})
	putSwitch(opCtx, t, kv, alpha, Switch{State: "stopped", Reason: "before start", By: "operator", At: time.Now()})

	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	w, err := NewWatcher(ctx, js)
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}
	waitReady(t, w, 5*time.Second)

	if sw, ok := w.Snapshot().Stopped(KindTool, "alpha", tenancy.Key{}, time.Now()); !ok || sw.Reason != "before start" {
		t.Fatalf("switch put before start: %+v, %v", sw, ok)
	}

	finance := tenancy.KeyFor("https://a.example", "finance")
	beta := mustKey(t, KindTool, "beta", finance)
	putSwitch(opCtx, t, kv, beta, Switch{State: "stopped", Reason: "after start", By: "operator", At: time.Now()})
	waitFor(t, 200*time.Millisecond, func() bool {
		_, ok := w.Snapshot().Stopped(KindTool, "beta", finance, time.Now())
		return ok
	}, "switch put after start becomes visible")

	if err := kv.Delete(opCtx, alpha); err != nil {
		t.Fatalf("delete alpha: %v", err)
	}
	waitFor(t, 200*time.Millisecond, func() bool {
		_, ok := w.Snapshot().Stopped(KindTool, "alpha", tenancy.Key{}, time.Now())
		return !ok
	}, "deleted switch disappears")
}

func TestWatcherKeepsLastKnownStateWhenDisconnected(t *testing.T) {
	t.Parallel()

	store := t.TempDir()
	srv := startServer(t, store, -1)
	t.Cleanup(srv.Shutdown)
	port := srv.Addr().(*net.TCPAddr).Port

	_, js := connectNATSWith(t, srv.ClientURL(), 2*time.Second)
	opCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := natsx.EnsureStreams(opCtx, js, 1); err != nil {
		t.Fatalf("ensure streams: %v", err)
	}
	kv, err := js.KeyValue(opCtx, natsx.KVControls)
	if err != nil {
		t.Fatalf("open controls bucket: %v", err)
	}

	alpha := mustKey(t, KindTool, "alpha", tenancy.Key{})
	putSwitch(opCtx, t, kv, alpha, Switch{State: "stopped", Reason: "before outage", By: "operator", At: time.Now()})

	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	w, err := NewWatcher(ctx, js)
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}
	waitReady(t, w, 5*time.Second)
	if _, ok := w.Snapshot().Stopped(KindTool, "alpha", tenancy.Key{}, time.Now()); !ok {
		t.Fatal("alpha missing before the outage")
	}

	srv.Shutdown()
	waitFor(t, 10*time.Second, func() bool { return w.StaleSeconds() > 0 }, "staleness grows after disconnect")
	if sw, ok := w.Snapshot().Stopped(KindTool, "alpha", tenancy.Key{}, time.Now()); !ok || sw.Reason != "before outage" {
		t.Fatalf("last known state dropped while disconnected: %+v, %v", sw, ok)
	}

	srv2 := startServer(t, store, port)
	t.Cleanup(srv2.Shutdown)
	_, js2 := connectNATS(t, srv2.ClientURL())
	kv2, err := js2.KeyValue(opCtx, natsx.KVControls)
	if err != nil {
		t.Fatalf("open controls bucket after restart: %v", err)
	}

	beta := mustKey(t, KindTool, "beta", tenancy.Key{})
	putSwitch(opCtx, t, kv2, beta, Switch{State: "stopped", Reason: "set during outage", By: "operator", At: time.Now()})
	if w.StaleSeconds() == 0 {
		t.Fatal("watcher reconnected before the switch was put; the test did not exercise an outage write")
	}

	waitFor(t, 10*time.Second, func() bool {
		_, ok := w.Snapshot().Stopped(KindTool, "beta", tenancy.Key{}, time.Now())
		return ok
	}, "switch set during the outage becomes visible after reconnect")
	if _, ok := w.Snapshot().Stopped(KindTool, "alpha", tenancy.Key{}, time.Now()); !ok {
		t.Fatal("alpha dropped after reconnect")
	}
	waitFor(t, 10*time.Second, func() bool { return w.StaleSeconds() == 0 }, "staleness returns to zero after reconnect")
}

// TestWatcherFailClosesOnUndecodableAppRecord proves a malformed app-control
// record in the shared controls bucket fails closed for its whole tenant key in
// the watcher snapshot and is counted.
func TestWatcherFailClosesOnUndecodableAppRecord(t *testing.T) {
	t.Parallel()
	collect, restore := telemetry.InstallTestMetricReader()
	defer restore()

	_, js := testenv.NATS(t)
	opCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	kv, err := js.KeyValue(opCtx, natsx.KVControls)
	if err != nil {
		t.Fatalf("open controls bucket: %v", err)
	}
	tk := tenancy.KeyFor("https://a.example", "t1")
	key := appcontrols.StopKey(tk, "tool", "guarded", "", "")
	if _, err := kv.Put(opCtx, key, []byte("{not-json")); err != nil {
		t.Fatalf("put malformed app record: %v", err)
	}

	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	w, err := NewWatcher(ctx, js)
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}
	waitReady(t, w, 5*time.Second)

	if sw, ok := w.Snapshot().Stopped(KindTool, "other", tk, time.Now()); !ok || sw.Reason != "record undecodable" {
		t.Fatalf("snapshot = %+v, %v; want the tenant failed closed", sw, ok)
	}
	if sw, ok := w.Snapshot().Stopped(KindRuns, "", tk, time.Now()); !ok {
		t.Fatalf("runs stop for the failed tenant = %+v, %v", sw, ok)
	}
	// The watcher knows the record's tenancy key but no app, so it counts the
	// refusal under the reserved label unknown, never an empty app.
	var count int64
	for _, p := range collect() {
		if p.Name != "agentruntime.app.refusals" || p.Labels["reason"] != "record_undecodable" {
			continue
		}
		if p.Labels["app"] != "unknown" {
			t.Errorf("record_undecodable app = %q, want unknown", p.Labels["app"])
		}
		count += p.Value
	}
	if count == 0 {
		t.Fatal("record_undecodable was not counted with app=unknown")
	}
}

func startServer(t *testing.T, storeDir string, port int) *natsserver.Server {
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

func connectNATS(t *testing.T, url string) (*nats.Conn, jetstream.JetStream) {
	return connectNATSWith(t, url, 50*time.Millisecond)
}

func connectNATSWith(t *testing.T, url string, wait time.Duration) (*nats.Conn, jetstream.JetStream) {
	t.Helper()
	nc, err := nats.Connect(url, nats.ReconnectWait(wait), nats.MaxReconnects(-1))
	if err != nil {
		t.Fatalf("connect %s: %v", url, err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatalf("jetstream: %v", err)
	}
	return nc, js
}

func mustKey(t *testing.T, kind Kind, name string, k tenancy.Key) string {
	t.Helper()
	key, err := Key(kind, name, k)
	if err != nil {
		t.Fatalf("Key(%q, %q, %q): %v", kind, name, k, err)
	}
	return key
}

func putSwitch(ctx context.Context, t *testing.T, kv jetstream.KeyValue, key string, sw Switch) {
	t.Helper()
	b, err := json.Marshal(sw)
	if err != nil {
		t.Fatalf("marshal switch: %v", err)
	}
	if _, err := kv.Put(ctx, key, b); err != nil {
		t.Fatalf("put %s: %v", key, err)
	}
}

func waitReady(t *testing.T, w *Watcher, d time.Duration) {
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
