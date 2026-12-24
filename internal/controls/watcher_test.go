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

func TestWatcherStaleOnKeysOnlyOutage(t *testing.T) {
	coreDev := testenv.NATSDevConfig(t)
	coreNC := coreDev.Connect(t, "runtime")
	coreJS, err := jetstream.New(coreNC)
	if err != nil {
		t.Fatal(err)
	}
	keysDev := testenv.NATSDevConfig(t)
	keysNC := keysDev.Connect(t, "runtime-keys")
	keysJS, err := jetstream.New(keysNC)
	if err != nil {
		t.Fatal(err)
	}
	js := natsx.RouteAccounts(coreJS, keysJS)
	opCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := natsx.EnsureStreams(opCtx, js, 1); err != nil {
		t.Fatalf("ensure streams: %v", err)
	}
	watchCtx, stopWatch := context.WithCancel(context.Background())
	t.Cleanup(stopWatch)
	w, err := NewWatcher(watchCtx, js)
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}
	waitReady(t, w, 5*time.Second)
	if w.StaleSeconds() != 0 {
		t.Fatal("watcher started stale before the outage")
	}
	// Shut down only the KEYS server, not the client: closing keysNC would
	// close the watch channels and let a CORE-pointing status watcher go stale
	// through an unrelated path. The reconnecting client leaves them open.
	keysDev.Server.Shutdown()
	if !coreNC.IsConnected() {
		t.Fatal("CORE disconnected during the KEYS-only outage")
	}
	if err := coreNC.FlushTimeout(time.Second); err != nil {
		t.Fatalf("CORE is not operational during the KEYS-only outage: %v", err)
	}
	waitFor(t, 10*time.Second, func() bool { return w.StaleSeconds() > 0 },
		"KEYS-only outage starts the controls stale clock")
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

// TestWatcherReadsAppCancelsBucket proves the watcher reads the app cancel
// records from app_cancels: an undecodable one there fails its tenant closed,
// both in the first snapshot (the Ready gate waits for app_cancels too) and
// when it arrives later, while an appcancel key left in controls by an older
// release is ignored.
func TestWatcherReadsAppCancelsBucket(t *testing.T) {
	t.Parallel()

	_, js := testenv.NATS(t)
	opCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	controlsKV, err := js.KeyValue(opCtx, natsx.KVControls)
	if err != nil {
		t.Fatalf("open controls bucket: %v", err)
	}
	cancelsKV, err := js.KeyValue(opCtx, natsx.KVAppCancels)
	if err != nil {
		t.Fatalf("open app_cancels bucket: %v", err)
	}
	early := tenancy.KeyFor("https://a.example", "early")
	late := tenancy.KeyFor("https://a.example", "late")
	orphan := tenancy.KeyFor("https://a.example", "orphan")
	if _, err := cancelsKV.Put(opCtx, appcontrols.CancelKey(early, "at_1", "mjti_1"), []byte("{not-json")); err != nil {
		t.Fatalf("put malformed cancel record: %v", err)
	}
	if _, err := controlsKV.Put(opCtx, appcontrols.CancelKey(orphan, "at_1", "mjti_1"), []byte("{not-json")); err != nil {
		t.Fatalf("put orphan cancel record: %v", err)
	}

	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	w, err := NewWatcher(ctx, js)
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}
	waitReady(t, w, 5*time.Second)

	if _, ok := w.Snapshot().Stopped(KindRuns, "", early, time.Now()); !ok {
		t.Fatal("an undecodable app_cancels record present at start did not fail its tenant closed")
	}
	if sw, ok := w.Snapshot().Stopped(KindRuns, "", orphan, time.Now()); ok {
		t.Fatalf("an appcancel key in controls was applied: %+v", sw)
	}
	if _, err := cancelsKV.Put(opCtx, appcontrols.CancelKey(late, "at_1", "mjti_1"), []byte("{not-json")); err != nil {
		t.Fatalf("put late malformed cancel record: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool {
		_, ok := w.Snapshot().Stopped(KindRuns, "", late, time.Now())
		return ok
	}, "a later undecodable app_cancels record fails its tenant closed")
}

// TestWatcherStaysStaleUntilBothSnapshotsLoad proves rebuilding the two-bucket
// snapshot never reports the previous snapshot as fresh. In particular, a
// gateway stays unready while the second bucket is still loading, then becomes
// fresh when both initial markers have installed the replacement atomically.
func TestWatcherStaysStaleUntilBothSnapshotsLoad(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	controlsUpdates := make(chan jetstream.KeyValueEntry)
	cancelsUpdates := make(chan jetstream.KeyValueEntry)
	w := &Watcher{ready: make(chan struct{}), staleSince: time.Now()}
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.consume(ctx,
			channelKeyWatcher{updates: controlsUpdates},
			channelKeyWatcher{updates: cancelsUpdates}, nil)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("watcher consume did not stop")
		}
	}()

	controlsUpdates <- nil
	if w.StaleSeconds() == 0 {
		t.Fatal("watcher became fresh after only the controls initial marker")
	}
	select {
	case <-w.Ready():
		t.Fatal("watcher became ready before app_cancels loaded")
	default:
	}

	cancelsUpdates <- nil
	waitFor(t, time.Second, func() bool { return w.StaleSeconds() == 0 },
		"staleness clears after both initial snapshots install")
	waitReady(t, w, time.Second)
}

type channelKeyWatcher struct {
	updates <-chan jetstream.KeyValueEntry
}

func (w channelKeyWatcher) Updates() <-chan jetstream.KeyValueEntry { return w.updates }
func (channelKeyWatcher) Stop() error                               { return nil }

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

// TestControlsActiveByKind proves agentruntime.controls.active counts the app
// stops in force by the §10 target kind only: a resumed stop, a timed stop past
// its end and a deleted stop do not count, and no label but kind is recorded.
func TestControlsActiveByKind(t *testing.T) {
	_, js := testenv.NATS(t)
	opCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	kv, err := js.KeyValue(opCtx, natsx.KVControls)
	if err != nil {
		t.Fatalf("open controls bucket: %v", err)
	}
	now := time.Now()
	put := func(key string, rec appcontrols.Record) {
		t.Helper()
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if _, err := kv.Put(opCtx, key, raw); err != nil {
			t.Fatalf("put app record: %v", err)
		}
	}
	stopped := appcontrols.Record{Seq: 1, State: appcontrols.StateStopped, Decided: now.Unix(), Version: 1}
	tk1 := tenancy.KeyFor("https://a.example", "t1")
	tk2 := tenancy.KeyFor("https://a.example", "t2")
	put(appcontrols.StopKey(tk1, "skill", "s1", "", ""), stopped)
	put(appcontrols.StopKey(tk2, "skill", "s1", "", ""), stopped)
	put(appcontrols.StopKey(tk1, "tool", "t1", "", ""), stopped)
	put(appcontrols.StopKey(tk1, "thread", "at_1", "", ""), stopped)
	put(appcontrols.StopKey(tk1, "tenant", "", "", ""), stopped)
	// Resumed and ended stops are not in force.
	put(appcontrols.StopKey(tk1, "run", "run_1", "", ""), appcontrols.Record{Seq: 2, State: appcontrols.StateResumed, Decided: now.Unix(), Version: 1})
	put(appcontrols.StopKey(tk1, "space", "sp_1", "", ""), appcontrols.Record{Seq: 1, State: appcontrols.StateStopped, Decided: now.Add(-time.Hour).Unix(), DurationSeconds: 60, Version: 1})
	// A timed stop still in force counts until its end.
	put(appcontrols.StopKey(tk2, "space", "sp_2", "", ""), appcontrols.Record{Seq: 1, State: appcontrols.StateStopped, Decided: now.Unix(), DurationSeconds: 600, Version: 1})

	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	w, err := NewWatcher(ctx, js)
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}
	waitReady(t, w, 5*time.Second)

	want := map[telemetry.ControlKind]int64{
		telemetry.ControlKindThread: 1, telemetry.ControlKindRun: 0, telemetry.ControlKindSpace: 1,
		telemetry.ControlKindSkill: 2, telemetry.ControlKindTool: 1, telemetry.ControlKindTenant: 1,
	}
	check := func(at time.Time, want map[telemetry.ControlKind]int64) {
		t.Helper()
		got := w.ControlsActive(at)
		for _, k := range telemetry.ControlKinds() {
			if got[k] != want[k] {
				t.Errorf("ControlsActive[%s] = %d, want %d (all: %v)", k, got[k], want[k], got)
			}
		}
	}
	check(now, want)
	// Past the timed stop's end it no longer counts.
	later := map[telemetry.ControlKind]int64{}
	for k, v := range want {
		later[k] = v
	}
	later[telemetry.ControlKindSpace] = 0
	check(now.Add(11*time.Minute), later)

	// Live updates: a resume and a delete take the stops out.
	put(appcontrols.StopKey(tk2, "skill", "s1", "", ""), appcontrols.Record{Seq: 2, State: appcontrols.StateResumed, Decided: now.Unix(), Version: 1})
	if err := kv.Delete(opCtx, appcontrols.StopKey(tk1, "tool", "t1", "", "")); err != nil {
		t.Fatalf("delete: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool {
		got := w.ControlsActive(now)
		return got[telemetry.ControlKindSkill] == 1 && got[telemetry.ControlKindTool] == 0
	}, "resume and delete reach the active count")

	// The gauge carries kind and nothing else.
	collect, restore := telemetry.InstallTestMetricReader()
	defer restore()
	unregister, err := telemetry.RegisterOpsGauges(func() telemetry.OpsSnapshot {
		return telemetry.OpsSnapshot{ControlsActive: w.ControlsActive(time.Now())}
	})
	if err != nil {
		t.Fatalf("RegisterOpsGauges: %v", err)
	}
	defer unregister()
	byKind := map[string]int64{}
	for _, p := range collect() {
		if p.Name != "agentruntime.controls.active" {
			continue
		}
		if len(p.Labels) != 1 || p.Labels["kind"] == "" {
			t.Errorf("controls.active labels = %v, want only kind", p.Labels)
		}
		byKind[p.Labels["kind"]] = p.Value
	}
	if byKind["skill"] != 1 || byKind["thread"] != 1 || byKind["tenant"] != 1 || byKind["tool"] != 0 {
		t.Errorf("controls.active = %v", byKind)
	}
	if len(byKind) != len(telemetry.ControlKinds()) {
		t.Errorf("controls.active has %d kinds (%v), want every §10 kind", len(byKind), byKind)
	}
}
