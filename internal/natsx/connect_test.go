package natsx_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/nats-io/nats.go"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestConnectRequiresTLS pins the client contract: a TLS listener is not
// trusted without its CA, and is trusted with it. natsx.Connect turns RootCAs
// into a TLS connection rather than silently sending plaintext.
func TestConnectRequiresTLS(t *testing.T) {
	t.Parallel()

	url, caFile := testenv.NATSTLS(t)

	if _, err := natsx.Connect(natsx.Options{URL: url, Name: "no-ca"}); err == nil {
		t.Fatal("Connect without the CA succeeded against a TLS server")
	}

	nc, err := natsx.Connect(natsx.Options{URL: url, Name: "with-ca", CAFile: caFile})
	if err != nil {
		t.Fatalf("Connect with the CA: %v", err)
	}
	t.Cleanup(nc.Close)
	if !nc.IsConnected() {
		t.Fatal("connection is not connected after Connect")
	}
}

// TestRuntimeCannotWriteControls runs the real dev nats.conf: the runtime may
// watch the controls bucket (its kill-switch watcher), but only the API
// gateway may write it.
func TestRuntimeCannotWriteControls(t *testing.T) {
	dev := testenv.NATSDevConfig(t)

	t.Run("watch controls is allowed", func(t *testing.T) {
		nc := dev.Connect(t, "runtime-keys")
		sub, err := nc.SubscribeSync("$KV.controls.>")
		if err != nil {
			t.Fatalf("subscribe controls: %v", err)
		}
		defer func() { _ = sub.Unsubscribe() }()
		if _, err := sub.NextMsg(200 * time.Millisecond); !errors.Is(err, nats.ErrTimeout) {
			t.Fatalf("subscribe controls: err = %v, want timeout (allowed, no messages)", err)
		}
	})

	t.Run("put controls is denied", func(t *testing.T) {
		nc := dev.Connect(t, "runtime")
		if err := nc.Publish("run.test.events", []byte("allowed")); err != nil {
			t.Fatalf("publish run event: %v", err)
		}
		if err := nc.FlushTimeout(2 * time.Second); err != nil {
			t.Fatalf("flush run event: %v", err)
		}
		if err := nc.LastError(); err != nil {
			t.Fatalf("runtime publish to a run subject was denied: %v", err)
		}
		for _, identity := range []string{"runtime", "runtime-keys"} {
			t.Run(identity, func(t *testing.T) {
				nc := dev.Connect(t, identity)
				if err := nc.Publish("$KV.controls.tool.fx_convert", []byte("stopped")); err != nil {
					t.Fatalf("publish controls: %v", err)
				}
				_ = nc.FlushTimeout(2 * time.Second)
				if !isPermissionViolation(nc.LastError()) {
					t.Fatalf("%s put to controls: error = %v, want permission violation", identity, nc.LastError())
				}
			})
		}
	})
}

// TestNodeUserCannotReadOtherNodes pins the per-node identity boundary: a node
// may address its own command, result and heartbeat subjects, and nothing
// belonging to another node.
func TestNodeUserCannotReadOtherNodes(t *testing.T) {
	dev := testenv.NATSDevConfig(t)

	t.Run("subscribe another node", func(t *testing.T) {
		nc := dev.Connect(t, "node-a")

		own, err := nc.SubscribeSync("sandbox.node.a.s1.cmd")
		if err != nil {
			t.Fatalf("subscribe own command subject: %v", err)
		}
		defer func() { _ = own.Unsubscribe() }()
		assertSubscribeAllowed(t, own)

		assertSubscribeDenied(t, nc, "sandbox.node.b.>")
	})

	t.Run("publish another node's results", func(t *testing.T) {
		nc := dev.Connect(t, "node-a")

		if err := nc.Publish("sandbox.results.a.s1", []byte("ok")); err != nil {
			t.Fatalf("publish own results: %v", err)
		}
		if err := nc.FlushTimeout(2 * time.Second); err != nil {
			t.Fatalf("flush own results: %v", err)
		}
		if err := nc.LastError(); err != nil {
			t.Fatalf("node-a publish to its own results was denied: %v", err)
		}

		assertPublishDenied(t, dev, "node-a", "sandbox.results.b.s1")
	})
}

// TestNodeCannotReadEventsOrAudit proves a sandbox node cannot use JetStream to
// leave its own work: no stream info, point read or consumer on the run-event
// and audit streams, and no subscription to their subjects.
func TestNodeCannotReadEventsOrAudit(t *testing.T) {
	dev := testenv.NATSDevConfig(t)

	for _, subject := range []string{
		"$JS.API.STREAM.INFO.RUN_EVENTS",
		"$JS.API.STREAM.MSG.GET.RUN_EVENTS",
		"$JS.API.DIRECT.GET.RUN_EVENTS",
		"$JS.API.CONSUMER.CREATE.RUN_EVENTS.node-a",
		"$JS.API.STREAM.INFO.AUDIT_EVENTS",
		"$JS.API.STREAM.MSG.GET.AUDIT_EVENTS",
		"$JS.API.DIRECT.GET.AUDIT_EVENTS",
		"$JS.API.CONSUMER.CREATE.AUDIT_EVENTS.node-a",
	} {
		subject := subject
		t.Run(subject, func(t *testing.T) {
			assertPublishDenied(t, dev, "node-a", subject)
		})
	}

	for _, subject := range []string{"run.>", "audit.>"} {
		subject := subject
		t.Run("subscribe "+subject, func(t *testing.T) {
			assertSubscribeDenied(t, dev.Connect(t, "node-a"), subject)
		})
	}
}

// TestNodeCannotDeleteOrPurgeStreams proves a node cannot change or remove
// JetStream state, only publish its own results.
func TestNodeCannotDeleteOrPurgeStreams(t *testing.T) {
	dev := testenv.NATSDevConfig(t)

	for _, subject := range []string{
		"$JS.API.STREAM.CREATE.SANDBOX_RESULTS",
		"$JS.API.STREAM.UPDATE.SANDBOX_RESULTS",
		"$JS.API.STREAM.DELETE.SANDBOX_RESULTS",
		"$JS.API.STREAM.PURGE.SANDBOX_RESULTS",
		"$JS.API.CONSUMER.DELETE.SANDBOX_SESSIONS.sandboxd",
	} {
		subject := subject
		t.Run(subject, func(t *testing.T) {
			assertPublishDenied(t, dev, "node-a", subject)
		})
	}
}

// TestNodeCannotTouchControls proves a compromised node cannot read or write
// kill switches, directly or through the JetStream API.
func TestNodeCannotTouchControls(t *testing.T) {
	dev := testenv.NATSDevConfig(t)

	for _, subject := range []string{
		"$KV.controls.tool.fx_convert",
		"$JS.API.STREAM.INFO.KV_controls",
		"$JS.API.STREAM.MSG.GET.KV_controls",
		"$JS.API.DIRECT.GET.KV_controls",
		"$JS.API.CONSUMER.CREATE.KV_controls.node-a",
	} {
		subject := subject
		t.Run(subject, func(t *testing.T) {
			assertPublishDenied(t, dev, "node-a", subject)
		})
	}
	t.Run("subscribe", func(t *testing.T) {
		assertSubscribeDenied(t, dev.Connect(t, "node-a"), "$KV.controls.>")
	})
}

// TestNodeCannotReadOtherInbox proves inbox isolation: every client gets an
// inbox under its own identity and cannot subscribe to another identity's
// inbox or the shared _INBOX.> wildcard.
func TestNodeCannotReadOtherInbox(t *testing.T) {
	dev := testenv.NATSDevConfig(t)

	nc := dev.Connect(t, "node-a")
	if got := nc.NewRespInbox(); !strings.HasPrefix(got, "_INBOX.node-a.") {
		t.Fatalf("resp inbox = %q, want prefix _INBOX.node-a.", got)
	}

	assertSubscribeDenied(t, dev.Connect(t, "node-a"), "_INBOX.node-b.>")
	assertSubscribeDenied(t, dev.Connect(t, "node-a"), "_INBOX.>")

	own, err := dev.Connect(t, "node-a").SubscribeSync("_INBOX.node-a.>")
	if err != nil {
		t.Fatalf("subscribe own inbox: %v", err)
	}
	defer func() { _ = own.Unsubscribe() }()
	assertSubscribeAllowed(t, own)
}

func assertPublishDenied(t *testing.T, dev *testenv.DevConfig, username, subject string) {
	t.Helper()
	nc := dev.Connect(t, username)
	if err := nc.Publish(subject, []byte("denied")); err != nil {
		t.Fatalf("publish %s: %v", subject, err)
	}
	_ = nc.FlushTimeout(2 * time.Second)
	if !isPermissionViolation(nc.LastError()) {
		t.Fatalf("publish %s: error = %v, want permission violation", subject, nc.LastError())
	}
}

func assertSubscribeDenied(t *testing.T, nc *nats.Conn, subject string) {
	t.Helper()
	sub, err := nc.SubscribeSync(subject)
	if err != nil {
		if isPermissionViolation(err) {
			return
		}
		t.Fatalf("subscribe %s: %v", subject, err)
	}
	defer func() { _ = sub.Unsubscribe() }()
	if _, err := sub.NextMsg(2 * time.Second); !isPermissionViolation(err) {
		t.Fatalf("subscribe %s: err = %v, want permission violation", subject, err)
	}
}

func assertSubscribeAllowed(t *testing.T, sub *nats.Subscription) {
	t.Helper()
	if _, err := sub.NextMsg(150 * time.Millisecond); !errors.Is(err, nats.ErrTimeout) {
		t.Fatalf("subscribe %s: err = %v, want timeout (allowed)", sub.Subject, err)
	}
}

func isPermissionViolation(err error) bool {
	return err != nil && (errors.Is(err, nats.ErrPermissionViolation) ||
		strings.Contains(strings.ToLower(err.Error()), "permissions violation"))
}

// TestNodeCanDoItsWork proves the least-privilege rules still let a node do
// its job against the real dev nats.conf: stream live output on its own
// subject, and read and write a tenant's workspace object store (staging,
// archives, exports). NATS wildcards match whole tokens only, so a rule such
// as "OBJ_ws-*" would silently match nothing; this test catches that.
func TestNodeCanDoItsWork(t *testing.T) {
	for _, config := range []struct {
		name string
		dev  func(*testing.T) *testenv.DevConfig
	}{{"dev", testenv.NATSDevConfig}, {"lab", testenv.NATSLabConfig}} {
		t.Run(config.name, func(t *testing.T) {
			testNodeCanDoItsWork(t, config.dev(t))
		})
	}
}

func testNodeCanDoItsWork(t *testing.T, dev *testenv.DevConfig) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// The runtime's routed pair creates the tenant bucket and its thread key in
	// their respective accounts; the node only uses the workspace in CORE.
	_, rjs := dev.Core(t)
	tenantKey := tenancy.KeyFor("https://issuer.test", "t1")
	coreStore, err := natsx.WorkspaceBucket(ctx, rjs, tenantKey, testKeys(t))
	if err != nil {
		t.Fatalf("runtime creates the tenant's workspace bucket: %v", err)
	}

	nc := dev.Connect(t, "node-a")
	if err := nc.Publish("sandbox.node.a.s1.out", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := nc.FlushTimeout(2 * time.Second); err != nil || nc.LastError() != nil {
		t.Fatalf("node-a publishing its own output: flush=%v last=%v", err, nc.LastError())
	}

	// The backstop's archive confirmation: the node may subscribe to its
	// own archived subject, and the runtime — alone — may publish there
	// (the permission tests deny every other identity). The node holds an
	// expired sandbox's VM alive until this confirmation arrives.
	archivedSub, err := nc.SubscribeSync(proto.SubjArchived("a", "s1"))
	if err != nil {
		t.Fatalf("node-a subscribing to its archive confirmations: %v", err)
	}
	t.Cleanup(func() { _ = archivedSub.Unsubscribe() })
	assertSubscribeAllowed(t, archivedSub)
	runtimeNC, _ := dev.Core(t)
	if err := runtimeNC.Publish(proto.SubjArchived("a", "s1"), []byte("claim1")); err != nil {
		t.Fatal(err)
	}
	if err := runtimeNC.FlushTimeout(2 * time.Second); err != nil || runtimeNC.LastError() != nil {
		t.Fatalf("runtime publishing an archive confirmation: flush=%v last=%v", err, runtimeNC.LastError())
	}
	if m, err := archivedSub.NextMsg(5 * time.Second); err != nil || string(m.Data) != "claim1" {
		t.Fatalf("node-a receiving the archive confirmation: msg=%v err=%v", m, err)
	}

	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	store, err := js.ObjectStore(ctx, "ws-"+tenantKey.String())
	if err != nil {
		t.Fatalf("node-a opening the tenant's workspace bucket: %v", err)
	}
	base, err := natsx.WorkspaceBucket(ctx, js, tenantKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := coreStore.ThreadKey(ctx, "s1")
	if err != nil {
		t.Fatal(err)
	}
	view, err := base.WithSessionKey("s1", "claim1", dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	first, err := view.Put(ctx, tenantKey, "s1", "outputs/s1/j1.log", strings.NewReader("hello"))
	if err != nil {
		t.Fatalf("node-a staging an object: %v", err)
	}
	if _, err := store.GetInfo(ctx, "outputs/s1/j1.log"); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("node-a exposed metadata before runtime finalization: %v", err)
	}
	if err := coreStore.FinalizeStaged(ctx, tenantKey, "s1", "claim1", first.Staged); err != nil {
		t.Fatalf("runtime finalizes first object: %v", err)
	}
	read := func(name string) string {
		t.Helper()
		rc, err := view.Get(ctx, tenantKey, "s1", name)
		if err != nil {
			t.Fatalf("node-a opening an object: %v", err)
		}
		got, err := io.ReadAll(rc)
		if closeErr := rc.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			t.Fatalf("node-a reading an object: %v", err)
		}
		return string(got)
	}
	if got := read("outputs/s1/j1.log"); got != "hello" {
		t.Fatalf("node-a reading an object: %q", got)
	}
	// A follow-up run re-archives the workspace under the same name. Only the
	// runtime replaces the current pointer and removes the previous body.
	second, err := view.Put(ctx, tenantKey, "s1", "outputs/s1/j1.log", strings.NewReader("again"))
	if err != nil {
		t.Fatalf("node-a staging a replacement: %v", err)
	}
	if err := coreStore.FinalizeStaged(ctx, tenantKey, "s1", "claim1", second.Staged); err != nil {
		t.Fatalf("runtime finalizes replacement: %v", err)
	}
	if got := read("outputs/s1/j1.log"); got != "again" {
		t.Fatalf("node-a reading an overwritten object: %q", got)
	}
	if err := nc.FlushTimeout(2 * time.Second); err != nil || nc.LastError() != nil {
		t.Fatalf("node-a object-store housekeeping: flush=%v last=%v", err, nc.LastError())
	}

	// A large object proves direct chunk iteration remains bounded and correct
	// without the read-consumer delete permission removed by write-once stores.
	big := bytes.Repeat([]byte("0123456789abcdef"), 1<<20) // 16 MiB
	if _, err := coreStore.Put(ctx, tenantKey, "s1", "uploads/s1/big.bin", bytes.NewReader(big)); err != nil {
		t.Fatalf("runtime stores a large object: %v", err)
	}
	if gotBig := []byte(read("uploads/s1/big.bin")); !bytes.Equal(gotBig, big) {
		t.Fatalf("node-a reading a 16 MiB object: %d bytes", len(gotBig))
	}
	if err := nc.FlushTimeout(2 * time.Second); err != nil || nc.LastError() != nil {
		t.Fatalf("node-a large read: flush=%v last=%v", err, nc.LastError())
	}
}

// TestNodeDeniedOnEveryNonObjectStream guards future streams too: every
// stream the runtime creates that is not a workspace object store must be
// closed to nodes.
func TestNodeDeniedOnEveryNonObjectStream(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	for _, stream := range []string{"RUN_EVENTS", "AUDIT_EVENTS", "SANDBOX_RESULTS", "KV_controls", "KV_app_cancels", "KV_token_jti"} {
		for _, api := range []string{"STREAM.INFO.", "STREAM.MSG.GET.", "DIRECT.GET.", "CONSUMER.CREATE.", "STREAM.PURGE.", "STREAM.DELETE.", "CONSUMER.DELETE."} {
			subject := "$JS.API." + api + stream
			if api == "CONSUMER.CREATE." || api == "CONSUMER.DELETE." {
				subject += ".node-a"
			}
			t.Run(subject, func(t *testing.T) { assertPublishDenied(t, dev, "node-a", subject) })
		}
	}
}

// TestRuntimeAppControlPermissions runs the real dev nats.conf: the runtime's
// AppControl/Cancel writes its cancel records into app_cancels through the
// same appcontrols store it uses in production; the controls bucket is the
// API gateway's alone, so the runtime is refused on every key there (the
// original guardrail subject, a prefix no one uses yet, and each kind of
// gateway record); and the runtime's controls watcher still reads both
// buckets.
func TestRuntimeAppControlPermissions(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	_, js := dev.Core(t)
	tk := tenancy.KeyFor("https://issuer.test", "t1")

	store, err := appcontrols.Open(ctx, js)
	if err != nil {
		t.Fatalf("appcontrols.Open: %v", err)
	}
	now := time.Now()
	res, err := store.ApplyCancel(ctx, tk, "at_1", appauth.ControlCommand{
		Iss: "https://issuer.test", Tenant: "t1", Action: "cancel_run",
		Target: appauth.ControlTarget{Kind: "thread", ID: "thr_1", MJTI: "mjti_1"},
		Seq:    1, Decided: now.Unix(),
	}, now)
	if err != nil || res != appcontrols.Applied {
		t.Fatalf("runtime ApplyCancel = %q, %v; want applied", res, err)
	}
	cancels, err := js.KeyValue(ctx, natsx.KVAppCancels)
	if err != nil {
		t.Fatalf("open app_cancels: %v", err)
	}
	if _, err := cancels.Get(ctx, appcontrols.CancelKey(tk, "at_1", "mjti_1")); err != nil {
		t.Fatalf("the cancel record is not in app_cancels: %v", err)
	}

	for _, identity := range []string{"runtime", "runtime-keys"} {
		t.Run(identity, func(t *testing.T) {
			for _, subject := range []string{
				"$KV.controls.tool.fx_convert",
				"$KV.controls.futureprefix.x",
				"$KV.controls.appcancel." + tk.String() + ".at_1.mjti_2",
				"$KV.controls.app." + tk.String() + ".thread.thr_1._._",
				"$KV.controls.global.runs",
				"$KV.controls.tenant." + tk.String() + ".runs",
				"$KV.issuers.probe",
			} {
				t.Run("deny "+subject, func(t *testing.T) {
					assertPublishDenied(t, dev, identity, subject)
				})
			}
		})
	}

	t.Run("the runtime's controls watcher reads both buckets", func(t *testing.T) {
		apigwJS, err := jetstream.New(dev.Connect(t, "gateway-keys"))
		if err != nil {
			t.Fatal(err)
		}
		gwKV, err := apigwJS.KeyValue(ctx, natsx.KVControls)
		if err != nil {
			t.Fatal(err)
		}
		globalTool, err := controls.Key(controls.KindTool, "fx_convert", tenancy.Key{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := gwKV.Put(ctx, globalTool, []byte(`{"state":"stopped","reason":"probe","by":"op"}`)); err != nil {
			t.Fatalf("apigw puts a switch: %v", err)
		}
		stopped := tenancy.KeyFor("https://issuer.test", "t2")
		if _, err := gwKV.Put(ctx, appcontrols.StopKey(stopped, "tool", "x", "", ""), []byte("{not-json")); err != nil {
			t.Fatalf("apigw puts an app stop record: %v", err)
		}
		failed := tenancy.KeyFor("https://issuer.test", "t3")
		if _, err := cancels.Put(ctx, appcontrols.CancelKey(failed, "at_1", "mjti_1"), []byte("{not-json")); err != nil {
			t.Fatalf("runtime puts a cancel record: %v", err)
		}
		wctx, wcancel := context.WithCancel(ctx)
		defer wcancel()
		w, err := controls.NewWatcher(wctx, js)
		if err != nil {
			t.Fatalf("runtime NewWatcher: %v", err)
		}
		select {
		case <-w.Ready():
		case <-time.After(10 * time.Second):
			t.Fatal("the runtime's controls watcher never became ready")
		}
		snap := w.Snapshot()
		if _, ok := snap.Stopped(controls.KindTool, "fx_convert", tenancy.Key{}, time.Now()); !ok {
			t.Error("the watcher did not read the operator switch from controls")
		}
		if _, ok := snap.RunsStopped(stopped, time.Now()); !ok {
			t.Error("the watcher did not read the app stop record from controls")
		}
		if _, ok := snap.RunsStopped(failed, time.Now()); !ok {
			t.Error("the watcher did not read the cancel record from app_cancels")
		}
	})
}

// TestRuntimeCannotManageControlsOrIssuers runs the real dev nats.conf: the
// runtime creates the controls and issuers streams when they are missing but
// may not update, purge or delete them, or delete a message from them,
// through the JetStream API; its EnsureStreams still succeeds.
func TestRuntimeCannotManageControlsOrIssuers(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := dev.Core(t)
	for _, stream := range []string{"KV_" + natsx.KVControls, "KV_" + natsx.KVIssuers} {
		t.Run(stream, func(t *testing.T) {
			for _, op := range []string{"UPDATE", "PURGE", "DELETE", "MSG.DELETE"} {
				assertPublishDenied(t, dev, "runtime-keys", "$JS.API.STREAM."+op+"."+stream)
			}
			s, err := js.Stream(ctx, stream)
			if err != nil {
				t.Fatalf("runtime stream info %s: %v", stream, err)
			}
			cfg := s.CachedInfo().Config
			cfg.MaxMsgsPerSubject = 1
			uctx, ucancel := context.WithTimeout(ctx, 2*time.Second)
			defer ucancel()
			if _, err := js.UpdateStream(uctx, cfg); err == nil {
				t.Fatalf("runtime updated %s", stream)
			}
			pctx, pcancel := context.WithTimeout(ctx, 2*time.Second)
			defer pcancel()
			if err := s.Purge(pctx); err == nil {
				t.Fatalf("runtime purged %s", stream)
			}
			dctx, dcancel := context.WithTimeout(ctx, 2*time.Second)
			defer dcancel()
			if err := js.DeleteStream(dctx, stream); err == nil {
				t.Fatalf("runtime deleted %s", stream)
			}
			if _, err := js.Stream(ctx, stream); err != nil {
				t.Fatalf("%s is gone after the refused delete: %v", stream, err)
			}
		})
	}
	// EnsureStreams (create when missing) still works after the refusals.
	if err := natsx.EnsureStreams(ctx, js, 1); err != nil {
		t.Fatalf("runtime EnsureStreams again: %v", err)
	}
}
