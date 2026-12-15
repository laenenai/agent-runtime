package natsx_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/laenenai/agent-runtime/internal/natsx"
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
		nc := dev.Connect(t, "runtime")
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

		if err := nc.Publish("$KV.controls.tool.fx_convert", []byte("stopped")); err != nil {
			t.Fatalf("publish controls: %v", err)
		}
		_ = nc.FlushTimeout(2 * time.Second)
		if !isPermissionViolation(nc.LastError()) {
			t.Fatalf("runtime put to controls: error = %v, want permission violation", nc.LastError())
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
