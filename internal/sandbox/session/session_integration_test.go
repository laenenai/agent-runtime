package session_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/sandbox/bridge"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// signedAs is a copy of ing that signs its handler calls as role (nil:
// unsigned).
func signedAs(ing *restatex.Ingress, role callerauth.Role) *restatex.Ingress {
	c := *ing
	c.Caller = nil
	if role != "" {
		c.Caller = callerauthtest.Signer(role)
	}
	return &c
}

// bridgeIngress is what cmd/bridge uses in production, minus the flag
// plumbing: the ingress, signed with the bridge's caller key.
func bridgeIngress(ing *restatex.Ingress) bridge.Ingress {
	return bridge.RestateIngress{Ingress: signedAs(ing, callerauth.RoleBridge)}
}

// gateDefinition is SandboxGate with the test caller registry.
func gateDefinition() restate.ServiceDefinition {
	return session.GateDefinition(&session.Gate{Callers: callerauthtest.Verifier()})
}

// TestSandboxSessionEndToEnd runs the whole sandbox path against a real Restate
// server: the object asks for a VM, a node claims it, a command runs in the
// local backend's envd, and the result comes back through the bridge.
func TestSandboxSessionEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("sandbox session end-to-end test needs Docker for Restate")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	nc, js := testenv.NATS(t)
	ing := testenv.RestateEndpoint(t, session.Definition(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}), gateDefinition())
	startDaemon(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 2})
	startBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))

	var a session.AssignmentView
	if err := testenv.RelayCall(ctx, &ing, testenv.RelayObject, "SandboxSession", "s1", "Ensure", session.EnsureRequest{TenantKey: tenancy.KeyFor("https://issuer.test", "t1"), Thread: "th1", Image: "base"}, &a); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if a.Status != session.StatusActive {
		t.Fatalf("assignment status = %q, want active", a.Status)
	}
	if a.NodeID != "n1" {
		t.Fatalf("assignment node = %q, want n1", a.NodeID)
	}
	if nodeID := stagingClaimForTest(ctx, t, js, "s1")["node_id"]; nodeID != "n1" {
		t.Fatalf("accepted claim node = %q, want runtime-bound n1", nodeID)
	}

	var r proto.Result
	cmd := proto.Command{Op: proto.OpExec, Exec: &proto.ExecRequest{Lang: "bash", Code: "echo hi"}}
	if err := testenv.RelayCall(ctx, &ing, testenv.RelayObject, "SandboxSession", "s1", "Do", cmd, &r); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if r.Error != "" {
		t.Fatalf("Do error = %q", r.Error)
	}
	if r.Stdout != "hi\n" {
		t.Errorf("stdout = %q, want %q", r.Stdout, "hi\n")
	}
	if r.JobID != "s1-1" {
		t.Errorf("job id = %q, want s1-1", r.JobID)
	}
}

// TestEnsureSwitchesImage proves an Ensure that asks for a different image
// archives the active sandbox's workspace, destroys the sandbox, and creates a
// new one with the requested image. Files survive through the archive while the
// Python kernel does not; a second identical Ensure does not recreate anything.
func TestEnsureSwitchesImage(t *testing.T) {
	if testing.Short() {
		t.Skip("sandbox session switch test needs Docker for Restate")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	nc, js := testenv.NATS(t)
	ing := testenv.RestateEndpoint(t, session.Definition(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}), gateDefinition())
	startDaemon(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 2})
	startBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))

	const (
		tenant = "t1"
		thread = "th1"
		sid    = "s-img"
	)
	ensure := func(image string) session.AssignmentView {
		t.Helper()
		var a session.AssignmentView
		if err := testenv.RelayCall(ctx, &ing, testenv.RelayObject, "SandboxSession", sid, "Ensure", session.EnsureRequest{
			TenantKey: tenancy.KeyFor("https://issuer.test", tenant),
			Thread:    thread,
			Image:     image,
		}, &a); err != nil {
			t.Fatalf("Ensure(%q): %v", image, err)
		}
		return a
	}
	exec := func(lang, code string) string {
		t.Helper()
		var r proto.Result
		cmd := proto.Command{Op: proto.OpExec, Exec: &proto.ExecRequest{Lang: lang, Code: code}}
		if err := testenv.RelayCall(ctx, &ing, testenv.RelayObject, "SandboxSession", sid, "Do", cmd, &r); err != nil {
			t.Fatalf("Do(%s): %v", lang, err)
		}
		if r.Error != "" {
			t.Fatalf("Do(%s) error = %q", lang, r.Error)
		}
		return r.Stdout
	}
	assignment := func() session.AssignmentView {
		t.Helper()
		var a session.AssignmentView
		if err := testenv.RelayCall(ctx, &ing, testenv.RelayObject, "SandboxSession", sid, "GetAssignment", nil, &a); err != nil {
			t.Fatalf("GetAssignment: %v", err)
		}
		return a
	}

	base := ensure("base")
	if base.Status != session.StatusActive || base.Image != "base" {
		t.Fatalf("initial assignment = %+v, want active image base", base)
	}
	if out := exec("bash", "echo kept > note.txt"); out != "" {
		t.Fatalf("write stdout = %q, want empty", out)
	}
	if out := exec("python", "marker = 123\nprint('python ready')"); !strings.Contains(out, "python ready") {
		t.Fatalf("python stdout = %q, want the ready line", out)
	}

	beforeSwitch := assignment()
	switched := ensure("docs")
	// The new sandbox continues the generation count: a timer armed for the
	// old sandbox must never match the new one and expire it early.
	if switched.Gen <= beforeSwitch.Gen {
		t.Errorf("switched generation = %d, want it after the old sandbox's %d", switched.Gen, beforeSwitch.Gen)
	}
	if switched.Status != session.StatusActive {
		t.Fatalf("switched status = %q, want active", switched.Status)
	}
	if switched.Image != "docs" {
		t.Errorf("switched image = %q, want docs", switched.Image)
	}
	if !switched.Restored {
		t.Errorf("switched assignment was not restored from the archive: %+v", switched)
	}
	if out := exec("bash", "cat note.txt"); out != "kept\n" {
		t.Errorf("file after switch = %q, want kept\\n", out)
	}
	if out := exec("python", "print('marker' in globals())"); !strings.Contains(out, "False") {
		t.Errorf("python state after switch = %q, want a fresh kernel", out)
	}

	before := assignment()
	again := ensure("docs")
	if again.Image != "docs" || again.Status != session.StatusActive {
		t.Fatalf("second Ensure = %+v, want the active docs sandbox", again)
	}
	if again.Restored {
		t.Errorf("second Ensure restored an archive again: %+v", again)
	}
	if again.Gen <= before.Gen {
		t.Errorf("second Ensure generation = %d, want it after %d; a recreate would reset it", again.Gen, before.Gen)
	}
}

// startDaemon runs one node in-process against the test NATS server.
func startDaemon(ctx context.Context, t *testing.T, nc *nats.Conn, js jetstream.JetStream, cfg node.Config) {
	t.Helper()
	d := node.New(cfg, nc, js, node.NewLocalManager(t.TempDir()))
	dctx, dcancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- d.Run(dctx) }()
	t.Cleanup(func() {
		dcancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("sandboxd stopped: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("sandboxd did not stop")
		}
	})
}

// startBridge runs the results bridge in-process against the test NATS server
// and the Restate container.
func startBridge(ctx context.Context, t *testing.T, js jetstream.JetStream, nc *nats.Conn, ing bridge.Ingress, pub events.Publisher) {
	t.Helper()
	b := bridge.New(js, nc, ing, pub)
	bctx, bcancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- b.Run(bctx) }()
	t.Cleanup(func() {
		bcancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("bridge stopped: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("bridge did not stop")
		}
	})
}
