package session_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// abandonFence marks one run abandoned.
type abandonFence struct {
	abandoned string
	reads     atomic.Int32
}

func (f *abandonFence) Abandoned(_ context.Context, _ tenancy.Key, run string) (bool, error) {
	f.reads.Add(1)
	return run == f.abandoned, nil
}

// TestDoFencesAbandonedRun (Kin review 2b): a queued sandbox command of a run
// the stuck-run sweep abandoned is refused before it reaches the sandbox; a
// command of another run still runs.
func TestDoFencesAbandonedRun(t *testing.T) {
	if testing.Short() {
		t.Skip("sandbox session test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	nc, js := testenv.NATS(t)
	fence := &abandonFence{abandoned: "run-abandoned"}
	ing := testenv.RestateEndpoint(t, session.Definition(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t), Fence: fence}), gateDefinition())
	startDaemon(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 2})
	startBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))

	var a session.AssignmentView
	if err := testenv.RelayCall(ctx, &ing, testenv.RelayObject, "SandboxSession", "s1", "Ensure", session.EnsureRequest{TenantKey: tenancy.KeyFor("https://issuer.test", "t1"), Thread: "th1", Image: "base"}, &a); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	exec := func(run string) (proto.Result, error) {
		var r proto.Result
		cmd := proto.Command{Op: proto.OpExec, RunID: run, Exec: &proto.ExecRequest{Lang: "bash", Code: "echo hi"}}
		err := testenv.RelayCall(ctx, &ing, testenv.RelayObject, "SandboxSession", "s1", "Do", cmd, &r)
		return r, err
	}
	if _, err := exec("run-abandoned"); err == nil || !strings.Contains(testenv.ErrDetail(err), "abandoned") {
		t.Fatalf("Do for an abandoned run = %v, want refused", err)
	}
	r, err := exec("run-live")
	if err != nil || r.Stdout != "hi\n" {
		t.Fatalf("Do for a live run = %+v, %v; want hi", r, err)
	}
	if fence.reads.Load() < 2 {
		t.Errorf("fence reads = %d, want one per command", fence.reads.Load())
	}
}
