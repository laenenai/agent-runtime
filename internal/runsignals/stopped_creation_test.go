package runsignals_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestNoApprovalCreatedAfterRunStopped (Kin, option ii): once run_stopped was
// queued for a run, its outbox refuses to create a pending approval, with a
// terminal 410; before that, creation works.
func TestNoApprovalCreatedAfterRunStopped(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	ing := testenv.RestateEndpoint(t, runsignals.ObjectDefinition(&runsignals.Object{Approvals: approvals}), runsignals.GateDefinition(&runsignals.Gate{Callers: callerauthtest.Verifier()}))
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	objKey, err := runsignals.ObjectKey(tk, "run-1")
	if err != nil {
		t.Fatalf("ObjectKey: %v", err)
	}
	create := func(approval string) error {
		key, err := approvalstate.Key(tk, "run-1", approval)
		if err != nil {
			t.Fatalf("approvalstate.Key: %v", err)
		}
		var res runsignals.TransitionResult
		return runsignals.CallTransition(ctx, &ing, objKey, runsignals.TransitionInput{
			ApprovalKey: key,
			From:        runsignals.StateNone,
			To:          approvalstate.StatePending,
			Author:      "run:run-1",
			ActionHash:  "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		}, &res)
	}
	if err := create("aw_1"); err != nil {
		t.Fatalf("creation before run_stopped = %v, want allowed", err)
	}
	stopped, err := runsignals.RunStopped("run-1", runsignals.ReasonFailed)
	if err != nil {
		t.Fatalf("RunStopped: %v", err)
	}
	if err := testenv.RelayCall(ctx, &ing, testenv.RelayObject, "RunSignals", objKey, "Enqueue", runsignals.EnqueueInput{Signals: []runsignals.Signal{stopped}}, nil); err != nil {
		t.Fatalf("Enqueue run_stopped: %v", err)
	}
	err = create("aw_2")
	if err == nil || !strings.Contains(err.Error(), "410") {
		t.Fatalf("creation after run_stopped = %v, want refused with 410", err)
	}
	key, _ := approvalstate.Key(tk, "run-1", "aw_2")
	if _, err := approvals.Get(ctx, key); err == nil {
		t.Error("the refused approval record exists")
	}
}
