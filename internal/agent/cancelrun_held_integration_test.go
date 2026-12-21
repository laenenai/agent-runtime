package agent_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// heldSignalWorld is a world whose first model call asks for write_note, held
// after a 1 s wait for 600 s, with run signals delivered to the fake app.
func heldSignalWorld(t *testing.T) (*cancelWorld, *approvalTool) {
	t.Helper()
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 1,
		holdSecs: 600,
		regTools: []tools.Tool{tool},
		script:   approvalScript,
		signals:  true,
	})
	return w, tool
}

// TestCancelRunOnHeldRunCancels (R3 Task 16i): the tenant's CancelRun RPC on a
// HELD run, whose Run invocation has already ended, cancels it the way the
// app's cancel_run does: the held approval moves to cancelled through
// RunSignals with approval_resolved{cancelled}, the run record moves to
// cancelled with stopped_by_operator, run_stopped{stopped_by_operator,
// cancelled} follows and the held state is released. A continuation after that
// is refused continuation_expired and runs nothing, and a second CancelRun
// answers OK and changes nothing.
func TestCancelRunOnHeldRunCancels(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool := heldSignalWorld(t)
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := w.waitHeld(t, runID)
	if out := w.waitRunOutput(t, runID); out.StopReason != "awaiting_approval" {
		t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
	}
	requireSignals(t, w.waitSignals(t, runID, 2), mjti, "requested", "resolved/held")

	if err := w.cancelRunRPC(w.ctx, t, runID); err != nil {
		t.Fatalf("CancelRun: %v", err)
	}
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
	rec := w.runRecord(t, runID)
	if rec.StopReason != runsignals.ReasonStoppedByOperator {
		t.Errorf("run record stop reason = %q, want %q", rec.StopReason, runsignals.ReasonStoppedByOperator)
	}
	approvalKey := w.approvalKey(t, runID, asked.ApprovalID)
	if got := w.approvalRecord(t, approvalKey); got.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", got.State)
	}
	want := []string{"requested", "resolved/held", "resolved/cancelled", "stopped/stopped_by_operator"}
	sigs := w.waitSignals(t, runID, len(want))
	requireSignals(t, sigs, mjti, want...)
	if got := sigs[3].Req.GetRunStopped().GetOutcome(); got != agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_CANCELLED {
		t.Errorf("run_stopped outcome = %v, want cancelled", got)
	}
	// The stop-reason invariant: the record names the run_stopped sent.
	if got := w.onlyRunStopped(t, runID); got != rec.StopReason {
		t.Errorf("run_stopped reason %q, record %q: want equal", got, rec.StopReason)
	}
	if _, err := w.heldStore(t).Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Peek = %v, want ErrExpired: the held state is released", err)
	}

	// A continuation after the cancel is refused and runs nothing.
	_, newMJTI, err := w.continueHeld(runID, mjti, asked, "approve")
	requireRefusal(t, err, "continuation_expired")
	w.requireNoRunFor(t, newMJTI)

	// A second CancelRun is a no-op: OK, nothing new emitted or recorded.
	if err := w.cancelRunRPC(w.ctx, t, runID); err != nil {
		t.Fatalf("second CancelRun: %v", err)
	}
	w.requireStableSignals(t, runID, mjti, want...)
	if got := w.runRecord(t, runID); got.State != runrecord.StateCancelled || got.StopReason != rec.StopReason {
		t.Errorf("after the second CancelRun record = %s/%s, want %s/%s", got.State, got.StopReason, rec.State, rec.StopReason)
	}
	if got := w.approvalRecord(t, approvalKey); got.State != approvalstate.StateCancelled {
		t.Errorf("after the second CancelRun approval state = %q, want cancelled", got.State)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
}

// TestCancelRunRacesContinuation (R3 Task 16i): CancelRun on a held run and a
// genuine continuation of it at the same time. Exactly one wins the held
// approval: either it is cancelled (the continuation is refused and the held
// action never runs) or it is decided (the continuation runs the action once
// and the cancel leaves the held run alone).
func TestCancelRunRacesContinuation(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool := heldSignalWorld(t)
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := w.waitHeld(t, runID)
	if out := w.waitRunOutput(t, runID); out.StopReason != "awaiting_approval" {
		t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
	}

	var (
		wg        sync.WaitGroup
		cancelErr error
		contErr   error
		newRun    string
	)
	start := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		cancelErr = w.cancelRunRPC(w.ctx, t, runID)
	}()
	go func() {
		defer wg.Done()
		<-start
		newRun, _, contErr = w.continueHeld(runID, mjti, asked, "approve")
	}()
	close(start)
	wg.Wait()
	if cancelErr != nil {
		t.Fatalf("CancelRun: %v", cancelErr)
	}

	approval := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID))
	switch approval.State {
	case approvalstate.StateCancelled:
		t.Logf("the cancel won")
		if contErr == nil {
			t.Fatalf("continuation started run %s after the cancel won", newRun)
		}
		if code := connect.CodeOf(contErr); code != connect.CodeFailedPrecondition {
			t.Fatalf("continuation error = %v, want FailedPrecondition", contErr)
		}
		waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
		if got := w.runRecord(t, runID).StopReason; got != runsignals.ReasonStoppedByOperator {
			t.Errorf("run record stop reason = %q, want %q", got, runsignals.ReasonStoppedByOperator)
		}
		time.Sleep(2 * time.Second) // a held action that slipped through would run now
		if got := tool.calls.Load(); got != 0 {
			t.Errorf("write_note ran %d times after the cancel won, want 0", got)
		}
	case approvalstate.StateDecided:
		t.Logf("the continuation won")
		if contErr != nil {
			t.Fatalf("continuation: %v", contErr)
		}
		w.waitRunOutput(t, newRun)
		if got := tool.calls.Load(); got != 1 {
			t.Errorf("write_note ran %d times after the continuation won, want 1", got)
		}
		if got := w.runRecord(t, runID); got.State == runrecord.StateCancelled {
			t.Errorf("held run record = cancelled/%s after the continuation won", got.StopReason)
		}
	default:
		t.Fatalf("approval state = %q, want cancelled or decided", approval.State)
	}
}
