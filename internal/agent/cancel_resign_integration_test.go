package agent_test

import (
	"sync/atomic"
	"testing"

	restate "github.com/restatedev/sdk-go"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// TestCancelResignedFinishesKilledFirstTry (CAN-10, contract change P-4): the
// first AppControl/Cancel writes its seq (the cancel record) and is then
// killed (here: a terminal failure, so Restate does not retry it) before it
// cancels the held run. A re-signed copy (same seq, new jti) is a Repeat: it
// cancels the run and answers stale only after that is done, so when the
// answer comes back the run and its approval are already cancelled.
func TestCancelResignedFinishesKilledFirstTry(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 1,
		holdSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := w.waitHeld(t, runID)
	approvalKey := w.approvalKey(t, runID, asked.ApprovalID)

	var killed atomic.Bool
	t.Cleanup(agent.SetAfterCancelApplyForTest(func() error {
		if !killed.Swap(true) {
			return restate.TerminalErrorf("simulated kill after the seq write")
		}
		return nil
	}))
	if res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1); err == nil {
		t.Fatalf("first cancel = %v; want the killed attempt to fail", res)
	}
	// The seq is written; the run is not cancelled yet.
	if res, err := w.store.PeekCancel(w.ctx, w.tk, w.at, w.cancelStoreCommand(mjti, 1)); err != nil || res != appcontrols.Repeat {
		t.Fatalf("cancel record after the killed try = %v, %v; want the seq written (repeat)", res, err)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateHeld {
		t.Fatalf("run state after the killed try = %q, want still held", rec.State)
	}

	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("re-signed cancel = %v, %v; want stale", res, err)
	}
	// Read at once: stale is answered only after the remaining steps are done.
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled || rec.StopReason != "stopped_by_app" {
		t.Errorf("run record when stale came back = %q/%q, want cancelled/stopped_by_app", rec.State, rec.StopReason)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval when stale came back = %q, want cancelled", rec.State)
	}
}
