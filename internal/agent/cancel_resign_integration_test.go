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
// first AppControl/Cancel writes its seq and is then killed (here: a terminal
// failure, so Restate does not retry it) before it cancels the held run. A
// re-signed copy (same seq, new jti) is a Repeat that answers stale only
// after the run is cancelled: its record cancelled, any pending or held
// approval cancelled, or, for a running run, its cancel promise resolved. For
// this held run, both the run record and the approval are cancelled when the
// answer comes back.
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
		t.Fatalf("seq after the killed try = %v, %v; want it written (repeat)", res, err)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateHeld {
		t.Fatalf("run state after the killed try = %q, want still held", rec.State)
	}

	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("re-signed cancel = %v, %v; want stale", res, err)
	}
	// Read at once: stale is answered only after the run is cancelled (held
	// run: its record cancelled and its approval cancelled).
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled || rec.StopReason != "stopped_by_app" {
		t.Errorf("stale came back before the run was cancelled: run record = %q/%q, want cancelled/stopped_by_app", rec.State, rec.StopReason)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateCancelled {
		t.Errorf("stale came back before the held approval was cancelled: approval = %q, want cancelled", rec.State)
	}
}
