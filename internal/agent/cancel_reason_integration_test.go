package agent_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	restate "github.com/restatedev/sdk-go"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// requireStableSignals waits a moment and checks no further signal arrived.
func (w *cancelWorld) requireStableSignals(t *testing.T, run, mjti string, want ...string) {
	t.Helper()
	time.Sleep(1500 * time.Millisecond)
	requireSignals(t, w.acceptedSignals(run), mjti, want...)
}

// TestCancelHeldNoApprovalRepeatReemitsRunStopped: a held run with no pending
// approval is cancelled; the run record moves to cancelled, then run_stopped's
// enqueue is refused as Unavailable until the handler's retries run out. The
// same command replayed (equal seq) enqueues run_stopped with the reason the
// record holds, exactly once; a further replay after that success sends
// nothing more.
func TestCancelHeldNoApprovalRepeatReemitsRunStopped(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	defer agent.SetTransitionRetriesForTest(2)()
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 1,
		holdSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	w.waitHeld(t, runID)
	requireSignals(t, w.waitSignals(t, runID, 2), mjti, "requested", "resolved/held")
	// A held run with no pending approval: the handler's own run_stopped path.
	rec := w.runRecord(t, runID)
	rec.PendingApproval = ""
	if err := w.records.Put(w.ctx, runID, rec); err != nil {
		t.Fatalf("Put: %v", err)
	}

	w.signals.failStopEnqueue.Store(true)
	if res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1); err == nil {
		t.Fatalf("cancel with run_stopped refused = %v; want an error", res)
	}
	if got := w.signals.stopEnqueueCalls.Load(); got < 2 {
		t.Fatalf("run_stopped enqueue tries = %d, want 2", got)
	}
	if got := w.runRecord(t, runID); got.State != runrecord.StateCancelled {
		t.Fatalf("run state = %q, want cancelled", got.State)
	}
	w.signals.failStopEnqueue.Store(false)

	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("repeated cancel = %v, %v; want stale", res, err)
	}
	sigs := w.waitSignals(t, runID, 3)
	requireSignals(t, sigs, mjti, "requested", "resolved/held", "stopped/stopped_by_app")
	if got := sigs[2].Req.GetRunStopped().GetOutcome(); got != agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_CANCELLED {
		t.Fatalf("run_stopped outcome = %v, want cancelled", got)
	}

	// (c) A replay after the successful enqueue sends no second signal.
	res, err = w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("second repeated cancel = %v, %v; want stale", res, err)
	}
	w.requireStableSignals(t, runID, mjti, "requested", "resolved/held", "stopped/stopped_by_app")
	stops := 0
	for _, s := range w.app.Signals(runID) {
		if s.Req.GetRunStopped() != nil {
			stops++
		}
	}
	if stops != 1 {
		t.Fatalf("run_stopped deliveries = %d, want exactly 1", stops)
	}
}

// operatorCancelledRun starts a run that waits for an approval, cancels it as
// an operator with run_stopped's enqueue failing, and returns once the run
// record is cancelled. Only requested and resolved/cancelled went out.
func operatorCancelledRun(t *testing.T, w *cancelWorld) (runID, mjti string) {
	t.Helper()
	// The waiting run's approval wait also waits on its cancel promise.
	defer agent.SetApprovalPollForTest(300*time.Millisecond, time.Second, 3)()
	mjti = w.newMJTI()
	runID = w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	restore := agent.SetBeforeRunStoppedEnqueueForTest(func() error {
		return restate.TerminalErrorf("the signal store is unavailable")
	})
	defer restore()
	if err := w.ing.Call(w.ctx, "Run", runID, "Cancel", agent.RunCancelInput{TenantKey: w.tk}, nil); err != nil {
		t.Fatalf("Run/Cancel: %v", err)
	}
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
	requireSignals(t, w.waitSignals(t, runID, 2), mjti, "requested", "resolved/cancelled")
	time.Sleep(time.Second) // let the run's failing enqueue end the workflow
	return runID, mjti
}

func operatorWorld(t *testing.T) *cancelWorld {
	return newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
		signals: true,
	})
}

// TestCancelRepeatUsesRecordedOperatorReason: an operator cancelled the run
// and its run_stopped enqueue failed. An app cancel_run of the same mjti
// replayed at the seq of an earlier app command (a Repeat) re-enqueues
// run_stopped with the reason the run record holds, stopped_by_operator, never
// the replayer's own stopped_by_app.
func TestCancelRepeatUsesRecordedOperatorReason(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := operatorWorld(t)
	runID, mjti := operatorCancelledRun(t, w)
	// An earlier app command at seq 1, written after the run chose its reason.
	if res, err := w.store.ApplyCancel(w.ctx, w.tk, w.at, w.cancelStoreCommand(mjti, 1), time.Now().UTC()); err != nil || res != appcontrols.Applied {
		t.Fatalf("ApplyCancel seq 1 = %v, %v; want applied", res, err)
	}
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("replayed app cancel = %v, %v; want stale", res, err)
	}
	sigs := w.waitSignals(t, runID, 3)
	requireSignals(t, sigs, mjti, "requested", "resolved/cancelled", "stopped/stopped_by_operator")
	if got := sigs[2].Req.GetRunStopped().GetOutcome(); got != agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_CANCELLED {
		t.Fatalf("run_stopped outcome = %v, want cancelled", got)
	}
}

// TestCancelRepeatNoRecordedReasonEmitsNothing: a cancelled record written
// before the stop reason was recorded decodes, and a Repeat never guesses a
// reason: no run_stopped goes out.
func TestCancelRepeatNoRecordedReasonEmitsNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := operatorWorld(t)
	runID, mjti := operatorCancelledRun(t, w)
	// Rewrite the record in its legacy shape, without stop_reason.
	key, err := runrecord.Key(w.tk, runID)
	if err != nil {
		t.Fatalf("Key: %v", err)
	}
	kv, err := w.js.KeyValue(w.ctx, runrecord.BucketRuns)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	entry, err := kv.Get(w.ctx, key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(entry.Value(), &raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	delete(raw, "stop_reason")
	legacy, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if _, err := kv.Put(w.ctx, key, legacy); err != nil {
		t.Fatalf("Put legacy: %v", err)
	}
	if got := w.runRecord(t, runID); got.State != runrecord.StateCancelled {
		t.Fatalf("legacy record state = %q, want cancelled", got.State)
	}

	if res, err := w.store.ApplyCancel(w.ctx, w.tk, w.at, w.cancelStoreCommand(mjti, 1), time.Now().UTC()); err != nil || res != appcontrols.Applied {
		t.Fatalf("ApplyCancel seq 1 = %v, %v; want applied", res, err)
	}
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("replayed app cancel = %v, %v; want stale", res, err)
	}
	w.requireStableSignals(t, runID, mjti, "requested", "resolved/cancelled")
}

// heldRunWithoutApproval starts a held run with signals and blanks its pending
// approval, so AppControl takes its own run_stopped path.
func heldRunWithoutApproval(t *testing.T, w *cancelWorld) (runID, mjti string) {
	t.Helper()
	mjti = w.newMJTI()
	runID = w.start(mjti)
	w.waitHeld(t, runID)
	requireSignals(t, w.waitSignals(t, runID, 2), mjti, "requested", "resolved/held")
	rec := w.runRecord(t, runID)
	rec.PendingApproval = ""
	if err := w.records.Put(w.ctx, runID, rec); err != nil {
		t.Fatalf("Put: %v", err)
	}
	return runID, mjti
}

func heldWorld(t *testing.T) *cancelWorld {
	return newCancelWorld(t, cancelWorldOpts{
		waitSecs: 1,
		holdSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
}

// TestCancelHeldLostRecordCASUsesRecordedReason: another canceller (an
// operator, stopped_by_operator) moves the held run to cancelled between the
// app cancel's lookup and its CAS. The app cancel loses the CAS and never
// sends its own reason: run_stopped goes out once, with the recorded one.
func TestCancelHeldLostRecordCASUsesRecordedReason(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := heldWorld(t)
	runID, mjti := heldRunWithoutApproval(t, w)
	var fired atomic.Bool
	defer agent.SetBeforeCancelHeldRecordCASForTest(func(run string) error {
		if run != runID || !fired.CompareAndSwap(false, true) {
			return nil
		}
		won, err := w.records.SetCancelled(w.ctx, w.tk, run, runrecord.StateHeld, "stopped_by_operator")
		if err != nil || !won {
			t.Errorf("other canceller SetCancelled = %v, %v; want won", won, err)
		}
		return nil
	})()
	if res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1); err != nil {
		t.Fatalf("cancel = %v, %v", res, err)
	}
	if !fired.Load() {
		t.Fatal("the CAS hook never ran")
	}
	sigs := w.waitSignals(t, runID, 3)
	requireSignals(t, sigs, mjti, "requested", "resolved/held", "stopped/stopped_by_operator")
	w.requireStableSignals(t, runID, mjti, "requested", "resolved/held", "stopped/stopped_by_operator")
	stops := 0
	for _, s := range w.app.Signals(runID) {
		if s.Req.GetRunStopped() != nil {
			stops++
		}
	}
	if stops != 1 {
		t.Fatalf("run_stopped deliveries = %d, want exactly 1", stops)
	}
	if got := w.runRecord(t, runID); got.StopReason != "stopped_by_operator" {
		t.Fatalf("recorded reason = %q, want stopped_by_operator", got.StopReason)
	}
}

// TestCancelRepeatApprovalStillOpenSendsNothing: a Repeat on a cancelled run
// whose approval is still pending or held sends no run_stopped, so
// approval_resolved is never overtaken.
func TestCancelRepeatApprovalStillOpenSendsNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	t.Run("held", func(t *testing.T) {
		w := heldWorld(t)
		mjti := w.newMJTI()
		runID := w.start(mjti)
		asked := w.waitHeld(t, runID)
		requireSignals(t, w.waitSignals(t, runID, 2), mjti, "requested", "resolved/held")
		if won, err := w.records.SetCancelled(w.ctx, w.tk, runID, runrecord.StateHeld, "stopped_by_app"); err != nil || !won {
			t.Fatalf("SetCancelled = %v, %v", won, err)
		}
		if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateHeld {
			t.Fatalf("approval state = %q, want held", rec.State)
		}
		repeatSendsNothing(t, w, runID, mjti, "requested", "resolved/held")
	})
	t.Run("pending", func(t *testing.T) {
		w := operatorWorld(t)
		mjti := w.newMJTI()
		runID := w.start(mjti)
		asked := waitApprovalRequest(w.ctx, t, w.js, runID)
		requireSignals(t, w.waitSignals(t, runID, 1), mjti, "requested")
		if won, err := w.records.SetCancelled(w.ctx, w.tk, runID, runrecord.StateRunning, "stopped_by_app"); err != nil || !won {
			t.Fatalf("SetCancelled = %v, %v", won, err)
		}
		if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StatePending {
			t.Fatalf("approval state = %q, want pending", rec.State)
		}
		repeatSendsNothing(t, w, runID, mjti, "requested")
	})
}

// repeatSendsNothing records an app cancel at seq 1, replays seq 1 through
// the gateway (a Repeat on a cancelled run) and checks no signal followed.
func repeatSendsNothing(t *testing.T, w *cancelWorld, runID, mjti string, want ...string) {
	t.Helper()
	if res, err := w.store.ApplyCancel(w.ctx, w.tk, w.at, w.cancelStoreCommand(mjti, 1), time.Now().UTC()); err != nil || res != appcontrols.Applied {
		t.Fatalf("ApplyCancel seq 1 = %v, %v; want applied", res, err)
	}
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("replayed cancel = %v, %v; want stale", res, err)
	}
	w.requireStableSignals(t, runID, mjti, want...)
}

// endThread sends the app's end_thread through gateway B.
func (w *cancelWorld) endThread(t *testing.T) {
	t.Helper()
	res, err := w.controlB.ApplyAppControl(w.ctx, connect.NewRequest(&v1.ApplyAppControlRequest{
		Command: w.endThreadCommand("t1", 1),
	}))
	if err != nil {
		t.Errorf("end_thread: %v", err)
		return
	}
	if res.Msg.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Errorf("end_thread = %v, want applied", res.Msg.GetResult())
	}
}

// onlyRunStopped waits for the run's run_stopped and checks exactly one went
// out, returning its reason name (e.g. "stopped_by_app").
func (w *cancelWorld) onlyRunStopped(t *testing.T, runID string) string {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for {
		var reasons []string
		for _, s := range w.app.Signals(runID) {
			if s.Req.GetRunStopped() != nil {
				reasons = append(reasons, strings.TrimPrefix(signalKind(s), "stopped/"))
			}
		}
		if len(reasons) > 0 {
			time.Sleep(1500 * time.Millisecond) // a second one would arrive now
			reasons = reasons[:0]
			for _, s := range w.app.Signals(runID) {
				if s.Req.GetRunStopped() != nil {
					reasons = append(reasons, strings.TrimPrefix(signalKind(s), "stopped/"))
				}
			}
			if len(reasons) != 1 {
				t.Fatalf("run_stopped deliveries = %v, want exactly one", reasons)
			}
			return reasons[0]
		}
		if time.Now().After(deadline) {
			t.Fatal("no run_stopped arrived")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestCancelHeldRaceRecordMatchesEmittedReason (e): with the approval held,
// the app's cancel_run (A) wins the approval Transition and emits
// run_stopped{stopped_by_app}; end_thread (B) then wins the run-record swap.
// The record's stop reason is the emitted one, A's, and one run_stopped goes
// out.
func TestCancelHeldRaceRecordMatchesEmittedReason(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := heldWorld(t)
	mjti := w.newMJTI()
	runID := w.start(mjti)
	w.waitHeld(t, runID)
	requireSignals(t, w.waitSignals(t, runID, 2), mjti, "requested", "resolved/held")
	var fired atomic.Bool
	defer agent.SetBeforeCancelHeldRecordCASForTest(func(run string) error {
		if run != runID || !fired.CompareAndSwap(false, true) {
			return nil
		}
		w.endThread(t) // B, while A sits between its Transition and its CAS
		return nil
	})()
	if res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1); err != nil {
		t.Fatalf("cancel = %v, %v", res, err)
	}
	if !fired.Load() {
		t.Fatal("the CAS hook never ran")
	}
	emitted := w.onlyRunStopped(t, runID)
	if emitted != "stopped_by_app" {
		t.Fatalf("emitted run_stopped = %q, want stopped_by_app (A won the Transition)", emitted)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled || rec.StopReason != emitted {
		t.Fatalf("run record = %q/%q, want cancelled with the emitted reason %q", rec.State, rec.StopReason, emitted)
	}
}

// TestRunEndsItselfAfterTransitionCancel (f): end_thread lands between the
// hold's two CASes and its Transition cancels the held approval, emitting
// run_stopped{thread_ended}. An app cancel record for the run's mjti also
// exists, so the run's own reading would say stopped_by_app. The run then
// ends itself and its record carries the Transition's reason, thread_ended.
func TestRunEndsItselfAfterTransitionCancel(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := heldWorld(t)
	mjti := w.newMJTI()
	var fired atomic.Bool
	defer agent.SetBeforeHoldRecordCASForTest(func(string) error {
		if !fired.CompareAndSwap(false, true) {
			return nil
		}
		if res, err := w.store.ApplyCancel(w.ctx, w.tk, w.at, w.cancelStoreCommand(mjti, 1), time.Now().UTC()); err != nil || res != appcontrols.Applied {
			t.Errorf("ApplyCancel = %v, %v", res, err)
		}
		w.endThread(t)
		return nil
	})()
	runID := w.start(mjti)
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
	if !fired.Load() {
		t.Fatal("the hold hook never ran")
	}
	emitted := w.onlyRunStopped(t, runID)
	if emitted != "thread_ended" {
		t.Fatalf("emitted run_stopped = %q, want thread_ended (the Transition's)", emitted)
	}
	if rec := w.runRecord(t, runID); rec.StopReason != emitted {
		t.Fatalf("run record reason = %q, want the emitted %q", rec.StopReason, emitted)
	}
}

// TestCancelThreeWayRaceRecordMatchesEmittedReason (g): the approval was
// cancelled pending -> cancelled by a transition that sent no run_stopped. The
// app's cancel_run (B) then takes the held branch: its held -> cancelled
// Transition loses, but its run_stopped{stopped_by_app} is the first queued
// for the run. end_thread (C) wins the run-record swap with its own reason.
// The record names the emitted reason, B's, and one run_stopped goes out.
func TestCancelThreeWayRaceRecordMatchesEmittedReason(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := operatorWorld(t)
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	requireSignals(t, w.waitSignals(t, runID, 1), mjti, "requested")
	objKey, err := runsignals.ObjectKey(w.tk, runID)
	if err != nil {
		t.Fatalf("ObjectKey: %v", err)
	}
	// A cancel that sends no run_stopped (as cancelRunning's pending branch).
	var out runsignals.TransitionResult
	if err := runsignals.CallTransition(w.ctx, w.ing, objKey, runsignals.TransitionInput{
		ApprovalKey: w.approvalKey(t, runID, asked.ApprovalID),
		From:        approvalstate.StatePending,
		To:          approvalstate.StateCancelled,
		Author:      "cancel:first",
	}, &out); err != nil || !out.Won {
		t.Fatalf("pending -> cancelled = %+v, %v; want won", out, err)
	}
	// The run record says held, so B takes the held branch.
	if won, err := w.records.SetState(w.ctx, w.tk, runID, runrecord.StateRunning, runrecord.StateHeld); err != nil || !won {
		t.Fatalf("SetState running -> held = %v, %v", won, err)
	}
	var fired atomic.Bool
	defer agent.SetBeforeCancelHeldRecordCASForTest(func(run string) error {
		if run != runID || !fired.CompareAndSwap(false, true) {
			return nil
		}
		w.endThread(t) // C, while B sits between its Transition and its CAS
		return nil
	})()
	if res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1); err != nil {
		t.Fatalf("cancel = %v, %v", res, err)
	}
	if !fired.Load() {
		t.Fatal("the CAS hook never ran")
	}
	emitted := w.onlyRunStopped(t, runID)
	if emitted != "stopped_by_app" {
		t.Fatalf("emitted run_stopped = %q, want B's stopped_by_app", emitted)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled || rec.StopReason != emitted {
		t.Fatalf("run record = %q/%q, want cancelled with the emitted reason %q", rec.State, rec.StopReason, emitted)
	}
}

// TestRunOwnHoldCancelRecordMatchesEmittedReason (h): the run notices a
// cancel_run on its hold path and its own held -> cancelled Transition wins.
// end_thread (B) then loses its Transition but would be first to queue
// run_stopped; the run wins the run-record swap before B's. The record names
// the run_stopped actually emitted, and exactly one goes out.
func TestRunOwnHoldCancelRecordMatchesEmittedReason(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := heldWorld(t)
	mjti := w.newMJTI()
	var cancelWritten atomic.Bool
	defer agent.SetBeforeHoldRecordCASForTest(func(string) error {
		if !cancelWritten.CompareAndSwap(false, true) {
			return nil
		}
		// Only the record: the run itself notices it after its hold CAS.
		if res, err := w.store.ApplyCancel(w.ctx, w.tk, w.at, w.cancelStoreCommand(mjti, 1), time.Now().UTC()); err != nil || res != appcontrols.Applied {
			t.Errorf("ApplyCancel = %v, %v", res, err)
		}
		return nil
	})()
	var runID string
	bAtCAS := make(chan struct{})
	var bOnce, runOnce atomic.Bool
	defer agent.SetBeforeCancelHeldRecordCASForTest(func(run string) error {
		if !bOnce.CompareAndSwap(false, true) {
			return nil
		}
		close(bAtCAS)
		// Let the run win the record swap first.
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if rec, err := w.records.Get(w.ctx, w.tk, run); err == nil && rec.State == runrecord.StateCancelled {
				return nil
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Errorf("the run never moved its record to cancelled")
		return nil
	})()
	defer agent.SetAfterHoldCancelTransitionForTest(func(string) error {
		if !runOnce.CompareAndSwap(false, true) {
			return nil
		}
		go w.endThread(t)
		select {
		case <-bAtCAS:
		case <-time.After(20 * time.Second):
			t.Errorf("end_thread never reached its record CAS")
		}
		return nil
	})()
	runID = w.start(mjti)
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
	if !runOnce.Load() || !bOnce.Load() {
		t.Fatalf("hooks ran: run %v, end_thread %v", runOnce.Load(), bOnce.Load())
	}
	emitted := w.onlyRunStopped(t, runID)
	if rec := w.runRecord(t, runID); rec.StopReason != emitted {
		t.Fatalf("run record reason = %q, emitted run_stopped = %q; want equal", rec.StopReason, emitted)
	}
}

// TestNotHeldPathKeepsCancellerReason (i): between the hold's two CASes,
// another canceller's Transition wins held -> cancelled with its reason
// (thread_ended) and that canceller records cancelled/thread_ended, so the
// run's record CAS loses (heldWon false). No cancel record or tombstone exists,
// so the run takes the !heldWon path: its own Transition loses and reads the
// stored reason, its run_stopped{failed} is dropped, and its final path's
// running -> finished CAS loses. The record keeps the canceller's reason,
// which is the one run_stopped emitted, and exactly one goes out.
func TestNotHeldPathKeepsCancellerReason(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := heldWorld(t)
	mjti := w.newMJTI()
	var fired atomic.Bool
	var runID string
	runIDs := make(chan string, 1)
	defer agent.SetBeforeHoldRecordCASForTest(func(approvalID string) error {
		if !fired.CompareAndSwap(false, true) {
			return nil
		}
		run := <-runIDs
		objKey, err := runsignals.ObjectKey(w.tk, run)
		if err != nil {
			t.Errorf("ObjectKey: %v", err)
			return nil
		}
		resolved, err := runsignals.ApprovalResolved(run, approvalID, runsignals.OutcomeCancelled)
		if err != nil {
			t.Errorf("ApprovalResolved: %v", err)
			return nil
		}
		stopped, err := runsignals.RunStopped(run, runsignals.ReasonThreadEnded)
		if err != nil {
			t.Errorf("RunStopped: %v", err)
			return nil
		}
		var out runsignals.TransitionResult
		if err := runsignals.CallTransition(w.ctx, w.ing, objKey, runsignals.TransitionInput{
			ApprovalKey: w.approvalKey(t, run, approvalID),
			From:        approvalstate.StateHeld,
			To:          approvalstate.StateCancelled,
			Author:      "end_thread:other",
			StopReason:  runsignals.ReasonThreadEnded,
			Signals:     []runsignals.Signal{resolved, stopped},
		}, &out); err != nil || !out.Won {
			t.Errorf("canceller Transition = %+v, %v; want won", out, err)
		}
		// The canceller records its reason; the run's record is no longer
		// running, so the run's hold CAS loses.
		if won, err := w.records.SetCancelled(w.ctx, w.tk, run, runrecord.StateRunning, runsignals.ReasonThreadEnded); err != nil || !won {
			t.Errorf("canceller SetCancelled = %v, %v; want won", won, err)
		}
		return nil
	})()
	runID = w.start(mjti)
	runIDs <- runID
	emitted := w.onlyRunStopped(t, runID)
	if !fired.Load() {
		t.Fatal("the hold hook never ran")
	}
	if emitted != runsignals.ReasonThreadEnded {
		t.Fatalf("emitted run_stopped = %q, want the canceller's thread_ended", emitted)
	}
	// Let the run finish its !heldWon path and final steps.
	time.Sleep(2 * time.Second)
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled || rec.StopReason != emitted {
		t.Fatalf("run record = %q/%q, want cancelled with the emitted reason %q", rec.State, rec.StopReason, emitted)
	}
	if again := w.onlyRunStopped(t, runID); again != emitted {
		t.Fatalf("run_stopped = %q after the run ended, want %q", again, emitted)
	}
}

// TestRunCancelDuringApprovalWaitEndsPromptly: a promise-only cancel
// (Run/Cancel, as an operator's stop or CancelRun sends it) during a pending
// approval ends the run at once (§10a.4), not at the next delivery-backstop
// poll: the approval wait also waits on the run's cancel promise. The poll is
// 30 s here, so only that wait can end the run within the 5 s bound. The approval
// is resolved cancelled, no tool runs, and the run record's stop reason is the
// one run_stopped carries.
func TestRunCancelDuringApprovalWaitEndsPromptly(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	defer agent.SetApprovalPollForTest(30*time.Second, 30*time.Second, 3)()
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{tool},
		script:   approvalScript,
		signals:  true,
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	// Let the run settle into its wait before the cancel lands.
	time.Sleep(300 * time.Millisecond)
	started := time.Now()
	if err := w.ing.Call(w.ctx, "Run", runID, "Cancel", agent.RunCancelInput{TenantKey: w.tk}, nil); err != nil {
		t.Fatalf("Run/Cancel: %v", err)
	}
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("run cancelled %v after Run/Cancel, want within 5s (not at the next 30s poll)", took)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("tool calls = %d, want 0", got)
	}
	sigs := w.waitSignals(t, runID, 3)
	requireSignals(t, sigs, mjti, "requested", "resolved/cancelled", "stopped/stopped_by_operator")
	if got := w.runRecord(t, runID).StopReason; got != runsignals.ReasonStoppedByOperator {
		t.Errorf("run record stop reason = %q, want %q (run_stopped's)", got, runsignals.ReasonStoppedByOperator)
	}
	key, err := approvalstate.Key(w.tk, runID, asked.ApprovalID)
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	if rec, err := w.approvals.Get(w.ctx, key); err != nil || rec.State != approvalstate.StateCancelled {
		t.Errorf("approval record = %+v (err %v), want cancelled", rec, err)
	}
}

// TestCancelRunRPCEmitsStoppedByOperator (SIG-35, Change P-5): the tenant's
// own direct cancel through the runtime's CancelRun RPC ends a running run
// with run_stopped{stopped_by_operator}, outcome cancelled, after its pending
// approval is resolved cancelled; the run record carries the same reason.
func TestCancelRunRPCEmitsStoppedByOperator(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var mu sync.Mutex
	steps := map[string]bool{}
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		mu.Lock()
		steps[step] = true
		mu.Unlock()
		return nil
	}))
	lander := &recordingLander{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
		lander:   lander,
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	if err := w.cancelRunRPC(w.ctx, t, runID); err != nil {
		t.Fatalf("CancelRun: %v", err)
	}
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
	sigs := w.waitSignals(t, runID, 3)
	requireSignals(t, sigs, mjti, "requested", "resolved/cancelled", "stopped/stopped_by_operator")
	if got := sigs[2].Req.GetRunStopped().GetOutcome(); got != agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_CANCELLED {
		t.Fatalf("run_stopped outcome = %v, want cancelled", got)
	}
	if got := w.runRecord(t, runID).StopReason; got != runsignals.ReasonStoppedByOperator {
		t.Errorf("run record stop reason = %q, want %q", got, runsignals.ReasonStoppedByOperator)
	}
	// It does not land: no finished record, no RUN_FINISHED, no export
	// delivery, no finish step and no landing.
	if got := w.runRecord(t, runID).State; got != runrecord.StateCancelled {
		t.Errorf("run record state = %q, want cancelled (never finished)", got)
	}
	requireNoRunEvent(w.ctx, t, w, runID, events.RunFinished, "")
	mu.Lock()
	exports, finish := steps["exports"], steps["before-finish"]
	mu.Unlock()
	if exports || finish {
		t.Errorf("finish path reached (exports=%v before-finish=%v), want neither", exports, finish)
	}
	if got := len(lander.snapshot()); got != 0 {
		t.Errorf("landings = %d, want 0", got)
	}
}

// TestCancelAndKillSwitchAtStartEndsCancelled: a run whose message was
// cancelled (cancel_run) just before it started, while an operator's runs
// switch is also set, ends cancelled at run start, the same way a cancel plus
// a kill switch ends at a model step: the cancel is checked before the kill
// switches (checkRunStart and checkModelStep share the order).
func TestCancelAndKillSwitchAtStartEndsCancelled(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var modelCalls atomic.Int32
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 10,
		script: func(int32) []string {
			modelCalls.Add(1)
			return text("done")
		},
		signals: true,
	})
	watcher := controlsWatcher(w.ctx, t, w.js)
	w.wf.Controls = watcher
	w.putTenantSwitch(t, controls.KindRuns, "")
	waitSwitchSeen(t, w, watcher)
	mjti := w.newMJTI()
	var once sync.Once
	w.sender.beforeSend = func(ctx context.Context) error {
		var err error
		once.Do(func() {
			_, err = w.store.ApplyCancel(ctx, w.tk, w.at, w.cancelStoreCommand(mjti, 1), time.Now().UTC())
		})
		return err
	}
	runID := w.start(mjti)
	rec := waitRunEnded(t, w, runID)
	if rec.State != runrecord.StateCancelled || rec.StopReason != runsignals.ReasonStoppedByApp {
		t.Errorf("run record = %q/%q, want cancelled/%s (the cancel before the kill switch)", rec.State, rec.StopReason, runsignals.ReasonStoppedByApp)
	}
	if got := modelCalls.Load(); got != 0 {
		t.Errorf("model calls = %d, want 0", got)
	}
}
