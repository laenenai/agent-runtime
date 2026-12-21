package agent_test

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// signalKind renders one received signal as kind[/outcome or reason].
func signalKind(s appfake.Signal) string {
	switch {
	case s.Req.GetApprovalRequested() != nil:
		return "requested"
	case s.Req.GetApprovalResolved() != nil:
		return "resolved/" + strings.ToLower(strings.TrimPrefix(s.Req.GetApprovalResolved().GetOutcome().String(), "APPROVAL_OUTCOME_"))
	case s.Req.GetRunStopped() != nil:
		return "stopped/" + strings.ToLower(strings.TrimPrefix(s.Req.GetRunStopped().GetReason().String(), "RUN_STOP_REASON_"))
	}
	return "?"
}

// waitSignals waits until the fake app accepted want signals of run (by
// distinct signal id) and returns them in arrival order.
func (w *cancelWorld) waitSignals(t *testing.T, run string, want int) []appfake.Signal {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for {
		got := w.acceptedSignals(run)
		if len(got) >= want {
			time.Sleep(300 * time.Millisecond) // anything extra would arrive now
			return w.acceptedSignals(run)
		}
		if time.Now().After(deadline) {
			t.Fatalf("run %s: %d signals %v, want %d", run, len(got), kindsOfSignals(got), want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (w *cancelWorld) acceptedSignals(run string) []appfake.Signal {
	var out []appfake.Signal
	for _, s := range w.app.Signals(run) {
		if s.Result == agentsv1.ReportRunSignalResponse_RESULT_ACCEPTED {
			out = append(out, s)
		}
	}
	return out
}

func kindsOfSignals(sigs []appfake.Signal) []string {
	out := make([]string, 0, len(sigs))
	for _, s := range sigs {
		out = append(out, signalKind(s))
	}
	return out
}

// requireSignals checks the accepted signals' kinds, strictly increasing seq,
// and that each token bound its body (sig = signal_id, sseq = seq, the run's
// mjti).
func requireSignals(t *testing.T, sigs []appfake.Signal, mjti string, want ...string) {
	t.Helper()
	if got := kindsOfSignals(sigs); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("signals = %v, want %v", got, want)
	}
	var last uint64
	for _, s := range sigs {
		if s.Req.GetSeq() <= last {
			t.Fatalf("seq %d after %d: not the next per-run seq", s.Req.GetSeq(), last)
		}
		last = s.Req.GetSeq()
		if s.Scope != "run.signal" || s.Sig != s.Req.GetSignalId() || s.SSeq != s.Req.GetSeq() ||
			s.MJTI != mjti || s.Req.GetMjti() != mjti {
			t.Fatalf("token does not bind the body: scope %s sig %s sseq %d mjti %s, body %s/%d/%s",
				s.Scope, s.Sig, s.SSeq, s.MJTI, s.Req.GetSignalId(), s.Req.GetSeq(), s.Req.GetMjti())
		}
	}
}

func approvalScript(n int32) []string {
	if n == 1 {
		return toolCall("write_note", `{"title":"test"}`)
	}
	return text("done")
}

// TestCancelledRunEmitsRunStopped (SIG-14): the app's cancel_run ends a run
// with run_stopped{stopped_by_app}, an operator kill with
// run_stopped{stopped_by_operator}; each waiting approval is resolved
// cancelled first, and every signal takes the next per-run seq.
func TestCancelledRunEmitsRunStopped(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		// Each of the two runs asks for the tool on its first model call.
		script: func(n int32) []string {
			if n <= 2 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
		signals: true,
	})

	// The app's cancel_run.
	mjti := w.newMJTI()
	runID := w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	if res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1); err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel = %v, %v", res, err)
	}
	w.waitRunCancelled(t, runID)
	requireSignals(t, w.waitSignals(t, runID, 3), mjti, "requested", "resolved/cancelled", "stopped/stopped_by_app")
	stopped := w.acceptedSignals(runID)[2].Req.GetRunStopped()
	if stopped.GetOutcome() != agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_CANCELLED {
		t.Fatalf("outcome = %v, want cancelled", stopped.GetOutcome())
	}

	// An operator kill (the run workflow's Cancel, as CancelRun calls it). The
	// waiting run notices it at its next delivery-backstop poll.
	defer agent.SetApprovalPollForTest(300*time.Millisecond, time.Second, 3)()
	mjti = w.newMJTI()
	runID = w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	if err := w.ing.Call(w.ctx, "Run", runID, "Cancel", agent.RunCancelInput{TenantKey: w.tk}, nil); err != nil {
		t.Fatalf("Run/Cancel: %v", err)
	}
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
	requireSignals(t, w.waitSignals(t, runID, 3), mjti, "requested", "resolved/cancelled", "stopped/stopped_by_operator")
}

// TestCancelledHeldRunEmitsRunStopped (SIG-14, held row): a held run's cancel
// emits approval_resolved{cancelled} then run_stopped{stopped_by_app} from the
// cancel's Transition, after the hold's approval_resolved{held}.
func TestCancelledHeldRunEmitsRunStopped(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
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
	rec := w.runRecord(t, runID)
	if rec.HeldUntil == 0 {
		t.Fatal("the held run's record has no held_until")
	}
	if res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1); err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel held run = %v, %v", res, err)
	}
	requireSignals(t, w.waitSignals(t, runID, 4), mjti, "requested", "resolved/held", "resolved/cancelled", "stopped/stopped_by_app")
}

// TestCancelHeldRunRepeatAfterExhaustedRetries: the cancel handler writes the
// cancel record, then its held -> cancelled Transition is refused as
// Unavailable until the handler's retries run out and the call fails. The app
// retries the same command (equal seq): the handler redoes the remaining steps,
// so the held run ends cancelled with run_stopped{stopped_by_app}, and the
// hold sweeper never later expires it.
func TestCancelHeldRunRepeatAfterExhaustedRetries(t *testing.T) {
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
	asked := w.waitHeld(t, runID)
	requireSignals(t, w.waitSignals(t, runID, 2), mjti, "requested", "resolved/held")
	heldUntil := w.runRecord(t, runID).HeldUntil
	if heldUntil == 0 {
		t.Fatal("the held run's record has no held_until")
	}
	approvalKey := w.approvalKey(t, runID, asked.ApprovalID)

	// First try: the cancel record is written, the Transition never succeeds.
	w.signals.failHeldCancel.Store(true)
	if res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1); err == nil {
		t.Fatalf("cancel with the outbox down = %v; want an error", res)
	}
	if got := w.signals.heldCancelCalls.Load(); got < 2 {
		t.Fatalf("held cancel transition tries = %d, want 2", got)
	}
	if ok, err := w.store.Cancelled(w.ctx, w.tk, w.at, mjti, time.Now()); err != nil || !ok {
		t.Fatalf("cancel record = %v, %v; want written", ok, err)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateHeld {
		t.Fatalf("run state after the failed cancel = %q, want still held", rec.State)
	}

	// The app retries the same command: equal seq redoes the remaining steps.
	w.signals.failHeldCancel.Store(false)
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("repeated cancel = %v, %v; want stale (already recorded) after finishing", res, err)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateCancelled {
		t.Fatalf("approval state = %q, want cancelled", rec.State)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled {
		t.Fatalf("run state = %q, want cancelled", rec.State)
	}
	sigs := w.waitSignals(t, runID, 4)
	requireSignals(t, sigs, mjti, "requested", "resolved/held", "resolved/cancelled", "stopped/stopped_by_app")
	if got := sigs[3].Req.GetRunStopped().GetOutcome(); got != agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_CANCELLED {
		t.Fatalf("run_stopped outcome = %v, want cancelled", got)
	}

	// The hold sweeper finds nothing to expire at or after held_until.
	if n, err := w.wf.ExpireHeldPastUntil(w.ctx, time.Unix(heldUntil+1, 0)); err != nil || n != 0 {
		t.Fatalf("sweeper expired %d, %v; want 0", n, err)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateCancelled {
		t.Fatalf("approval state after the sweep = %q, want cancelled", rec.State)
	}
}

// TestCancelHeldRunLowerSeqStale: with a cancel record at seq 2 whose later
// steps never ran, a cancel at seq 1 is Stale and changes nothing: the run
// stays held and no signal goes out.
func TestCancelHeldRunLowerSeqStale(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 1,
		holdSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := w.waitHeld(t, runID)
	requireSignals(t, w.waitSignals(t, runID, 2), mjti, "requested", "resolved/held")
	approvalKey := w.approvalKey(t, runID, asked.ApprovalID)

	// Only the record at seq 2: the handler's later steps never ran.
	if res, err := w.store.ApplyCancel(w.ctx, w.tk, w.at, w.cancelStoreCommand(mjti, 2), time.Now().UTC()); err != nil || res != appcontrols.Applied {
		t.Fatalf("ApplyCancel seq 2 = %v, %v; want applied", res, err)
	}
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("lower-seq cancel = %v, %v; want stale", res, err)
	}
	if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateHeld {
		t.Fatalf("approval state = %q, want still held", rec.State)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateHeld {
		t.Fatalf("run state = %q, want still held", rec.State)
	}
	time.Sleep(time.Second)
	requireSignals(t, w.acceptedSignals(runID), mjti, "requested", "resolved/held")
	w.signals.inputsMu.Lock()
	defer w.signals.inputsMu.Unlock()
	for _, raw := range w.signals.inputs {
		if strings.Contains(string(raw), `"to":"cancelled"`) {
			t.Fatalf("a lower-seq cancel tried a transition: %s", raw)
		}
	}
}

// TestRunningRunCancelledWhileWaiting (SIG-17): the cancel handler's
// Transition resolves the waiting approval (author cancel:...) and the run
// then enqueues run_stopped, in that seq order; exactly one
// approval_resolved{cancelled} goes out.
func TestRunningRunCancelledWhileWaiting(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	if res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1); err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel = %v, %v", res, err)
	}
	w.waitRunCancelled(t, runID)
	if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); !strings.HasPrefix(rec.Author, "cancel:") {
		t.Fatalf("approval author = %q, want the cancel handler's", rec.Author)
	}
	requireSignals(t, w.waitSignals(t, runID, 3), mjti, "requested", "resolved/cancelled", "stopped/stopped_by_app")
	resolved := 0
	for _, s := range w.app.Signals(runID) {
		if s.Req.GetApprovalResolved() != nil && s.Result == agentsv1.ReportRunSignalResponse_RESULT_ACCEPTED {
			resolved++
		}
	}
	if resolved != 1 {
		t.Fatalf("approval_resolved{cancelled} accepted %d times, want 1", resolved)
	}
}

// TestRunSeesCancelBeforeHandlerTransition (SIG-20): the cancel handler is
// paused between ApplyCancel and its Transition; the run's timeout path sees
// the cancel, resolves the approval itself and enqueues run_stopped. When the
// handler resumes, its Transition finds the record cancelled and the
// deterministic id makes its signal a no-op: exactly one
// approval_resolved{cancelled}, before run_stopped. (The reverse order is
// TestRunningRunCancelledWhileWaiting.)
func TestRunSeesCancelBeforeHandlerTransition(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 3,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseFn := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseFn)
	var paused atomic.Bool
	restore := agent.SetAfterCancelApplyForTest(func() error {
		paused.Store(true)
		<-release
		return nil
	})
	defer restore()

	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	type result struct {
		res *v1.ApplyAppControlResponse
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
		done <- result{res, err}
	}()
	// The run times out, sees the cancel record and resolves the approval.
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
	if !paused.Load() {
		t.Fatal("the cancel handler was not paused before its Transition")
	}
	// The run resolves the approval in its final step, which may follow the
	// record's state change: wait for it.
	key := w.approvalKey(t, runID, asked.ApprovalID)
	deadline := time.Now().Add(20 * time.Second)
	for w.approvalRecord(t, key).State == approvalstate.StatePending && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if rec := w.approvalRecord(t, key); rec.Author != "run:"+runID || rec.State != approvalstate.StateCancelled {
		t.Fatalf("approval = %+v, want cancelled by the run", rec)
	}
	releaseFn()
	if r := <-done; r.err != nil || r.res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel = %v, %v", r.res, r.err)
	}
	requireSignals(t, w.waitSignals(t, runID, 3), mjti, "requested", "resolved/cancelled", "stopped/stopped_by_app")
	if n := len(w.app.Signals(runID)); n != 3 {
		t.Fatalf("app received %d requests, want 3: the handler's late transition must enqueue nothing", n)
	}
}

// TestSignalCrashBetweenEventAndEnqueue (W3-3): a run killed after its final
// event and before its run_stopped enqueue replays: the event is not
// published twice, and run_stopped is delivered exactly once.
func TestSignalCrashBetweenEventAndEnqueue(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var crashed atomic.Int32
	restore := agent.SetBeforeRunStoppedEnqueueForTest(func() error {
		if crashed.Add(1) == 1 {
			return errors.New("killed between the final event and the enqueue")
		}
		return nil
	})
	defer restore()
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	if res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1); err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel = %v, %v", res, err)
	}
	requireSignals(t, w.waitSignals(t, runID, 3), mjti, "requested", "resolved/cancelled", "stopped/stopped_by_app")
	if crashed.Load() < 2 {
		t.Fatalf("the enqueue ran %d times, want a crash and a replay", crashed.Load())
	}
	finals := 0
	for _, e := range replayEvents(w.ctx, t, w.js, runID) {
		if e.Type == events.RunError || e.Type == events.RunFinished {
			finals++
		}
	}
	if finals != 1 {
		t.Fatalf("final events = %d, want 1", finals)
	}
	stops := 0
	for _, s := range w.app.Signals(runID) {
		if s.Req.GetRunStopped() != nil {
			stops++
		}
	}
	if stops != 1 {
		t.Fatalf("run_stopped sent %d times, want 1", stops)
	}
}

// TestSignalBeforeSendMessageResponse (SIG-10, runtime side): the gateway's
// SendMessage response is held back until the app has received the run's
// approval_requested, and the test asserts that order: the signal arrives
// first, keyed by the message token's jti (the body's mjti equals the call
// token's), naming the run id that SendMessage then returns.
func TestSignalBeforeSendMessageResponse(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	w.sender.afterCall = func(service, handler string, err error) error {
		if err != nil || service != agent.ThreadGateServiceName || handler != "Send" {
			return err
		}
		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) {
			if len(w.app.AllSignals()) > 0 {
				return nil
			}
			time.Sleep(20 * time.Millisecond)
		}
		return errors.New("no signal before the SendMessage response")
	}
	mjti := w.newMJTI()
	runID := w.start(mjti)
	returned := time.Now()
	sigs := w.waitSignals(t, runID, 1)
	requireSignals(t, sigs, mjti, "requested")
	if !sigs[0].At.Before(returned) {
		t.Fatalf("signal arrived at %v, after SendMessage returned at %v", sigs[0].At, returned)
	}
	if sigs[0].Req.GetRunId() != runID {
		t.Fatalf("run id = %s, want %s", sigs[0].Req.GetRunId(), runID)
	}
	body := sigs[0].Req.GetApprovalRequested()
	if body.GetTool() != "write_note" || body.GetArgumentsJson() != `{"title":"test"}` || body.GetExpiresAt() == nil {
		t.Fatalf("approval_requested = %v", body)
	}
}

// TestApproveTimeoutAfterTransitionWon (W4-2): Approve's call times out after
// its Transition won. The app's re-signed copy takes erratum E-3's
// same-decision path and gets the original success; the tool runs once and
// one approval_resolved{decided} goes out.
func TestApproveTimeoutAfterTransitionWon(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{tool},
		script:   approvalScript,
		signals:  true,
	})
	var lost atomic.Bool
	lost.Store(true)
	w.sender.afterCall = func(service, handler string, err error) error {
		if err == nil && service == "RunSignalsGate" && handler == "Transition" && lost.CompareAndSwap(true, false) {
			return errors.New("deadline exceeded after the transition won")
		}
		return err
	}
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	if err := w.approveOnGateway(w.ctx, runID, mjti, asked); err == nil {
		t.Fatal("the first Approve succeeded although its answer was lost")
	}
	if err := w.approveOnGateway(w.ctx, runID, mjti, asked); err != nil {
		t.Fatalf("re-signed Approve: %v, want the original success", err)
	}
	out := w.waitRunOutput(t, runID)
	if out.StopReason != "final" {
		t.Fatalf("StopReason = %q", out.StopReason)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Fatalf("tool ran %d times, want once", got)
	}
	requireSignals(t, w.waitSignals(t, runID, 2), mjti, "requested", "resolved/decided")
}

// TestHeldExpiredAtHeldUntil: the hold sweeper moves a held approval past its
// held_until to expired through RunSignals/Transition (author
// sweeper:<held_until>), pushes approval_resolved{expired}, publishes
// approval.resolved{expired} and ends the run record.
func TestHeldExpiredAtHeldUntil(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 1,
		holdSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := w.waitHeld(t, runID)
	w.waitSignals(t, runID, 2)
	rec := w.runRecord(t, runID)
	if n, err := w.wf.ExpireHeldPastUntil(w.ctx, time.Unix(rec.HeldUntil-1, 0)); err != nil || n != 0 {
		t.Fatalf("before held_until: expired %d, %v; want 0", n, err)
	}
	if n, err := w.wf.ExpireHeldPastUntil(w.ctx, time.Unix(rec.HeldUntil, 0)); err != nil || n != 1 {
		t.Fatalf("at held_until: expired %d, %v; want 1", n, err)
	}
	approval := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID))
	if approval.State != approvalstate.StateExpired || approval.Author != fmt.Sprintf("sweeper:%d", rec.HeldUntil) {
		t.Fatalf("approval = %+v, want expired by the sweeper", approval)
	}
	if got := w.runRecord(t, runID); got.State != runrecord.StateFinished {
		t.Fatalf("run record = %q, want finished", got.State)
	}
	requireSignals(t, w.waitSignals(t, runID, 3), mjti, "requested", "resolved/held", "resolved/expired")
	history, err := events.History(w.ctx, w.js, runID)
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	if !hasResolved(history, asked.ApprovalID, false, "expired") {
		t.Fatal("events lack approval.resolved expired")
	}
}

// TestRunStopReasonMapping maps every run stop onto run_stopped's closed list:
// a normal finish and a hold emit nothing; decision_delivery_failed and
// controls_unavailable keep their names; a stop with no contract equivalent is
// failed.
func TestRunStopReasonMapping(t *testing.T) {
	t.Parallel()
	for stop, want := range map[string]string{
		"limit_steps":              runsignals.ReasonLimitSteps,
		"limit_time":               runsignals.ReasonLimitTime,
		"stopped":                  runsignals.ReasonPolicy,
		"policy":                   runsignals.ReasonPolicy,
		"controls_unavailable":     runsignals.ReasonControlsUnavailable,
		"decision_delivery_failed": runsignals.ReasonDecisionDeliveryFailed,
		// An app control stop is policy (Change P-3); stopped_by_app is the
		// app's cancel_run only, decided by cancelStopReason.
		"stopped_by_app":        runsignals.ReasonPolicy,
		"registry_unavailable":  runsignals.ReasonFailed,
		"model_key_unavailable": runsignals.ReasonFailed,
		"hold_state_too_large":  runsignals.ReasonFailed,
	} {
		got, ok := agent.RunStopReasonForTest(stop)
		if !ok || got != want {
			t.Errorf("%s -> %q, %v; want %q", stop, got, ok, want)
		}
	}
	for _, stop := range []string{"", "final", "awaiting_approval"} {
		if got, ok := agent.RunStopReasonForTest(stop); ok {
			t.Errorf("%q emits run_stopped %q, want none", stop, got)
		}
	}
}

// TestEndThreadEmitsThreadEnded (SIG-24): end_thread on a thread with a run
// waiting on an approval emits approval_resolved{cancelled}, then
// run_stopped{thread_ended}.
func TestEndThreadEmitsThreadEnded(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	now := time.Now()
	raw := w.app.SignControl(map[string]any{
		"tenant":           "t1",
		"action":           "end_thread",
		"reason":           "",
		"seq":              1,
		"decided":          now.Unix(),
		"duration_seconds": 0,
		"jti":              fmt.Sprintf("end_%d", now.UnixNano()),
		"iat":              now.Unix(),
		"exp":              now.Unix() + 300,
		"target":           map[string]any{"kind": "thread", "id": "s1"},
	})
	res, err := w.controlA.ApplyAppControl(w.ctx, connect.NewRequest(&v1.ApplyAppControlRequest{Command: raw}))
	if err != nil || res.Msg.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("end_thread = %v, %v", res, err)
	}
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
	requireSignals(t, w.waitSignals(t, runID, 3), mjti, "requested", "resolved/cancelled", "stopped/thread_ended")
}
