package agent_test

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// failOnce returns a hook that fails the named step once with a transient
// error, after the step's write applied.
func failOnce(step string) func(string) error {
	var fired atomic.Bool
	return func(s string) error {
		if s == step && !fired.Swap(true) {
			return errTransient
		}
		return nil
	}
}

// TestRetriedFinishCASEmits (Kin review 1): the run's finish CAS applies, then
// its step is retried; the re-run counts its own write as won and the one
// run_stopped still goes out, equal to the record's reason.
func TestRetriedFinishCASEmits(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	t.Cleanup(agent.SetRunFailForTest(failOnce("finish-cas-applied")))
	w, _, _, started, open := blockedRunWorld(t)
	mjti := w.newMJTI()
	runID := w.start(mjti)
	<-started
	cmd := appStopCommand(w.settings, appauth.ControlTarget{Kind: "thread", ID: w.settings.Thread}, "stop")
	if _, _, err := w.store.ApplyStop(w.ctx, w.tk, cmd, time.Now().UTC()); err != nil {
		t.Fatalf("ApplyStop: %v", err)
	}
	open()
	requireFinishedPolicy(t, w, runID, mjti)
	w.requireStableSignals(t, runID, mjti, "stopped/policy")
}

// TestRetriedCancelCASEmits (Kin review 1): the run's own running ->
// cancelled CAS applies, then its step is retried; the re-run still resolves
// the open approval and sends run_stopped{stopped_by_app}.
func TestRetriedCancelCASEmits(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	t.Cleanup(agent.SetRunFailForTest(failOnce("cancel-cas-applied")))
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
	w.requireStableSignals(t, runID, mjti, "requested", "resolved/cancelled", "stopped/stopped_by_app")
	if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", rec.State)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled || rec.StopReason != "stopped_by_app" {
		t.Errorf("run record = %q/%q, want cancelled/stopped_by_app", rec.State, rec.StopReason)
	}
}

// TestRetriedAbandonCompletes (Kin review 1): Abandon's mark applies, then
// its step is retried; the re-run counts its own write as won, so the thread
// slot is still released and the one run_stopped{failed} still goes out.
func TestRetriedAbandonCompletes(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	t.Cleanup(agent.SetRunFailForTest(failOnce("abandon-cas-applied")))
	w, _, _, started, open := blockedRunWorld(t)
	mjti := w.newMJTI()
	runID := w.start(mjti)
	<-started
	t.Cleanup(agent.SetStuckRunGraceForTest(-time.Hour))
	if n, err := w.wf.AbandonStuckRuns(w.ctx, time.Now()); err != nil || n != 1 {
		t.Fatalf("sweep = %d, %v; want 1 after the retried write", n, err)
	}
	w.requireStableSignals(t, runID, mjti, "stopped/failed")
	requireAbandonedRecord(t, w, runID)
	// The slot is free while the stuck tool still blocks.
	if _, err := w.sendMessage(w.gwA, w.messageToken(w.newMJTI(), "hi")); err != nil {
		t.Fatalf("next SendMessage = %v, want the thread free", err)
	}
	open()
}

// TestToolRetryAbandonedNoInvocation (Kin review 2b): a tool step retrying
// across an abandon reads the mark at the start of each attempt; once the
// run is abandoned and the failure clears, the tool is never invoked, no model
// call follows and the run ends quietly with the one run_stopped{failed}.
func TestToolRetryAbandonedNoInvocation(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var failing atomic.Bool
	failing.Store(true)
	var attempts atomic.Int32
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		if step == "tool-attempt" {
			attempts.Add(1)
			if failing.Load() {
				return errTransient
			}
		}
		return nil
	}))
	tool := &appNoopTool{}
	var modelCalls atomic.Int32
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 10,
		signals:  true,
		regTools: []tools.Tool{tool},
		script: func(n int32) []string {
			modelCalls.Add(1)
			if n == 1 {
				return toolCall("noop", "{}")
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	deadline := time.Now().Add(30 * time.Second)
	for attempts.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("the tool step never retried")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Cleanup(agent.SetStuckRunGraceForTest(-time.Hour))
	if n, err := w.wf.AbandonStuckRuns(w.ctx, time.Now()); err != nil || n != 1 {
		t.Fatalf("sweep = %d, %v; want 1", n, err)
	}
	failing.Store(false)
	var out agent.RunOutput
	if err := waitWorkflowOutput(w.ctx, t, w.ing, runID, &out); err == nil {
		t.Fatalf("workflow output = %+v, want the abandoned terminal error", out)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("tool invocations = %d, want 0", got)
	}
	if got := modelCalls.Load(); got != 1 {
		t.Errorf("model calls = %d, want 1", got)
	}
	requireNoFinalEvent(t, w, runID)
	w.requireStableSignals(t, runID, mjti, "stopped/failed")
	requireAbandonedRecord(t, w, runID)
}

// TestApprovalNotCreatedAfterAbandon (Kin review 2c): a run abandoned right
// before it would create an approval creates none (no approval_requested
// after the run_stopped) and ends quietly.
func TestApprovalNotCreatedAfterAbandon(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	var fired atomic.Bool
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		if step == "before-approval" && !fired.Swap(true) {
			restore := agent.SetStuckRunGraceForTest(-time.Hour)
			defer restore()
			if n, err := w.wf.AbandonStuckRuns(w.ctx, time.Now()); err != nil || n != 1 {
				t.Errorf("sweep = %d, %v; want 1", n, err)
			}
		}
		return nil
	}))
	mjti := w.newMJTI()
	runID := w.start(mjti)
	var out agent.RunOutput
	if err := waitWorkflowOutput(w.ctx, t, w.ing, runID, &out); err == nil {
		t.Fatalf("workflow output = %+v, want the abandoned terminal error", out)
	}
	w.requireStableSignals(t, runID, mjti, "stopped/failed")
	requireNoFinalEvent(t, w, runID)
}

// TestPendingApprovalResolvedOnAbandon (Kin review 2c): an approval the run
// created before the abandon is resolved cancelled by Abandon, before its
// run_stopped.
func TestPendingApprovalResolvedOnAbandon(t *testing.T) {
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
	waitRunPendingApproval(t, w, runID)
	t.Cleanup(agent.SetStuckRunGraceForTest(-time.Hour))
	if n, err := w.wf.AbandonStuckRuns(w.ctx, time.Now()); err != nil || n != 1 {
		t.Fatalf("sweep = %d, %v; want 1", n, err)
	}
	w.requireStableSignals(t, runID, mjti, "requested", "resolved/cancelled", "stopped/failed")
	if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", rec.State)
	}
}

// waitRunPendingApproval waits until the run record names its pending
// approval.
func waitRunPendingApproval(t *testing.T, w *cancelWorld, runID string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if rec, err := w.records.Get(w.ctx, w.tk, runID); err == nil && rec.PendingApproval != "" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the run record never named its pending approval")
}

// TestCompleteThreadConflictAfterAbandon (Kin review 3): a run abandoned
// between its last check and releasing its thread finds the slot already
// freed by Abandon (409) and ends quietly with the one run_stopped{failed}.
func TestCompleteThreadConflictAfterAbandon(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10, signals: true})
	var fired atomic.Bool
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		if step == "before-complete" && !fired.Swap(true) {
			restore := agent.SetStuckRunGraceForTest(-time.Hour)
			defer restore()
			if n, err := w.wf.AbandonStuckRuns(w.ctx, time.Now()); err != nil || n != 1 {
				t.Errorf("sweep = %d, %v; want 1", n, err)
			}
		}
		return nil
	}))
	mjti := w.newMJTI()
	runID := w.start(mjti)
	var out agent.RunOutput
	err := waitWorkflowOutput(w.ctx, t, w.ing, runID, &out)
	if err == nil || !strings.Contains(testenv.ErrDetail(err), "abandoned") {
		t.Fatalf("workflow output = %+v, %v; want the abandoned terminal error", out, err)
	}
	requireNoFinalEvent(t, w, runID)
	w.requireStableSignals(t, runID, mjti, "stopped/failed")
	requireAbandonedRecord(t, w, runID)
}

// TestApprovalWindowClosedByOutbox (Kin, option ii): Abandon lands after the
// run's journaled check and before its approval-creating Transition. The
// outbox, which already took run_stopped, refuses the creation: no approval
// and no approval_requested ever exist, and the run ends quietly.
func TestApprovalWindowClosedByOutbox(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	var fired atomic.Bool
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		if step == "approval-checked" && !fired.Swap(true) {
			restore := agent.SetStuckRunGraceForTest(-time.Hour)
			defer restore()
			if n, err := w.wf.AbandonStuckRuns(w.ctx, time.Now()); err != nil || n != 1 {
				t.Errorf("sweep = %d, %v; want 1", n, err)
			}
		}
		return nil
	}))
	mjti := w.newMJTI()
	runID := w.start(mjti)
	var out agent.RunOutput
	if err := waitWorkflowOutput(w.ctx, t, w.ing, runID, &out); err == nil {
		t.Fatalf("workflow output = %+v, want a quiet terminal end", out)
	}
	if !fired.Load() {
		t.Fatal("the window hook never ran")
	}
	w.requireStableSignals(t, runID, mjti, "stopped/failed")
	requireNoFinalEvent(t, w, runID)
	requireAbandonedRecord(t, w, runID)
	if rec := w.runRecord(t, runID); rec.PendingApproval != "" {
		t.Errorf("run record names pending approval %q, want none", rec.PendingApproval)
	}
}
