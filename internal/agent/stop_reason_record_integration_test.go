package agent_test

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	restate "github.com/restatedev/sdk-go"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// requireFinishedPolicy asserts the run's one run_stopped is policy with
// outcome stopped (Change P-3, SIG-34) and its record is finished with
// StopReason equal to that emitted reason.
func requireFinishedPolicy(t *testing.T, w *cancelWorld, runID, mjti string) {
	t.Helper()
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateFinished)
	sigs := w.waitSignals(t, runID, 1)
	requireSignals(t, sigs, mjti, "stopped/policy")
	stopped := sigs[0].Req.GetRunStopped()
	if stopped.GetOutcome() != agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_STOPPED {
		t.Errorf("run_stopped outcome = %v, want stopped", stopped.GetOutcome())
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateFinished || rec.StopReason != "policy" {
		t.Errorf("run record = %q/%q, want finished with the emitted reason policy", rec.State, rec.StopReason)
	}
}

// TestAppThreadStopEndsPolicy (SIG-34, Change P-3): an app control stop of a
// running run's thread is the app's kill switch, not a cancel: the run ends
// with run_stopped{policy, stopped}, and its record is finished with
// StopReason policy, from the same value the signal carries.
func TestAppThreadStopEndsPolicy(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 10,
		regTools: []tools.Tool{&appNoopTool{started: started, release: release}},
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("noop", "{}")
			}
			return text("unreached after the stop")
		},
		signals: true,
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	select {
	case <-started:
	case <-w.ctx.Done():
		t.Fatal("the tool never started")
	}
	cmd := appStopCommand(w.settings, appauth.ControlTarget{Kind: "thread", ID: w.settings.Thread}, "stop")
	if _, _, err := w.store.ApplyStop(w.ctx, w.tk, cmd, time.Now().UTC()); err != nil {
		t.Fatalf("ApplyStop: %v", err)
	}
	releaseOnce.Do(func() { close(release) })
	requireFinishedPolicy(t, w, runID, mjti)
}

// TestAppToolStopEndsPolicy (SIG-34, Change P-3): an app tool stop that lands
// while a continuation run is running, right before its held action, ends the
// run with run_stopped{policy, stopped}; the record is finished with
// StopReason policy and the action never runs.
func TestAppToolStopEndsPolicy(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var modelCalls atomic.Int32
	tool := &contTool{modelCalls: &modelCalls}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 1,
		holdSecs: 600,
		regTools: []tools.Tool{tool},
		script: func(n int32) []string {
			modelCalls.Add(1)
			if n == 1 {
				return toolCall("write_note", heldArgs)
			}
			return text("done")
		},
		signals: true,
	})
	runID, mjti, asked := w.holdRun(t)
	newMJTI := w.newMJTI()
	var injected atomic.Bool
	injectErr := make(chan error, 1)
	t.Cleanup(agent.SetAfterContinuationClaimForTest(func() error {
		if injected.Swap(true) {
			return nil
		}
		cmd := appStopCommand(w.settings, appauth.ControlTarget{Kind: "tool", Name: "write_note"}, "incident")
		_, _, err := w.store.ApplyStop(w.ctx, w.tk, cmd, time.Now().UTC())
		injectErr <- err
		return nil
	}))
	cmd := w.continuationApproval(contCommand{mjti: mjti, run: runID, approval: asked.ApprovalID, actionHash: asked.ActionHash})
	newRun, err := w.sendContinuation(w.gwA, w.continuationToken(newMJTI), runID, cmd)
	if err != nil {
		t.Fatalf("continuation SendMessage: %v", err)
	}
	select {
	case err := <-injectErr:
		if err != nil {
			t.Fatalf("ApplyStop: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the tool stop was not injected after the claim")
	}
	requireFinishedPolicy(t, w, newRun, newMJTI)
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
}

// TestOperatorKillSwitchRecordsPolicy: an operator's runs switch seen at a
// decision point ends the run finished with run_stopped{policy}, and the
// record's StopReason is that emitted reason.
func TestOperatorKillSwitchRecordsPolicy(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 10,
		regTools: []tools.Tool{&appNoopTool{started: started, release: release}},
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("noop", "{}")
			}
			return text("unreached: the runs switch stops this step")
		},
		signals: true,
	})
	watcher := controlsWatcher(w.ctx, t, w.js)
	w.wf.Controls = watcher
	mjti := w.newMJTI()
	runID := w.start(mjti)
	select {
	case <-started:
	case <-w.ctx.Done():
		t.Fatal("the tool never started")
	}
	w.putTenantSwitch(t, controls.KindRuns, "")
	waitSwitchSeen(t, w, watcher)
	releaseOnce.Do(func() { close(release) })
	requireFinishedPolicy(t, w, runID, mjti)
}

// requireFinishedFailed asserts the run's one run_stopped is failed and its
// record is finished with StopReason failed, the emitted reason.
func requireFinishedFailed(t *testing.T, w *cancelWorld, runID, mjti string) {
	t.Helper()
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateFinished)
	requireSignals(t, w.waitSignals(t, runID, 1), mjti, "stopped/failed")
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateFinished || rec.StopReason != "failed" {
		t.Errorf("run record = %q/%q, want finished with the emitted reason failed", rec.State, rec.StopReason)
	}
	requireNotLive(w.ctx, t, w.records, runID)
}

// TestExportDeliveryFailureFinishesRecord: an export delivery that fails
// terminally ends the run with run_stopped{failed} and a finished record
// carrying that reason (it used to stay running).
func TestExportDeliveryFailureFinishesRecord(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		if step == "exports" {
			return restate.TerminalErrorf("the output grant refused the upload")
		}
		return nil
	}))
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10, signals: true})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	requireFinishedFailed(t, w, runID, mjti)
}

// TestEarlyRunFailureFinishesRecord: a terminal failure after the run record
// is written and before the loop (the approved-skill load) frees the thread,
// finishes the record with failed and sends run_stopped{failed}; the thread
// takes the next message.
func TestEarlyRunFailureFinishesRecord(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var failed atomic.Bool
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		if step == "skills" && !failed.Swap(true) {
			return restate.TerminalErrorf("approved skill bundle could not be verified")
		}
		return nil
	}))
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10, signals: true})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	requireFinishedFailed(t, w, runID, mjti)
	next := w.start(w.newMJTI())
	if out := w.waitRunOutput(t, next); out.StopReason != "final" {
		t.Errorf("next run StopReason = %q, want final: the thread was freed", out.StopReason)
	}
}

// errTransient is a non-terminal failure: Restate retries the invocation and
// replays its journal.
var errTransient = errors.New("transient failure, retried")

// TestSkillLoadFailureConsistentOnReplay (Kin review 1): the skill load fails
// on the first attempt and would succeed on a replay. The verdict is
// journaled, so the replay still ends the run failed, consistently with what
// the first attempt journaled, instead of a journal mismatch retried forever.
func TestSkillLoadFailureConsistentOnReplay(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var loads, retried atomic.Int32
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		switch step {
		case "skills":
			if loads.Add(1) == 1 {
				return restate.TerminalErrorf("approved skill bundle could not be fetched")
			}
		case "before-loop-failed":
			// Force a replay after the failure path journaled its first step.
			if retried.Add(1) == 1 {
				return errTransient
			}
		}
		return nil
	}))
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10, signals: true})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	requireFinishedFailed(t, w, runID, mjti)
	if retried.Load() < 2 {
		t.Fatalf("the failure path ran %d times, want a replay", retried.Load())
	}
	next := w.start(w.newMJTI())
	if out := w.waitRunOutput(t, next); out.StopReason != "final" {
		t.Errorf("next run StopReason = %q, want final", out.StopReason)
	}
}

// TestSkillLoadOKThenReloadFailsRetries (Kin review 1): the skill load
// succeeds and is journaled; on a replay the reload fails once. That failure
// is retried (non-terminal), never taken as a failed load, and the run ends
// normally.
func TestSkillLoadOKThenReloadFailsRetries(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var loads, replays atomic.Int32
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		switch step {
		case "skills":
			if loads.Add(1) == 2 {
				return errTransient
			}
		case "after-skills":
			if replays.Add(1) == 1 {
				return errTransient
			}
		}
		return nil
	}))
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10, signals: true})
	runID := w.start(w.newMJTI())
	if out := w.waitRunOutput(t, runID); out.StopReason != "final" {
		t.Fatalf("StopReason = %q, want final", out.StopReason)
	}
	if loads.Load() < 3 {
		t.Errorf("skill loads = %d, want the failed reload retried", loads.Load())
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateFinished || rec.StopReason != "" {
		t.Errorf("run record = %q/%q, want finished with no stop reason", rec.State, rec.StopReason)
	}
}

// TestExportFailureNonTerminalEnds (Kin review 5): a non-terminal error on the
// export-delivery exit, after RUN_ERROR and run_stopped are journaled, ends
// the workflow with a terminal error instead of retrying forever.
func TestExportFailureNonTerminalEnds(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var calls atomic.Int32
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		if step == "exports" {
			calls.Add(1)
			return errTransient
		}
		return nil
	}))
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10, signals: true})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	requireFinishedFailed(t, w, runID, mjti)
	deadline := time.Now().Add(30 * time.Second)
	for {
		var out agent.RunOutput
		err := w.ing.WorkflowOutput(w.ctx, "Run", runID, &out)
		var httpErr *restatex.HTTPError
		notReady := errors.As(err, &httpErr) && (httpErr.Status == 470 ||
			(httpErr.Status == http.StatusNotFound && strings.Contains(httpErr.Debug(), "invocation not found")))
		if err != nil && !notReady {
			break // the workflow ended with its terminal error
		}
		if err == nil {
			t.Fatalf("workflow output = %+v, want a terminal error", out)
		}
		if time.Now().After(deadline) {
			t.Fatalf("the workflow never ended (export exit retried %d times)", calls.Load())
		}
		time.Sleep(200 * time.Millisecond)
	}
}
