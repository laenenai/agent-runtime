package agent_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// putTenantSwitch writes one operator kill switch for the world's tenant key.
func (w *cancelWorld) putTenantSwitch(t *testing.T, kind controls.Kind, name string) {
	t.Helper()
	key, err := controls.Key(kind, name, w.tk)
	if err != nil {
		t.Fatalf("controls.Key: %v", err)
	}
	kv, err := w.js.KeyValue(w.ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("controls bucket: %v", err)
	}
	value, err := json.Marshal(controls.Switch{State: "stopped", Reason: "kill", By: "tester", At: time.Now().UTC()})
	if err != nil {
		t.Fatalf("encode switch: %v", err)
	}
	if _, err := kv.Put(w.ctx, key, value); err != nil {
		t.Fatalf("put switch: %v", err)
	}
}

// waitSwitchSeen waits until the watcher's snapshot reports the runs switch.
func waitSwitchSeen(t *testing.T, w *cancelWorld, watcher *controls.Watcher) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := watcher.Snapshot().Stopped(controls.KindRuns, "", w.tk, time.Now().UTC()); ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the watcher never saw the runs switch")
}

// TestAppStopCancelsApprovalSignalled (review item 1): an app stop that covers
// a pending approval cancels it through RunSignals/Transition with its
// approval_resolved{cancelled}; exactly one reaches the app, before
// run_stopped.
func TestAppStopCancelsApprovalSignalled(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	agent.ResetInflightForTest()
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	watcher := controlsWatcher(w.ctx, t, w.js)
	w.wf.Controls = watcher
	startInflightStopper(w.ctx, t, watcher, w.ing)

	mjti := w.newMJTI()
	runID := w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	cmd := appStopCommand(w.settings, appauth.ControlTarget{Kind: "thread", ID: w.settings.Thread}, "stop")
	if _, _, err := w.store.ApplyStop(w.ctx, w.tk, cmd, time.Now().UTC()); err != nil {
		t.Fatalf("ApplyStop: %v", err)
	}
	out := w.waitRunOutput(t, runID)
	if out.StopReason != "stopped_by_app" {
		t.Fatalf("StopReason = %q, want stopped_by_app", out.StopReason)
	}
	// An app control stop is the app's kill switch: policy, not a cancel
	// (Change P-3).
	requireSignals(t, w.waitSignals(t, runID, 3), mjti, "requested", "resolved/cancelled", "stopped/policy")
	resolved := 0
	for _, s := range w.app.Signals(runID) {
		if s.Req.GetApprovalResolved() != nil {
			resolved++
		}
	}
	if resolved != 1 {
		t.Fatalf("approval_resolved reached the app %d times, want 1", resolved)
	}
}

// TestOperatorKillSwitchIsPolicy (review item 2a): an operator's runs or model
// kill switch ends a run with run_stopped{policy} (outcome stopped), both at a
// decision point (the model step's switch check) and in flight (the switch
// dispatcher calls the run's Cancel). stopped_by_operator stays for an
// operator's cancel of one run (TestCancelledRunEmitsRunStopped).
func TestOperatorKillSwitchIsPolicy(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	defer agent.SetApprovalPollForTest(300*time.Millisecond, time.Second, 3)()
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	noop := &appNoopTool{started: started, release: release}
	var calls atomic.Int32
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{noop, &approvalTool{}},
		script: func(int32) []string {
			switch calls.Add(1) {
			case 1:
				return toolCall("noop", "{}")
			case 2:
				return text("unreached: the runs switch stops this step")
			default:
				return toolCall("write_note", `{"title":"test"}`)
			}
		},
		signals: true,
	})
	watcher := controlsWatcher(w.ctx, t, w.js)
	w.wf.Controls = watcher

	// At a decision point: the switch is set while a tool runs, and the
	// next model step refuses.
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
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateFinished)
	requireSignals(t, w.waitSignals(t, runID, 1), mjti, "stopped/policy")
	if got := w.acceptedSignals(runID)[0].Req.GetRunStopped().GetOutcome().String(); got != "RUN_STOP_OUTCOME_STOPPED" {
		t.Fatalf("outcome = %s, want stopped", got)
	}
}

// TestOperatorKillSwitchInFlightIsPolicy (review item 2a, in flight): the
// runs switch reaches a run waiting on an approval through the run's Cancel;
// its approval is withdrawn and run_stopped carries policy.
func TestOperatorKillSwitchInFlightIsPolicy(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	defer agent.SetApprovalPollForTest(300*time.Millisecond, time.Second, 3)()
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	watcher := controlsWatcher(w.ctx, t, w.js)
	w.wf.Controls = watcher
	mjti := w.newMJTI()
	runID := w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	w.putTenantSwitch(t, controls.KindRuns, "")
	waitSwitchSeen(t, w, watcher)
	// What the switch dispatcher's stopRun does for a run.
	if err := w.ing.Call(w.ctx, "Run", runID, "Cancel", agent.RunCancelInput{TenantKey: w.tk}, nil); err != nil {
		t.Fatalf("Run/Cancel: %v", err)
	}
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
	requireSignals(t, w.waitSignals(t, runID, 3), mjti, "requested", "resolved/cancelled", "stopped/policy")
}

// TestCancelReasonReadRetried (review item 2b): a failed read of the cancel
// and end_thread records is never taken as "nothing found". A transient
// failure is retried and the reason is the one the stores give
// (stopped_by_operator here); stores that stay unreadable past the retry
// bound give controls_unavailable.
func TestCancelReasonReadRetried(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	defer agent.SetApprovalPollForTest(300*time.Millisecond, time.Second, 3)()
	defer agent.SetCancelReasonRetryForTest(2 * time.Second)()
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script: func(n int32) []string {
			if n <= 2 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
		signals: true,
	})

	// Transient: the store fails, then recovers within the retry bound.
	mjti := w.newMJTI()
	runID := w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	w.runStore.fails.Store(0)
	w.runStore.fail.Store(true)
	go func() {
		time.Sleep(700 * time.Millisecond)
		w.runStore.fail.Store(false)
	}()
	if err := w.ing.Call(w.ctx, "Run", runID, "Cancel", agent.RunCancelInput{TenantKey: w.tk}, nil); err != nil {
		t.Fatalf("Run/Cancel: %v", err)
	}
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
	requireSignals(t, w.waitSignals(t, runID, 3), mjti, "requested", "resolved/cancelled", "stopped/stopped_by_operator")
	if w.runStore.fails.Load() == 0 {
		t.Fatal("the cancel-reason read never failed: the transient error was not injected")
	}

	// Final failure: the store stays down past the bound.
	mjti = w.newMJTI()
	runID = w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	w.runStore.fail.Store(true)
	defer w.runStore.fail.Store(false)
	if err := w.ing.Call(w.ctx, "Run", runID, "Cancel", agent.RunCancelInput{TenantKey: w.tk}, nil); err != nil {
		t.Fatalf("Run/Cancel: %v", err)
	}
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
	requireSignals(t, w.waitSignals(t, runID, 3), mjti, "requested", "resolved/cancelled", "stopped/controls_unavailable")
}

// TestApprovalRequestedSealedByRun (review item 3): the run seals
// approval_requested itself, so no Transition input the outbox receives holds
// the arguments' plaintext; the app still gets them intact.
func TestApprovalRequestedSealedByRun(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	const canary = "CANARY-run-seal-5d21"
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"`+canary+`"}`)
			}
			return text("done")
		},
		signals: true,
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	sigs := w.waitSignals(t, runID, 1)
	if got := sigs[0].Req.GetApprovalRequested().GetArgumentsJson(); !bytes.Contains([]byte(got), []byte(canary)) {
		t.Fatalf("arguments_json = %q, want the canary delivered", got)
	}
	w.signals.inputsMu.Lock()
	inputs := append([][]byte(nil), w.signals.inputs...)
	w.signals.inputsMu.Unlock()
	if len(inputs) == 0 {
		t.Fatal("the outbox received no Transition input")
	}
	for _, raw := range inputs {
		for _, needle := range [][]byte{[]byte(canary), []byte(base64.StdEncoding.EncodeToString([]byte(canary)))} {
			if bytes.Contains(raw, needle) {
				t.Fatalf("a Transition input holds the plaintext argument: %s", raw)
			}
		}
	}
}

// TestHeldNotWonWithdrawsApproval (review item 5): when the hold's approval CAS
// won but the run record no longer moves to held, the run withdraws the held
// approval (approval_resolved{cancelled}) before its run_stopped{failed}.
func TestHeldNotWonWithdrawsApproval(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 2,
		holdSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	var once sync.Once
	restore := agent.SetBeforeHoldRecordCASForTest(func(string) error {
		once.Do(func() {
			_, _ = w.records.SetState(w.ctx, w.tk, runID, runrecord.StateRunning, runrecord.StateFinished)
		})
		return nil
	})
	t.Cleanup(restore)
	requireSignals(t, w.waitSignals(t, runID, 4), mjti, "requested", "resolved/held", "resolved/cancelled", "stopped/failed")
}

// TestHoldSignalNeverAfterCancel (SIG-19): the run's real hold step with an
// app cancel injected between its approval CAS (pending -> held) and its run
// record change: the outbox serialises both, so the app's last approval state
// is cancelled, held never arrives after it, and run_stopped comes last.
func TestHoldSignalNeverAfterCancel(t *testing.T) {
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
	var once sync.Once
	applied := make(chan error, 1)
	restore := agent.SetBeforeHoldRecordCASForTest(func(string) error {
		once.Do(func() {
			res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
			if err == nil && res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
				err = errUnexpectedResult
			}
			applied <- err
		})
		return nil
	})
	t.Cleanup(restore)
	runID := w.start(mjti)
	select {
	case err := <-applied:
		if err != nil {
			t.Fatalf("cancel between the hold's CASes: %v", err)
		}
	case <-w.ctx.Done():
		t.Fatal("the hold step never reached its record change")
	}
	sigs := w.waitSignals(t, runID, 4)
	requireSignals(t, sigs, mjti, "requested", "resolved/held", "resolved/cancelled", "stopped/stopped_by_app")
}

var errUnexpectedResult = &unexpectedResult{}

type unexpectedResult struct{}

func (*unexpectedResult) Error() string { return "cancel was not applied" }

// TestKeyStoreOutageAtRunEnd (Kin's blocking review): the key store fails
// for more than the object's 3 s seal bound around the run's end. The run
// seals its own signals in steps without a time limit, and the cancel handler
// retries the object's Unavailable, so after recovery approval_resolved
// {cancelled} and then run_stopped arrive, each exactly once, for an operator
// cancel and for the app's cancel_run.
func TestKeyStoreOutageAtRunEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	defer agent.SetApprovalPollForTest(300*time.Millisecond, time.Second, 3)()
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script: func(n int32) []string {
			if n <= 2 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
		signals: true,
	})
	outage := func() {
		w.keysDown.Store(true)
		go func() {
			time.Sleep(5 * time.Second)
			w.keysDown.Store(false)
		}()
	}
	exactlyOnce := func(runID string) {
		t.Helper()
		counts := map[string]int{}
		for _, s := range w.app.Signals(runID) {
			if s.Result == agentsv1.ReportRunSignalResponse_RESULT_ACCEPTED || s.Result == agentsv1.ReportRunSignalResponse_RESULT_DUPLICATE {
				counts[s.Req.GetSignalId()]++
			}
		}
		for id, n := range counts {
			if n != 1 {
				t.Fatalf("signal %s reached the app %d times, want once", id, n)
			}
		}
	}

	// An operator cancel: the run resolves its approval and emits run_stopped
	// itself while the key store is down.
	mjti := w.newMJTI()
	runID := w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	w.waitSignals(t, runID, 1)
	outage()
	if err := w.ing.Call(w.ctx, "Run", runID, "Cancel", agent.RunCancelInput{TenantKey: w.tk}, nil); err != nil {
		t.Fatalf("Run/Cancel: %v", err)
	}
	requireSignals(t, w.waitSignals(t, runID, 3), mjti, "requested", "resolved/cancelled", "stopped/stopped_by_operator")
	exactlyOnce(runID)

	// The app's cancel_run: the cancel handler's Transition retries the
	// object's Unavailable.
	for w.keysDown.Load() {
		time.Sleep(50 * time.Millisecond)
	}
	mjti = w.newMJTI()
	runID = w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	w.waitSignals(t, runID, 1)
	outage()
	go func() { _, _ = w.applyCancel(w.ctx, w.controlA, mjti, 1) }()
	requireSignals(t, w.waitSignals(t, runID, 3), mjti, "requested", "resolved/cancelled", "stopped/stopped_by_app")
	exactlyOnce(runID)
}
