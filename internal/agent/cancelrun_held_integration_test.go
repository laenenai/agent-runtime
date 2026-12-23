package agent_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	restate "github.com/restatedev/sdk-go"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tenancy"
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

// TestCancelBeforeFirstRecordRequiresRecordedOwner pauses an app run after its
// sandbox state but before its first run record. Run must already have written
// the owner: another tenant's genuinely signed cancel gets the same 404 as an
// absent run and cannot leave a cancel promise that stops this run when it resumes.
func TestCancelBeforeFirstRecordRequiresRecordedOwner(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	hook, entered, release := blockOnce(t)
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		if step == "before-record" {
			hook()
		}
		return nil
	}))
	runID := w.start(w.newMJTI())
	waitClosed(t, entered, "the run's first record write")

	err := agent.CallRunCancel(w.ctx, w.ing, testTenantKey("tenant-b"), runID)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusNotFound {
		t.Fatalf("another tenant's cancel before the first record = %v, want 404", err)
	}
	release()
	if err := agent.CallRunCancel(w.ctx, w.ing, w.tk, runID); err != nil {
		t.Fatalf("the owner's cancel: %v", err)
	}
	w.waitRunCancelled(t, runID)
}

// TestCancelUnknownRunLeavesNoPromise: a 404 for an unknown workflow must be
// side-effect free. Starting the genuine run under that id afterwards must not
// consume a cancel promise planted by another tenant's refused request.
func TestCancelUnknownRunLeavesNoPromise(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	runID := "run_cancelled_before_it_existed"
	err := agent.CallRunCancel(w.ctx, w.ing, testTenantKey("tenant-b"), runID)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusNotFound {
		t.Fatalf("cancel of an unknown run = %v, want 404", err)
	}

	var started agent.SendOutput
	err = w.ing.Call(w.ctx, "Thread", w.threadKey, "Send", agent.SendInput{
		RunID: runID, Tenant: "t1", TenantKey: w.tk, User: "u1", Space: w.settings.Space,
		AppName: testAppName, MessageIAT: time.Now().Unix(), MJTI: w.newMJTI(),
		StartedSettings: w.settings, StartLabel: w.settings.Ceiling,
	}, &started)
	if err != nil {
		t.Fatalf("start the genuine run: %v", err)
	}
	if out := w.waitRunOutput(t, runID); out.StopReason != "final" {
		t.Fatalf("genuine run StopReason = %q, want final: the refused cancel left a promise", out.StopReason)
	}
}

// TestCancelRunCannotReachOtherTenantsHeldRun proves the signed tenant key,
// not the run id alone, scopes Run/Cancel's held-run lookup. The held run has
// no surviving workflow state, so Run/Cancel's state guard cannot mask a
// cross-tenant record lookup.
func TestCancelRunCannotReachOtherTenantsHeldRun(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{signals: true})
	runID := "run_cross_tenant"
	approvalID := "approval_cross_tenant"
	mjti := w.newMJTI()
	w.seedRun(t, runID, mjti, runrecord.StateHeld, approvalID)
	seeded := w.runRecord(t, runID)
	seeded.HeldUntil = time.Now().Add(time.Hour).Unix()
	if err := w.records.Put(w.ctx, runID, seeded); err != nil {
		t.Fatalf("set held_until: %v", err)
	}
	approvalKey := w.approvalKey(t, runID, approvalID)
	if _, err := w.approvals.Create(w.ctx, approvalKey, "run:"+runID, "action-hash"); err != nil {
		t.Fatalf("create approval: %v", err)
	}
	if won, _, err := w.approvals.Transition(w.ctx, approvalKey,
		approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{State: approvalstate.StateHeld, Author: "run:" + runID}); err != nil || !won {
		t.Fatalf("hold approval: won=%v, err=%v", won, err)
	}
	objKey, err := runsignals.ObjectKey(w.tk, runID)
	if err != nil {
		t.Fatalf("run signals key: %v", err)
	}
	if err := w.ing.Call(w.ctx, "RunSignals", objKey, "Enqueue", runsignals.EnqueueInput{
		Binding: &runsignals.Binding{
			Iss: appTestIssuer, AppName: "app", Sub: "u1", Tenant: "t1", Thread: "s1",
			Space: w.settings.Space, MJTI: mjti, AT: w.at, Signals: w.caps["signals"],
			MaxEnd: time.Now().Add(time.Hour).Unix(),
		},
	}, nil); err != nil {
		t.Fatalf("seed signal binding: %v", err)
	}
	tenantA := testTenantKey("tenant-a")
	if tenantA == w.tk {
		t.Fatal("tenant A equals tenant B")
	}

	err = agent.CallRunCancel(w.ctx, w.ing, tenantA, runID)
	var cancelErr *restatex.HTTPError
	if !errors.As(err, &cancelErr) || cancelErr.Status != http.StatusNotFound {
		t.Fatalf("tenant A RunGate/Cancel = %v, want 404", err)
	}
	if got := w.runRecord(t, runID); got.State != runrecord.StateHeld {
		t.Fatalf("tenant B run after tenant A cancel = %q/%q, want held", got.State, got.StopReason)
	}
	if got := w.approvalRecord(t, approvalKey); got.State != approvalstate.StateHeld {
		t.Fatalf("tenant B approval after tenant A cancel = %q, want held", got.State)
	}
	if got := w.app.Signals(runID); len(got) != 0 {
		t.Fatalf("tenant A cancel emitted %d tenant B signals, want none", len(got))
	}

	if err := agent.CallRunCancel(w.ctx, w.ing, w.tk, runID); err != nil {
		t.Fatalf("tenant B RunGate/Cancel: %v", err)
	}
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
	if got := w.runRecord(t, runID); got.StopReason != runsignals.ReasonStoppedByOperator {
		t.Errorf("tenant B run stop reason = %q, want %q", got.StopReason, runsignals.ReasonStoppedByOperator)
	}
	if got := w.approvalRecord(t, approvalKey); got.State != approvalstate.StateCancelled {
		t.Errorf("tenant B approval = %q, want cancelled", got.State)
	}
	requireSignals(t, w.waitSignals(t, runID, 2), mjti, "resolved/cancelled", "stopped/stopped_by_operator")
}

// TestCancelHeldRunRejectsRecordTenantMismatch writes a valid record under
// the signed tenant's key but with another tenant inside the record. The
// signed key, not that corrupt field, must scope every held-cancel write.
func TestCancelHeldRunRejectsRecordTenantMismatch(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{signals: true})
	runID := "run_mismatched_record_tenant"
	approvalID := "approval_mismatched_record_tenant"
	mjti := w.newMJTI()
	w.seedRun(t, runID, mjti, runrecord.StateHeld, approvalID)
	seeded := w.runRecord(t, runID)
	seeded.HeldUntil = time.Now().Add(time.Hour).Unix()
	if err := w.records.Put(w.ctx, runID, seeded); err != nil {
		t.Fatalf("set held_until: %v", err)
	}
	approvalKey := w.approvalKey(t, runID, approvalID)
	if _, err := w.approvals.Create(w.ctx, approvalKey, "run:"+runID, "action-hash"); err != nil {
		t.Fatalf("create approval: %v", err)
	}
	if won, _, err := w.approvals.Transition(w.ctx, approvalKey,
		approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{State: approvalstate.StateHeld, Author: "run:" + runID}); err != nil || !won {
		t.Fatalf("hold approval: won=%v, err=%v", won, err)
	}
	objKey, err := runsignals.ObjectKey(w.tk, runID)
	if err != nil {
		t.Fatalf("run signals key: %v", err)
	}
	if err := w.ing.Call(w.ctx, "RunSignals", objKey, "Enqueue", runsignals.EnqueueInput{
		Binding: &runsignals.Binding{
			Iss: appTestIssuer, AppName: "app", Sub: "u1", Tenant: "t1", Thread: "s1",
			Space: w.settings.Space, MJTI: mjti, AT: w.at, Signals: w.caps["signals"],
			MaxEnd: time.Now().Add(time.Hour).Unix(),
		},
	}, nil); err != nil {
		t.Fatalf("seed signal binding: %v", err)
	}

	if err := corruptRecordTenant(w, runID); err != nil {
		t.Fatal(err)
	}

	err = agent.CallRunCancel(w.ctx, w.ing, w.tk, runID)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusNotFound {
		t.Fatalf("cancel with mismatched record tenant = %v, want 404", err)
	}
	if got := w.runRecord(t, runID); got.State != runrecord.StateHeld {
		t.Fatalf("record after refused cancel = %q/%q, want held", got.State, got.StopReason)
	}
	if got := w.approvalRecord(t, approvalKey); got.State != approvalstate.StateHeld {
		t.Fatalf("approval after refused cancel = %q, want held", got.State)
	}
}

func corruptRecordTenant(w *cancelWorld, runID string) error {
	key, err := runrecord.Key(w.tk, runID)
	if err != nil {
		return fmt.Errorf("run record key: %w", err)
	}
	kv, err := w.js.KeyValue(w.ctx, runrecord.BucketRuns)
	if err != nil {
		return fmt.Errorf("open run records: %w", err)
	}
	entry, err := kv.Get(w.ctx, key)
	if err != nil {
		return fmt.Errorf("read run record: %w", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(entry.Value(), &raw); err != nil {
		return fmt.Errorf("decode run record: %w", err)
	}
	raw["tenant_key"] = testTenantKey("wrong-record-tenant").String()
	corrupt, err := json.Marshal(raw)
	if err != nil {
		return fmt.Errorf("encode run record: %w", err)
	}
	if _, err := kv.Put(w.ctx, key, corrupt); err != nil {
		return fmt.Errorf("write mismatched run record: %w", err)
	}
	return nil
}

// TestCancelLiveRunRejectsRecordTenantMismatchWithoutCancelling exercises the
// live-owner path separately from an aged-out workflow. The stable mismatch is
// a 404 before the promise, so releasing the genuine run must end it normally.
func TestCancelLiveRunRejectsRecordTenantMismatchWithoutCancelling(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	hook, entered, release := blockOnce(t)
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		if step == "after-skills" {
			hook()
		}
		return nil
	}))
	runID := w.start(w.newMJTI())
	waitClosed(t, entered, "the live run's first model call")
	if err := corruptRecordTenant(w, runID); err != nil {
		t.Fatal(err)
	}

	err := agent.CallRunCancel(w.ctx, w.ing, w.tk, runID)
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusNotFound {
		t.Fatalf("cancel with a live mismatched record = %v, want 404", err)
	}
	release()
	if out := w.waitRunOutput(t, runID); out.StopReason != "final" {
		t.Fatalf("run after refused cancel StopReason = %q, want final: the refusal resolved its promise", out.StopReason)
	}
}

// TestCancelRecordChangeAfterValidationIsAcceptedOnce proves the post-promise
// reread cannot turn an already accepted cancel into a refusal. Validation is
// the linearization point; a record corrupted afterward is never acted on, and
// the live run still observes the accepted cancel when it resumes.
func TestCancelRecordChangeAfterValidationIsAcceptedOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	hook, entered, release := blockOnce(t)
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		if step == "after-skills" {
			hook()
		}
		return nil
	}))
	runID := w.start(w.newMJTI())
	waitClosed(t, entered, "the live run's first model call")
	corrupted := make(chan error, 1)
	t.Cleanup(agent.SetBeforeCancelHeldRunLookupForTest(func(run string) {
		if run == runID {
			corrupted <- corruptRecordTenant(w, runID)
		}
	}))

	cancelErr := agent.CallRunCancel(w.ctx, w.ing, w.tk, runID)
	select {
	case err := <-corrupted:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("post-validation record lookup never happened")
	}
	if cancelErr != nil {
		t.Fatalf("cancel accepted before the record changed = %v, want success", cancelErr)
	}
	release()
	w.waitRunCancelled(t, runID)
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

	approval := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID))
	switch approval.State {
	case approvalstate.StateCancelled:
		t.Logf("the cancel won")
		if cancelErr != nil {
			t.Fatalf("CancelRun after the cancel won: %v", cancelErr)
		}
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
		if connect.CodeOf(cancelErr) != connect.CodeFailedPrecondition || !strings.Contains(cancelErr.Error(), "no longer held") {
			t.Fatalf("CancelRun after the continuation won = %v, want FailedPrecondition: the run is no longer held", cancelErr)
		}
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

// blockOnce returns a hook that, on its first call, closes entered and waits
// until release is closed (or a minute passes), and a function that closes
// release once; cleanup releases it so no handler stays blocked.
func blockOnce(t *testing.T) (hook func(), entered <-chan struct{}, release func()) {
	t.Helper()
	in := make(chan struct{})
	out := make(chan struct{})
	var hookOnce, releaseOnce sync.Once
	release = func() { releaseOnce.Do(func() { close(out) }) }
	t.Cleanup(release)
	hook = func() {
		hookOnce.Do(func() {
			close(in)
			select {
			case <-out:
			case <-time.After(60 * time.Second):
			}
		})
	}
	return hook, in, release
}

// waitClosed waits for ch or fails the test after 30 s.
func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(30 * time.Second):
		t.Fatalf("%s never happened", what)
	}
}

// TestCancelRunRaceOrders (R3 Task 16i) forces both orders of CancelRun on a
// held run against a genuine continuation of it, with hooks.
//
// Cancel won: the continuation is held just before its held -> decided
// Transition until CancelRun has answered. CancelRun ends the run
// (stopped_by_operator); the continuation's decision then loses, it is
// refused continuation_expired, and the held action never runs.
//
// Continuation won: CancelRun is held after its cancel promise and before it
// reads the run record until the continuation has claimed the held state; the
// continuation is held after its claim until CancelRun has answered. The
// approval is decided and the record still held, so the cancel's held ->
// cancelled Transition loses: CancelRun answers FailedPrecondition (the run is
// no longer held) and emits nothing, the run is not cancelled, and the held
// action runs exactly once.
func TestCancelRunRaceOrders(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	t.Run("cancel won", func(t *testing.T) {
		w, tool := heldSignalWorld(t)
		mjti := w.newMJTI()
		runID := w.start(mjti)
		asked := w.waitHeld(t, runID)
		if out := w.waitRunOutput(t, runID); out.StopReason != "awaiting_approval" {
			t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
		}
		hook, decisionReached, releaseDecision := blockOnce(t)
		w.sender.beforeCall = func(service, handler string) {
			if service == runsignals.GateServiceName && handler == "Transition" {
				hook()
			}
		}
		contDone := make(chan error, 1)
		go func() {
			_, _, err := w.continueHeld(runID, mjti, asked, "approve")
			contDone <- err
		}()
		waitClosed(t, decisionReached, "the continuation's decision")

		if err := w.cancelRunRPC(w.ctx, t, runID); err != nil {
			t.Fatalf("CancelRun: %v", err)
		}
		waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
		releaseDecision()
		var contErr error
		select {
		case contErr = <-contDone:
		case <-time.After(60 * time.Second):
			t.Fatal("the continuation never answered")
		}
		requireRefusal(t, contErr, "continuation_expired")

		if got := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); got.State != approvalstate.StateCancelled {
			t.Errorf("approval state = %q, want cancelled", got.State)
		}
		if got := w.runRecord(t, runID).StopReason; got != runsignals.ReasonStoppedByOperator {
			t.Errorf("run record stop reason = %q, want %q", got, runsignals.ReasonStoppedByOperator)
		}
		w.requireStableSignals(t, runID, mjti, "requested", "resolved/held", "resolved/cancelled", "stopped/stopped_by_operator")
		if got := tool.calls.Load(); got != 0 {
			t.Errorf("write_note ran %d times after the cancel won, want 0", got)
		}
	})

	t.Run("continuation won", func(t *testing.T) {
		w, tool := heldSignalWorld(t)
		mjti := w.newMJTI()
		runID := w.start(mjti)
		asked := w.waitHeld(t, runID)
		if out := w.waitRunOutput(t, runID); out.StopReason != "awaiting_approval" {
			t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
		}
		requireSignals(t, w.waitSignals(t, runID, 2), mjti, "requested", "resolved/held")

		cancelHook, cancelEntered, releaseCancel := blockOnce(t)
		t.Cleanup(agent.SetBeforeCancelHeldRunLookupForTest(func(run string) {
			if run == runID {
				cancelHook()
			}
		}))
		claimHook, claimed, releaseCont := blockOnce(t)
		t.Cleanup(agent.SetAfterContinuationClaimForTest(func() error {
			claimHook()
			return nil
		}))

		cancelDone := make(chan error, 1)
		go func() { cancelDone <- w.cancelRunRPC(w.ctx, t, runID) }()
		waitClosed(t, cancelEntered, "Run/Cancel's held-run lookup")

		newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
		if err != nil {
			t.Fatalf("continuation: %v", err)
		}
		waitClosed(t, claimed, "the continuation's claim")
		approvalKey := w.approvalKey(t, runID, asked.ApprovalID)
		if got := w.approvalRecord(t, approvalKey); got.State != approvalstate.StateDecided {
			t.Fatalf("approval state after the claim = %q, want decided", got.State)
		}
		if got := w.runRecord(t, runID); got.State != runrecord.StateHeld {
			t.Fatalf("held run record after the claim = %q, want still held", got.State)
		}
		before := kindsOfSignals(w.acceptedSignals(runID))

		releaseCancel()
		var cancelErr error
		select {
		case cancelErr = <-cancelDone:
		case <-time.After(60 * time.Second):
			t.Fatal("CancelRun never answered")
		}
		// The caller learns it lost: the run is no longer held.
		if connect.CodeOf(cancelErr) != connect.CodeFailedPrecondition || !strings.Contains(cancelErr.Error(), "no longer held") {
			t.Fatalf("CancelRun = %v, want FailedPrecondition: the run is no longer held", cancelErr)
		}
		// The cancel lost: nothing changed and nothing was emitted.
		if got := w.approvalRecord(t, approvalKey); got.State != approvalstate.StateDecided {
			t.Errorf("approval state after CancelRun = %q, want decided", got.State)
		}
		if got := w.runRecord(t, runID); got.State != runrecord.StateHeld {
			t.Errorf("held run record after CancelRun = %s/%s, want held", got.State, got.StopReason)
		}
		time.Sleep(1500 * time.Millisecond) // a signal from the cancel would arrive now
		if after := kindsOfSignals(w.acceptedSignals(runID)); fmt.Sprint(after) != fmt.Sprint(before) {
			t.Errorf("signals after CancelRun = %v, want unchanged %v", after, before)
		}

		releaseCont()
		w.waitRunOutput(t, newRun)
		if got := tool.calls.Load(); got != 1 {
			t.Errorf("write_note ran %d times, want exactly 1", got)
		}
		waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateFinished)
		if got := w.runRecord(t, runID); got.StopReason != "" {
			t.Errorf("held run record stop reason = %q, want none (consumed by the continuation)", got.StopReason)
		}
		for _, kind := range kindsOfSignals(w.acceptedSignals(runID)) {
			if strings.Contains(kind, "cancelled") || strings.Contains(kind, "stopped_by_operator") {
				t.Errorf("held run signals %v include %q after the continuation won", kindsOfSignals(w.acceptedSignals(runID)), kind)
			}
		}
	})
}

// TestCancelRunHeldReasonFromRecords (R3 Task 16i) derives a held run's stop
// reason the way the run itself does (decideCancelReason) instead of always
// stopped_by_operator: an ended thread gives thread_ended, an app cancel_run
// record of the run's mjti stopped_by_app, and an operator's active runs
// switch policy. The record and run_stopped carry the same reason.
func TestCancelRunHeldReasonFromRecords(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	cases := []struct {
		name    string
		prepare func(t *testing.T, w *cancelWorld, mjti string)
		want    string
	}{
		{
			name: "thread ended",
			prepare: func(t *testing.T, w *cancelWorld, _ string) {
				if _, err := w.store.MarkEnded(w.ctx, tenancy.IssuerKeyFor(appTestIssuer), w.at, time.Now().UTC()); err != nil {
					t.Fatalf("MarkEnded: %v", err)
				}
			},
			want: runsignals.ReasonThreadEnded,
		},
		{
			name: "app cancel_run",
			prepare: func(t *testing.T, w *cancelWorld, mjti string) {
				if _, err := w.store.ApplyCancel(w.ctx, w.tk, w.at, w.cancelStoreCommand(mjti, 1), time.Now().UTC()); err != nil {
					t.Fatalf("ApplyCancel: %v", err)
				}
			},
			want: runsignals.ReasonStoppedByApp,
		},
		{
			name: "runs switch",
			prepare: func(t *testing.T, w *cancelWorld, _ string) {
				watcher := controlsWatcher(w.ctx, t, w.js)
				w.wf.Controls = watcher
				w.putTenantSwitch(t, controls.KindRuns, "")
				waitSwitchSeen(t, w, watcher)
			},
			want: runsignals.ReasonPolicy,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, tool := heldSignalWorld(t)
			mjti := w.newMJTI()
			runID := w.start(mjti)
			w.waitHeld(t, runID)
			if out := w.waitRunOutput(t, runID); out.StopReason != "awaiting_approval" {
				t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
			}
			requireSignals(t, w.waitSignals(t, runID, 2), mjti, "requested", "resolved/held")
			tc.prepare(t, w, mjti)

			if err := w.cancelRunRPC(w.ctx, t, runID); err != nil {
				t.Fatalf("CancelRun: %v", err)
			}
			waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateCancelled)
			if got := w.runRecord(t, runID).StopReason; got != tc.want {
				t.Errorf("run record stop reason = %q, want %q", got, tc.want)
			}
			w.requireStableSignals(t, runID, mjti, "requested", "resolved/held", "resolved/cancelled", "stopped/"+tc.want)
			if got := tool.calls.Load(); got != 0 {
				t.Errorf("write_note ran %d times, want 0", got)
			}
		})
	}
}

// TestCancelRunKilledMidHeldCancelSweeperCompletes (R3 Task 16i, I1):
// Run/Cancel ends between its held -> cancelled Transition (approval cancelled,
// approval_resolved{cancelled} and run_stopped sent) and its run-record CAS,
// as a killed invocation would. The hold sweeper's pass completes it: the
// record moves held -> cancelled with the approval's stored reason and the
// held state is discarded; run_stopped is not sent a second time.
func TestCancelRunKilledMidHeldCancelSweeperCompletes(t *testing.T) {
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
	t.Cleanup(agent.SetBeforeCancelHeldRecordCASForTest(func(run string) error {
		if run == runID {
			return restate.TerminalErrorf("killed between the Transition and the record CAS")
		}
		return nil
	}))
	if err := w.cancelRunRPC(w.ctx, t, runID); err == nil {
		t.Fatal("CancelRun answered OK, want the killed handler's error")
	}
	approvalKey := w.approvalKey(t, runID, asked.ApprovalID)
	approval := w.approvalRecord(t, approvalKey)
	if approval.State != approvalstate.StateCancelled || approval.StopReason != runsignals.ReasonStoppedByOperator {
		t.Fatalf("approval = %s/%s, want cancelled/%s", approval.State, approval.StopReason, runsignals.ReasonStoppedByOperator)
	}
	rec := w.runRecord(t, runID)
	if rec.State != runrecord.StateHeld {
		t.Fatalf("run record = %q, want still held (the window)", rec.State)
	}

	// The sweeper's pass at held_until completes the cancel.
	if _, err := w.wf.ExpireHeldPastUntil(w.ctx, time.Unix(rec.HeldUntil+1, 0)); err != nil {
		t.Fatalf("ExpireHeldPastUntil: %v", err)
	}
	got := w.runRecord(t, runID)
	if got.State != runrecord.StateCancelled || got.StopReason != approval.StopReason {
		t.Errorf("run record after the sweep = %s/%s, want cancelled/%s", got.State, got.StopReason, approval.StopReason)
	}
	if _, err := w.heldStore(t).Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Peek = %v, want ErrExpired after the sweep", err)
	}
	if got := w.approvalRecord(t, approvalKey); got.State != approvalstate.StateCancelled {
		t.Errorf("approval after the sweep = %q, want cancelled (not expired)", got.State)
	}
	w.requireStableSignals(t, runID, mjti, "requested", "resolved/held", "resolved/cancelled", "stopped/stopped_by_operator")
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
}
