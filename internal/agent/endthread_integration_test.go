package agent_test

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// TestEndThreadRaceStartBetweenListAndTombstone proves the end_thread race
// order: the tombstone is written first, then the thread's runs are cancelled,
// then a second listing cancels any run that started in between. The seam fires
// after the first listing; in the old order that is between the listing and the
// tombstone, so a run seeded there would survive an applied end_thread. In the
// current order the tombstone is already present at the seam and the second
// listing cancels the raced run.
func TestEndThreadRaceStartBetweenListAndTombstone(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})

	var mu sync.Mutex
	seamRan := false
	seamEnded := false
	var seamErr error
	restore := agent.SetAfterEndThreadListForTest(func() {
		mu.Lock()
		if seamRan {
			mu.Unlock()
			return
		}
		seamRan = true
		mu.Unlock()

		ended, err := w.store.Ended(w.ctx, tenancy.IssuerKeyFor(appTestIssuer), w.at)
		if err == nil {
			err = seedRacedRun(w)
		}
		mu.Lock()
		seamEnded = ended
		seamErr = err
		mu.Unlock()
	})
	t.Cleanup(restore)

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
	if err != nil {
		t.Fatalf("ApplyAppControl(end_thread): %v", err)
	}
	if got := res.Msg.GetResult(); got != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("end_thread result = %v, want applied", got)
	}

	mu.Lock()
	ran, endedAtList, hookErr := seamRan, seamEnded, seamErr
	mu.Unlock()
	if !ran {
		t.Fatal("the post-list seam never fired")
	}
	if hookErr != nil {
		t.Fatalf("seeding the raced run: %v", hookErr)
	}
	if !endedAtList {
		t.Errorf("tombstone was not present after the first listing; end_thread must write it first")
	}
	if ended, err := w.store.Ended(w.ctx, tenancy.IssuerKeyFor(appTestIssuer), w.at); err != nil || !ended {
		t.Fatalf("Ended after end_thread = %v, %v; want true", ended, err)
	}
	if rec := w.runRecord(t, "run_raced"); rec.State != runrecord.StateCancelled {
		t.Fatalf("raced run state = %q, want cancelled", rec.State)
	}
}

// seedRacedRun writes the durable record of a run that passed its start check
// before the tombstone and became visible after the first listing.
func seedRacedRun(w *cancelWorld) error {
	const (
		runID = "run_raced"
		mjti  = "mjti_raced"
	)
	if err := w.records.PutMJTIIndex(w.ctx, w.tk, w.at, mjti, runID); err != nil {
		return err
	}
	return w.records.Put(w.ctx, runID, runrecord.Record{
		TenantKey: w.tk,
		IssuerKey: tenancy.IssuerKeyFor(appTestIssuer),
		AT:        w.at,
		MJTI:      mjti,
		Space:     w.settings.Space,
		State:     runrecord.StateHeld,
	})
}

// TestEndThreadHeldTransitionLostKeepsHeldState proves EndThread discards a
// held run's sealed state only when its own held -> cancelled transition wins.
// The run moves on just before that CAS; the CAS loses, so the held state (no
// longer this cancel's to remove) stays.
func TestEndThreadHeldTransitionLostKeepsHeldState(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	const (
		runID = "run_moved_on"
		mjti  = "mjti_moved_on"
	)
	w.seedRun(t, runID, mjti, runrecord.StateHeld, "")
	hs := w.heldStore(t)
	if err := hs.Put(w.ctx, w.at, runID, heldstate.State{
		PrevRunID:  runID,
		MJTI:       mjti,
		ApprovalID: "apr_moved_on",
		Tool:       "write_note",
		HeldUntil:  time.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("heldstate.Put: %v", err)
	}

	var once sync.Once
	var hookErr error
	restore := agent.SetBeforeEndThreadHeldCancelForTest(func(run string) error {
		once.Do(func() {
			_, hookErr = w.records.SetState(w.ctx, w.tk, run, runrecord.StateHeld, runrecord.StateFinished)
		})
		return nil
	})
	t.Cleanup(restore)

	now := time.Now()
	raw := w.app.SignControl(map[string]any{
		"tenant":           "t1",
		"action":           "end_thread",
		"reason":           "",
		"seq":              1,
		"decided":          now.Unix(),
		"duration_seconds": 0,
		"jti":              fmt.Sprintf("end_lost_%d", now.UnixNano()),
		"iat":              now.Unix(),
		"exp":              now.Unix() + 300,
		"target":           map[string]any{"kind": "thread", "id": "s1"},
	})
	res, err := w.controlA.ApplyAppControl(w.ctx, connect.NewRequest(&v1.ApplyAppControlRequest{Command: raw}))
	if err != nil {
		t.Fatalf("ApplyAppControl(end_thread): %v", err)
	}
	if got := res.Msg.GetResult(); got != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("end_thread result = %v, want applied", got)
	}
	if hookErr != nil {
		t.Fatalf("moving the run on: %v", hookErr)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateFinished {
		t.Fatalf("run state = %q, want finished (the end_thread CAS lost)", rec.State)
	}
	if _, err := hs.Peek(w.ctx, w.at, runID, time.Now()); err != nil {
		t.Errorf("held state Peek after a lost transition = %v, want present: only a winning cancel discards it", err)
	}
}

// TestEndThreadRunCancelLostRaceIsDone forces EndThread to read a running run
// with no pending approval, then moves the run to held with a claimed
// continuation at Run/Cancel's held-record lookup seam. Run/Cancel loses the
// held -> cancelled transition and returns 409 run_not_held. EndThread treats
// that answer as done: the command succeeds, the tombstone stays, the decided
// run is not cancelled, and no duplicate signals are emitted.
func TestEndThreadRunCancelLostRaceIsDone(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10, signals: true})
	const (
		runID      = "run_end_thread_lost"
		mjti       = "mjti_end_thread_lost"
		approvalID = "apr_end_thread_lost"
	)
	w.seedRun(t, runID, mjti, runrecord.StateRunning, "")
	approvalKey := w.approvalKey(t, runID, approvalID)
	hs := w.heldStore(t)

	claimResult := make(chan error, 1)
	var once sync.Once
	var claimErr error
	t.Cleanup(agent.SetBeforeCancelHeldRunLookupForTest(func(run string) {
		if run != runID {
			return
		}
		once.Do(func() {
			claimErr = claimHeldDuringEndThread(w, hs, runID, mjti, approvalID, approvalKey)
			claimResult <- claimErr
		})
	}))

	res, err := w.controlA.ApplyAppControl(w.ctx, connect.NewRequest(&v1.ApplyAppControlRequest{
		Command: w.endThreadCommand("t1", 1),
	}))
	if err != nil {
		t.Fatalf("ApplyAppControl(end_thread): %v", err)
	}
	if got := res.Msg.GetResult(); got != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("end_thread result = %v, want applied", got)
	}
	select {
	case err := <-claimResult:
		if err != nil {
			t.Fatalf("claiming the held continuation: %v", err)
		}
	default:
		t.Fatal("EndThread never reached Run/Cancel's held continuation race")
	}
	if ended, err := w.store.Ended(w.ctx, tenancy.IssuerKeyFor(appTestIssuer), w.at); err != nil || !ended {
		t.Fatalf("Ended after end_thread = %v, %v; want true", ended, err)
	}
	if got := w.approvalRecord(t, approvalKey); got.State != approvalstate.StateDecided {
		t.Errorf("approval state = %q, want decided by the continuation", got.State)
	}
	if got := w.runRecord(t, runID); got.State != runrecord.StateHeld {
		t.Errorf("run record = %s/%s, want held after the continuation won", got.State, got.StopReason)
	}
	if _, err := hs.Claim(w.ctx, w.at, runID, "continuation_end_thread", time.Now()); err != nil {
		t.Errorf("held state Claim by its existing claimant = %v, want the claim preserved", err)
	}
	w.requireStableSignals(t, runID, mjti)
}

// claimHeldDuringEndThread performs the store writes a continuation has
// completed when its claim hook fires. EndThread has already read the running
// record, so these writes are exactly the lost race Run/Cancel must report.
func claimHeldDuringEndThread(w *cancelWorld, hs *heldstate.Store, runID, mjti, approvalID, approvalKey string) error {
	actionHash, err := appauth.ActionHash("write_note", json.RawMessage(`{"title":"test"}`))
	if err != nil {
		return fmt.Errorf("hash held action: %w", err)
	}
	if _, err := w.approvals.Create(w.ctx, approvalKey, "run:"+runID, actionHash); err != nil {
		return fmt.Errorf("create pending approval: %w", err)
	}
	won, current, err := w.approvals.Transition(w.ctx, approvalKey,
		approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{State: approvalstate.StateHeld, Author: "run:" + runID})
	if err != nil || !won || current.State != approvalstate.StateHeld {
		return fmt.Errorf("hold approval: won %v, state %q: %w", won, current.State, err)
	}
	heldUntil := time.Now().Add(time.Hour).Unix()
	if err := hs.Put(w.ctx, w.at, runID, heldstate.State{
		PrevRunID:  runID,
		MJTI:       mjti,
		ApprovalID: approvalID,
		Tool:       "write_note",
		ActionHash: actionHash,
		Arguments:  json.RawMessage(`{"title":"test"}`),
		HeldUntil:  heldUntil,
	}); err != nil {
		return fmt.Errorf("seal held state: %w", err)
	}
	won, current, err = w.approvals.Transition(w.ctx, approvalKey,
		approvalstate.Record{State: approvalstate.StateHeld},
		approvalstate.Record{
			State:    approvalstate.StateDecided,
			Decision: "approve",
			Approver: destructiveApprover,
			Author:   "continuation:end_thread_test",
		})
	if err != nil || !won || current.State != approvalstate.StateDecided {
		return fmt.Errorf("decide held approval: won %v, state %q: %w", won, current.State, err)
	}
	if _, err := hs.Claim(w.ctx, w.at, runID, "continuation_end_thread", time.Now()); err != nil {
		return fmt.Errorf("claim held state: %w", err)
	}
	rec, err := w.records.Get(w.ctx, w.tk, runID)
	if err != nil {
		return fmt.Errorf("read running record: %w", err)
	}
	rec.State = runrecord.StateHeld
	rec.PendingApproval = approvalID
	rec.HeldUntil = heldUntil
	if err := w.records.Put(w.ctx, runID, rec); err != nil {
		return fmt.Errorf("move run record to held: %w", err)
	}
	return nil
}
