package runsignals_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func TestTransitionIsSingleWriter(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	ing := testenv.RestateEndpoint(t, runsignals.ObjectDefinition(&runsignals.Object{Approvals: approvals}), runsignals.GateDefinition(&runsignals.Gate{Callers: callerauthtest.Verifier()}))
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	objKey, err := runsignals.ObjectKey(tk, "run-1")
	if err != nil {
		t.Fatalf("runsignals.ObjectKey: %v", err)
	}
	approvalKey, err := approvalstate.Key(tk, "run-1", "aw_1")
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}

	var created runsignals.TransitionResult
	if err := runsignals.CallTransition(ctx, &ing, objKey, runsignals.TransitionInput{
		ApprovalKey: approvalKey,
		From:        "none",
		To:          approvalstate.StatePending,
		Author:      "run:run-1",
		ActionHash:  "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}, &created); err != nil {
		t.Fatalf("Transition none->pending: %v", err)
	}
	if !created.Won || created.Current.State != approvalstate.StatePending || created.Current.Author != "run:run-1" {
		t.Fatalf("created = %+v", created)
	}

	var decided runsignals.TransitionResult
	if err := runsignals.CallTransition(ctx, &ing, objKey, runsignals.TransitionInput{
		ApprovalKey: approvalKey,
		From:        approvalstate.StatePending,
		To:          approvalstate.StateDecided,
		Author:      "approve:jti-1",
		Decision:    "approve",
		Approver:    "idn_1",
	}, &decided); err != nil {
		t.Fatalf("Transition pending->decided: %v", err)
	}
	if !decided.Won || decided.Current.State != approvalstate.StateDecided ||
		decided.Current.Decision != "approve" || decided.Current.Approver != "idn_1" ||
		decided.Current.Author != "approve:jti-1" {
		t.Fatalf("decided = %+v", decided)
	}

	var replay runsignals.TransitionResult
	if err := runsignals.CallTransition(ctx, &ing, objKey, runsignals.TransitionInput{
		ApprovalKey: approvalKey,
		From:        approvalstate.StatePending,
		To:          approvalstate.StateDecided,
		Author:      "approve:jti-1",
		Decision:    "approve",
		Approver:    "idn_1",
	}, &replay); err != nil {
		t.Fatalf("Transition replay: %v", err)
	}
	if !replay.Won || replay.Current.State != approvalstate.StateDecided {
		t.Fatalf("replay = %+v, want won with decided record", replay)
	}

	rec, err := approvals.Get(ctx, approvalKey)
	if err != nil {
		t.Fatalf("approvals.Get: %v", err)
	}
	if rec.State != approvalstate.StateDecided || rec.Version != 2 {
		t.Fatalf("stored record = %+v, want decided version 2", rec)
	}
}

// TestTransitionRejectsAnotherRunsApprovalKey proves the object only writes
// approval records belonging to its own run, so a Transition cannot change
// another run's approval by naming its key.
func TestTransitionRejectsAnotherRunsApprovalKey(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	ing := testenv.RestateEndpoint(t, runsignals.ObjectDefinition(&runsignals.Object{Approvals: approvals}), runsignals.GateDefinition(&runsignals.Gate{Callers: callerauthtest.Verifier()}))
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	objKey, err := runsignals.ObjectKey(tk, "run-1")
	if err != nil {
		t.Fatalf("runsignals.ObjectKey: %v", err)
	}
	otherKey, err := approvalstate.Key(tk, "run-2", "aw_2")
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	var out runsignals.TransitionResult
	err = runsignals.CallTransition(ctx, &ing, objKey, runsignals.TransitionInput{
		ApprovalKey: otherKey,
		From:        runsignals.StateNone,
		To:          approvalstate.StatePending,
		Author:      "run:run-1",
		ActionHash:  "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}, &out)
	if err == nil {
		t.Fatalf("Transition with another run's approval key succeeded: %+v", out)
	}
	if _, err := approvals.Get(ctx, otherKey); !errors.Is(err, approvalstate.ErrNotFound) {
		t.Fatalf("other run's approval = %v, want ErrNotFound", err)
	}
}

// TestDecideVsTimeoutRandom races the gateway's decision and the run's timeout
// 200 times, released together by a barrier. Exactly one CAS wins each time,
// the store keeps that winner, and no state is lost or overwritten.
func TestDecideVsTimeoutRandom(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	ing := testenv.RestateEndpoint(t, runsignals.ObjectDefinition(&runsignals.Object{Approvals: approvals}), runsignals.GateDefinition(&runsignals.Gate{Callers: callerauthtest.Verifier()}))
	tk := tenancy.KeyFor("https://iss", "tenant-race")

	for i := 0; i < 200; i++ {
		runID := fmt.Sprintf("run-race-%d", i)
		approvalID := fmt.Sprintf("aw_%d", i)
		objKey, err := runsignals.ObjectKey(tk, runID)
		if err != nil {
			t.Fatalf("ObjectKey: %v", err)
		}
		key, err := approvalstate.Key(tk, runID, approvalID)
		if err != nil {
			t.Fatalf("Key: %v", err)
		}
		var created runsignals.TransitionResult
		if err := runsignals.CallTransition(ctx, &ing, objKey, runsignals.TransitionInput{
			ApprovalKey: key, From: runsignals.StateNone,
			To: approvalstate.StatePending, Author: "run:" + runID,
			ActionHash: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		}, &created); err != nil || !created.Won {
			t.Fatalf("iteration %d create: won=%v err=%v", i, created.Won, err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		results := make([]runsignals.TransitionResult, 2)
		errs := make([]error, 2)
		inputs := []runsignals.TransitionInput{
			{
				ApprovalKey: key, From: approvalstate.StatePending,
				To: approvalstate.StateDecided, Author: fmt.Sprintf("approve:jti-%d", i),
				Decision: "approve", Approver: "idn_race",
			},
			{
				ApprovalKey: key, From: approvalstate.StatePending,
				To: approvalstate.StateHeld, Author: "run:" + runID,
			},
		}
		for side := range 2 {
			wg.Add(1)
			go func(side int) {
				defer wg.Done()
				<-start
				errs[side] = runsignals.CallTransition(ctx, &ing, objKey, inputs[side], &results[side])
			}(side)
		}
		close(start)
		wg.Wait()
		for side := range 2 {
			if errs[side] != nil {
				t.Fatalf("iteration %d side %d: %v", i, side, errs[side])
			}
		}
		winners := 0
		finalState := ""
		for side := range 2 {
			if results[side].Won {
				winners++
				finalState = inputs[side].To
			}
		}
		if winners != 1 {
			t.Fatalf("iteration %d: %d CAS winners (decided=%+v held=%+v), want exactly 1", i, winners, results[0], results[1])
		}
		rec, err := approvals.Get(ctx, key)
		if err != nil {
			t.Fatalf("iteration %d Get: %v", i, err)
		}
		if rec.State != finalState || rec.Version != 2 {
			t.Fatalf("iteration %d stored = %+v, want state %q version 2", i, rec, finalState)
		}
	}
}

// TestTransitionStoresStopReason: a cancelling Transition that sends
// run_stopped stores its reason on the approval record in the same write; a
// later losing Transition with another reason leaves it unchanged and reads it
// back. A reason that does not match the run_stopped it sends, or comes
// without one, is refused.
func TestTransitionStoresStopReason(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	ing := testenv.RestateEndpoint(t, runsignals.ObjectDefinition(&runsignals.Object{Approvals: approvals}), runsignals.GateDefinition(&runsignals.Gate{Callers: callerauthtest.Verifier()}))
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	objKey, err := runsignals.ObjectKey(tk, "run-1")
	if err != nil {
		t.Fatalf("runsignals.ObjectKey: %v", err)
	}
	approvalKey, err := approvalstate.Key(tk, "run-1", "aw_1")
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	var out runsignals.TransitionResult
	if err := runsignals.CallTransition(ctx, &ing, objKey, runsignals.TransitionInput{
		ApprovalKey: approvalKey, From: runsignals.StateNone, To: approvalstate.StatePending, Author: "run:run-1",
		ActionHash: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}, &out); err != nil {
		t.Fatalf("create: %v", err)
	}
	stopped := func(reason string) runsignals.Signal {
		sig, err := runsignals.RunStopped("run-1", reason)
		if err != nil {
			t.Fatalf("RunStopped: %v", err)
		}
		return sig
	}
	cancelInput := func(author, reason string, sig runsignals.Signal) runsignals.TransitionInput {
		return runsignals.TransitionInput{
			ApprovalKey: approvalKey, From: approvalstate.StatePending, To: approvalstate.StateCancelled,
			Author: author, StopReason: reason, Signals: []runsignals.Signal{sig},
		}
	}
	// Mismatched or missing run_stopped: refused, nothing written.
	if err := runsignals.CallTransition(ctx, &ing, objKey,
		cancelInput("cancel:a", runsignals.ReasonStoppedByApp, stopped(runsignals.ReasonThreadEnded)), &out); err == nil {
		t.Fatal("a stop reason that differs from run_stopped was accepted")
	}
	noStop := cancelInput("cancel:a", runsignals.ReasonStoppedByApp, stopped(runsignals.ReasonStoppedByApp))
	noStop.Signals = nil
	if err := runsignals.CallTransition(ctx, &ing, objKey, noStop, &out); err == nil {
		t.Fatal("a stop reason without run_stopped was accepted")
	}
	noReason := cancelInput("cancel:a", "", stopped(runsignals.ReasonStoppedByApp))
	if err := runsignals.CallTransition(ctx, &ing, objKey, noReason, &out); err == nil {
		t.Fatal("run_stopped on a move to cancelled without its stop reason was accepted")
	}
	if rec, _ := approvals.Get(ctx, approvalKey); rec.State != approvalstate.StatePending {
		t.Fatalf("approval = %+v after refusals, want pending", rec)
	}

	if err := runsignals.CallTransition(ctx, &ing, objKey,
		cancelInput("cancel:a", runsignals.ReasonStoppedByApp, stopped(runsignals.ReasonStoppedByApp)), &out); err != nil {
		t.Fatalf("cancel A: %v", err)
	}
	if !out.Won || out.Current.StopReason != runsignals.ReasonStoppedByApp {
		t.Fatalf("cancel A = %+v, want won with stopped_by_app", out)
	}
	if err := runsignals.CallTransition(ctx, &ing, objKey,
		cancelInput("end:b", runsignals.ReasonThreadEnded, stopped(runsignals.ReasonThreadEnded)), &out); err != nil {
		t.Fatalf("cancel B: %v", err)
	}
	if out.Won || out.Current.StopReason != runsignals.ReasonStoppedByApp {
		t.Fatalf("cancel B = %+v, want lost reading A's stopped_by_app", out)
	}

	// A loser whose run_stopped is the first for its run stores its reason
	// when none is stored; a later loser stores nothing.
	objKey2, err := runsignals.ObjectKey(tk, "run-2")
	if err != nil {
		t.Fatalf("runsignals.ObjectKey: %v", err)
	}
	approvalKey2, err := approvalstate.Key(tk, "run-2", "aw_2")
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	if err := runsignals.CallTransition(ctx, &ing, objKey2, runsignals.TransitionInput{
		ApprovalKey: approvalKey2, From: runsignals.StateNone, To: approvalstate.StatePending, Author: "run:run-2",
		ActionHash: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}, &out); err != nil {
		t.Fatalf("create run-2: %v", err)
	}
	// Cancelled without run_stopped: no reason stored.
	out = runsignals.TransitionResult{}
	if err := runsignals.CallTransition(ctx, &ing, objKey2, runsignals.TransitionInput{
		ApprovalKey: approvalKey2, From: approvalstate.StatePending, To: approvalstate.StateCancelled, Author: "cancel:first",
	}, &out); err != nil || !out.Won || out.Current.StopReason != "" {
		t.Fatalf("plain cancel = %+v, %v; want won with no reason", out, err)
	}
	stopped2 := func(reason string) runsignals.Signal {
		sig, err := runsignals.RunStopped("run-2", reason)
		if err != nil {
			t.Fatalf("RunStopped: %v", err)
		}
		return sig
	}
	heldCancel := func(author, reason string) runsignals.TransitionInput {
		return runsignals.TransitionInput{
			ApprovalKey: approvalKey2, From: approvalstate.StateHeld, To: approvalstate.StateCancelled,
			Author: author, StopReason: reason, Signals: []runsignals.Signal{stopped2(reason)},
		}
	}
	out = runsignals.TransitionResult{}
	if err := runsignals.CallTransition(ctx, &ing, objKey2, heldCancel("cancel:b", runsignals.ReasonThreadEnded), &out); err != nil {
		t.Fatalf("loser B: %v", err)
	}
	if out.Won || out.Current.StopReason != runsignals.ReasonThreadEnded {
		t.Fatalf("loser B = %+v, want lost and its thread_ended stored", out)
	}
	out = runsignals.TransitionResult{}
	if err := runsignals.CallTransition(ctx, &ing, objKey2, heldCancel("cancel:c", runsignals.ReasonStoppedByApp), &out); err != nil {
		t.Fatalf("loser C: %v", err)
	}
	if out.Won || out.Current.StopReason != runsignals.ReasonThreadEnded {
		t.Fatalf("loser C = %+v, want lost reading B's thread_ended", out)
	}
	if rec, err := approvals.Get(ctx, approvalKey2); err != nil || rec.StopReason != runsignals.ReasonThreadEnded || rec.Author != "cancel:first" {
		t.Fatalf("stored = %+v, %v; want B's reason, first author kept", rec, err)
	}
}
