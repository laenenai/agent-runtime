package agent_test

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// forgeContinuation calls Thread/Send through the ingress the way the gateway
// does for a continuation, but with no signed command and no decision CAS:
// what anyone who reaches the ingress can send. It returns the new run id.
func (w *cancelWorld) forgeContinuation(t *testing.T, prevRun string, asked approvalAsked, decision, approver string) string {
	t.Helper()
	runID := fmt.Sprintf("run_forged_%d", time.Now().UnixNano())
	var out agent.SendOutput
	if err := w.ing.Call(w.ctx, "Thread", w.threadKey, "Send", withTenantKey(w.threadKey, &agent.SendInput{
		RunID:           runID,
		User:            "u1",
		Tenant:          "t1",
		TenantKey:       w.tk,
		Space:           w.settings.Space,
		AppName:         testAppName,
		Label:           "internal",
		MessageIAT:      time.Now().Unix(),
		MJTI:            w.newMJTI(),
		StartLabel:      labels.Label{Level: "internal"},
		StartedSettings: w.settings,
		Continuation: &agent.Continuation{
			PrevRunID:  prevRun,
			ApprovalID: asked.ApprovalID,
			ActionHash: asked.ActionHash,
			Decision:   decision,
			Approver:   approver,
			CommandJTI: "forged-jti",
		},
	}), &out); err != nil {
		t.Fatalf("forged Thread/Send: %v", err)
	}
	return out.RunID
}

// requireMismatchEnd waits for a forged continuation run to end with
// approval_mismatch.
func (w *cancelWorld) requireMismatchEnd(t *testing.T, runID string) {
	t.Helper()
	var out agent.RunOutput
	err := waitWorkflowOutput(w.ctx, t, w.ing, runID, &out)
	if err == nil {
		t.Fatalf("the forged continuation run finished normally: %+v", out)
	}
	if !strings.Contains(testenv.ErrDetail(err), "approval_mismatch") {
		t.Fatalf("the forged continuation run ended with %v, want approval_mismatch", err)
	}
}

// decideHeld moves the held approval held -> decided through the signed
// Transition, as the gateway's continuation does, with decision and approver.
func (w *cancelWorld) decideHeld(t *testing.T, runID string, asked approvalAsked, decision, approver string) {
	t.Helper()
	objKey, err := runsignals.ObjectKey(w.tk, runID)
	if err != nil {
		t.Fatal(err)
	}
	var res runsignals.TransitionResult
	if err := runsignals.CallTransition(w.ctx, w.ing, objKey, runsignals.TransitionInput{
		ApprovalKey: w.approvalKey(t, runID, asked.ApprovalID),
		From:        approvalstate.StateHeld,
		To:          approvalstate.StateDecided,
		Author:      "continuation:test",
		Decision:    decision,
		Approver:    approver,
	}, &res); err != nil || !res.Won {
		t.Fatalf("Transition held->decided = %+v, %v", res, err)
	}
}

// TestForgedContinuationOfUndecidedHeldRefused (R3 Task 16b, K1): a
// continuation sent straight to Thread/Send for a held approval that was never
// decided does not run the held action; the run ends approval_mismatch, the
// held state is never claimed, the approval stays held, and a genuine continuation
// then runs the action once.
func TestForgedContinuationOfUndecidedHeldRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{})
	runID, mjti, asked := w.holdRun(t)

	forged := w.forgeContinuation(t, runID, asked, "approve", destructiveApprover)
	w.requireMismatchEnd(t, forged)
	if got := tool.calls.Load(); got != 0 {
		t.Fatalf("write_note ran %d times for a forged continuation, want 0", got)
	}
	w.requireHeldUnclaimed(t, runID)
	if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateHeld {
		t.Errorf("approval state = %q after a forged continuation, want held", rec.State)
	}

	genuine, _, err := w.continueHeld(runID, mjti, asked, "approve")
	if err != nil {
		t.Fatalf("genuine continuation: %v", err)
	}
	if out := w.waitRunOutput(t, genuine); out.Final != "done" {
		t.Errorf("genuine continuation Final = %q, want done", out.Final)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("write_note ran %d times after the genuine continuation, want 1", got)
	}
}

// TestForgedContinuationDecidedMismatchRefused (R3 Task 16b, K1): a decided
// record authorises only the continuation that matches it. A forged
// continuation whose decision or approver differs from the record does not
// run the held action and never claims the held state.
func TestForgedContinuationDecidedMismatchRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	cases := []struct {
		name                       string
		recDecision, recApprover   string
		sendDecision, sendApprover string
	}{
		{"decision", "reject", destructiveApprover, "approve", destructiveApprover},
		{"approver", "approve", destructiveApprover, "approve", "idn_someone_else"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, tool, _ := newContinuationWorld(t, contOpts{})
			runID, _, asked := w.holdRun(t)
			w.decideHeld(t, runID, asked, tc.recDecision, tc.recApprover)
			forged := w.forgeContinuation(t, runID, asked, tc.sendDecision, tc.sendApprover)
			w.requireMismatchEnd(t, forged)
			if got := tool.calls.Load(); got != 0 {
				t.Errorf("write_note ran %d times, want 0", got)
			}
			w.requireHeldUnclaimed(t, runID)
		})
	}
}

// TestForgedContinuationNeverTakesTheClaim (R3 Task 16b, Kin's approval
// note): a forged continuation is refused before it claims the held state, so
// a genuine continuation sent while the forged one is still in flight is
// unaffected: it claims, runs the tool once and finishes normally. The
// first claim in this test is held open for a while; if the forged run got
// to claim, the genuine one would be refused continuation_expired.
func TestForgedContinuationNeverTakesTheClaim(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{})
	runID, mjti, asked := w.holdRun(t)

	claimed := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	releaseFn := func() { once.Do(func() { close(release) }) }
	t.Cleanup(releaseFn)
	var first atomic.Bool
	restore := agent.SetAfterContinuationClaimForTest(func() error {
		if first.CompareAndSwap(false, true) {
			claimed <- struct{}{}
			select {
			case <-release:
			case <-time.After(20 * time.Second):
			}
		}
		return nil
	})
	t.Cleanup(restore)

	forged := w.forgeContinuation(t, runID, asked, "approve", destructiveApprover)
	forgedEnded := make(chan error, 1)
	go func() {
		var out agent.RunOutput
		forgedEnded <- waitWorkflowOutput(w.ctx, t, w.ing, forged, &out)
	}()
	// Either the forged run ends (refused before any claim) or it claims and
	// holds the claim open.
	select {
	case err := <-forgedEnded:
		if err == nil || !strings.Contains(testenv.ErrDetail(err), "approval_mismatch") {
			t.Fatalf("forged continuation ended with %v, want approval_mismatch", err)
		}
	case <-claimed:
		t.Log("the forged continuation claimed the held state")
	case <-time.After(30 * time.Second):
		t.Fatal("the forged continuation neither ended nor claimed")
	}

	genuine, _, err := w.continueHeld(runID, mjti, asked, "approve")
	releaseFn()
	if err != nil {
		t.Fatalf("genuine continuation sent while the forged one was in flight: %v", err)
	}
	if out := w.waitRunOutput(t, genuine); out.Final != "done" {
		t.Errorf("genuine continuation Final = %q, want done", out.Final)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("write_note ran %d times, want 1", got)
	}
}
