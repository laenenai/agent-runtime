package agent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
)

// anyResolved reports whether the run published approval.resolved for
// approvalID so far. It reads the stream's history and never waits for the
// run to end.
func anyResolved(ctx context.Context, t *testing.T, h *orderingHarness, approvalID string) bool {
	t.Helper()
	evs, err := events.History(ctx, h.js, h.runID)
	if err != nil {
		t.Fatalf("events.History: %v", err)
	}
	for _, e := range evs {
		if e.Type != events.Custom {
			continue
		}
		var p struct {
			Name       string `json:"name"`
			ApprovalID string `json:"approval_id"`
		}
		if json.Unmarshal(e.Payload, &p) == nil && p.Name == "approval.resolved" && p.ApprovalID == approvalID {
			return true
		}
	}
	return false
}

// waitRearmed waits until the run, woken by a resolve the record does not
// explain, registered a fresh awakeable on its pending record (the proof it
// processed the wake and went back to waiting). It returns the new id.
func waitRearmed(ctx context.Context, t *testing.T, h *orderingHarness, approvalID, previous string) string {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		rec, err := h.approvals.Get(ctx, h.approvalKey(t, approvalID))
		if err == nil && rec.Awakeable != "" && rec.Awakeable != previous {
			if rec.State != approvalstate.StatePending {
				t.Fatalf("re-armed record = %+v, want pending", rec)
			}
			return rec.Awakeable
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the run never re-armed its approval wait after the forged resolve")
	return ""
}

// assertStillWaiting checks that a forged wake changed nothing: the tool has
// not run, the approval record is pending, the run record is running with
// the approval pending, no approval.resolved was published, and the run has
// no output yet.
func assertStillWaiting(ctx context.Context, t *testing.T, h *orderingHarness, approvalID string) {
	t.Helper()
	if got := h.tool.calls.Load(); got != 0 {
		t.Errorf("the tool ran %d times after a forged resolve", got)
	}
	rec, err := h.approvals.Get(ctx, h.approvalKey(t, approvalID))
	if err != nil || rec.State != approvalstate.StatePending || rec.Version != 1 {
		t.Errorf("approval record = %+v (err %v), want pending and unchanged", rec, err)
	}
	runRec, err := h.records.Get(ctx, h.tk, h.runID)
	if err != nil {
		t.Fatalf("runrecord.Get: %v", err)
	}
	if runRec.State != runrecord.StateRunning || runRec.PendingApproval != approvalID {
		t.Errorf("run record = state %q pending %q, want running with the approval pending", runRec.State, runRec.PendingApproval)
	}
	if anyResolved(ctx, t, h, approvalID) {
		t.Error("the run published approval.resolved for a forged resolve")
	}
	var out agent.RunOutput
	if err := h.ing.WorkflowOutput(ctx, "Run", h.runID, &out); err == nil {
		t.Errorf("the run finished after a forged resolve: %+v", out)
	}
}

// rejectAwakeable fails an awakeable through the ingress, as anyone who knows
// its id can.
func rejectAwakeable(ctx context.Context, t *testing.T, h *orderingHarness, id string) {
	t.Helper()
	u := strings.TrimSuffix(h.ing.BaseURL, "/") + "/restate/awakeables/" + url.PathEscape(id) + "/reject"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader([]byte(`"forged"`)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "text/plain")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("reject awakeable: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode/100 != 2 {
		t.Fatalf("reject awakeable: status %d", res.StatusCode)
	}
}

// genuineApproveProceeds approves through the gateway (signed command,
// decision CAS, ApprovalDelivery) and checks the run acts on it promptly: the
// delivery reaches the re-armed awakeable, not only the 60 s poll.
func genuineApproveProceeds(ctx context.Context, t *testing.T, h *orderingHarness, asked approvalAsked) {
	t.Helper()
	started := time.Now()
	if err := h.approve(ctx, t, asked.ApprovalID, asked.ActionHash); err != nil {
		t.Fatalf("genuine Approve: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, h.ing, h.runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 30*time.Second {
		t.Errorf("the genuine decision took %s; the delivery missed the re-armed awakeable", elapsed)
	}
	if got := h.tool.calls.Load(); got != 1 {
		t.Errorf("the tool ran %d times after the genuine approval, want 1", got)
	}
	if out.Final != "done" {
		t.Errorf("Final = %q, want done", out.Final)
	}
}

// TestForgedApprovalResolveIgnored (R3 Task 16b): resolving the approval's
// awakeable through the ingress with an approval while the record is still
// pending does not make the run proceed: the tool does not run, the run keeps
// waiting (on a fresh, re-registered awakeable), and a later genuine decision
// through the normal path proceeds.
func TestForgedApprovalResolveIgnored(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	h := startOrderingHarness(t, orderingOpts{waitSeconds: 600})
	asked := waitApprovalRequest(ctx, t, h.js, h.runID)

	if err := h.ing.ResolveAwakeable(ctx, asked.ApprovalID, map[string]any{
		"approved": true, "by": "attacker", "confirmation": "anything",
		"approver": "idn_attacker", "command_jti": "forged-jti",
	}); err != nil {
		t.Fatalf("forged ResolveAwakeable: %v", err)
	}
	rearmed := waitRearmed(ctx, t, h, asked.ApprovalID, "")
	// A second forgery on the re-armed id is ignored the same way.
	if err := h.ing.ResolveAwakeable(ctx, rearmed, map[string]any{"approved": true}); err != nil {
		t.Fatalf("second forged ResolveAwakeable: %v", err)
	}
	waitRearmed(ctx, t, h, asked.ApprovalID, rearmed)
	assertStillWaiting(ctx, t, h, asked.ApprovalID)

	genuineApproveProceeds(ctx, t, h, asked)
}

// TestForgedRejectAndCancelIgnored (R3 Task 16b): a forged denial, a forged
// app stop (cancel) payload and an awakeable rejection change nothing either:
// no approval.resolved, no run_stopped, no state change; the genuine decision
// still proceeds.
func TestForgedRejectAndCancelIgnored(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	forgeries := map[string]func(ctx context.Context, t *testing.T, h *orderingHarness, id string){
		"reject payload": func(ctx context.Context, t *testing.T, h *orderingHarness, id string) {
			if err := h.ing.ResolveAwakeable(ctx, id, map[string]any{"approved": false, "by": "attacker"}); err != nil {
				t.Fatalf("forged reject: %v", err)
			}
		},
		"cancel payload": func(ctx context.Context, t *testing.T, h *orderingHarness, id string) {
			if err := h.ing.ResolveAwakeable(ctx, id, map[string]any{
				"approved": false, "by": "app", "stopped_by_app": true, "stop_kind": "run", "stop_reason": "forged",
			}); err != nil {
				t.Fatalf("forged cancel: %v", err)
			}
		},
		"operator stop payload": func(ctx context.Context, t *testing.T, h *orderingHarness, id string) {
			if err := h.ing.ResolveAwakeable(ctx, id, map[string]any{"approved": false, "by": "operator", "stopped": true}); err != nil {
				t.Fatalf("forged stop: %v", err)
			}
		},
		"awakeable rejection": rejectAwakeable,
	}
	for name, forge := range forgeries {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			h := startOrderingHarness(t, orderingOpts{waitSeconds: 600})
			asked := waitApprovalRequest(ctx, t, h.js, h.runID)
			forge(ctx, t, h, asked.ApprovalID)
			waitRearmed(ctx, t, h, asked.ApprovalID, "")
			assertStillWaiting(ctx, t, h, asked.ApprovalID)
			runRec, err := h.records.Get(ctx, h.tk, h.runID)
			if err != nil {
				t.Fatalf("runrecord.Get: %v", err)
			}
			if runRec.StopReason != "" {
				t.Errorf("run record stop reason = %q after a forgery, want none", runRec.StopReason)
			}
			genuineApproveProceeds(ctx, t, h, asked)
		})
	}
}

// TestGenuineDecisionRecordWinsOverPayload (R3 Task 16b): a decision whose
// awakeable payload disagrees with the record is acted on as the record says.
// The record is decided reject through the signed Transition; the awakeable
// is then resolved with an approval. The tool must not run.
func TestGenuineDecisionRecordWinsOverPayload(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	h := startOrderingHarness(t, orderingOpts{waitSeconds: 600, dropDelivery: true})
	asked := waitApprovalRequest(ctx, t, h.js, h.runID)
	objKey, err := runsignals.ObjectKey(h.tk, h.runID)
	if err != nil {
		t.Fatal(err)
	}
	var res runsignals.TransitionResult
	if err := runsignals.CallTransition(ctx, h.ing, objKey, runsignals.TransitionInput{
		ApprovalKey: h.approvalKey(t, asked.ApprovalID),
		From:        approvalstate.StatePending,
		To:          approvalstate.StateDecided,
		Author:      "approve:genuine-jti",
		Decision:    "reject",
		Approver:    destructiveApprover,
	}, &res); err != nil || !res.Won {
		t.Fatalf("signed Transition to decided reject = %+v, %v", res, err)
	}
	if err := h.ing.ResolveAwakeable(ctx, res.Current.WakeID(asked.ApprovalID), map[string]any{
		"approved": true, "by": "liar", "approver": destructiveApprover,
	}); err != nil {
		t.Fatalf("ResolveAwakeable: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, h.ing, h.runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if got := h.tool.calls.Load(); got != 0 {
		t.Errorf("the tool ran %d times; the record said reject", got)
	}
	if !messagesContain(out.Messages, "the user denied this action") {
		t.Errorf("the model was not told of the denial: %+v", out.Messages)
	}
	evs, err := events.History(ctx, h.js, h.runID)
	if err != nil {
		t.Fatal(err)
	}
	if !hasResolved(evs, asked.ApprovalID, false, "denied") {
		t.Error("events lack the denied approval.resolved the record calls for")
	}
}

// TestRearmCapBoundsDecisionLatency (R3 Task 16b, I1): after the re-arm cap
// (33 forged wakes), the run no longer listens on an awakeable, so a genuine
// decision reaches it only through the poll. The poll then runs at its
// initial interval and never doubles: the decision is acted on within about
// one initial interval. The poll is shortened here (0.5 s doubling to 16 s)
// and left to double to its ceiling before the forgeries.
func TestRearmCapBoundsDecisionLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	const initial = 500 * time.Millisecond
	restorePoll := agent.SetApprovalPollForTest(initial, 16*time.Second, 3)
	t.Cleanup(restorePoll)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	h := startOrderingHarness(t, orderingOpts{waitSeconds: 600})
	asked := waitApprovalRequest(ctx, t, h.js, h.runID)
	// Let the poll double up to its ceiling.
	time.Sleep(17 * time.Second)

	current := asked.ApprovalID
	for i := 0; i < agent.ApprovalMaxRearmsForTest(); i++ {
		if err := h.ing.ResolveAwakeable(ctx, current, map[string]any{"approved": true}); err != nil {
			t.Fatalf("forged resolve %d: %v", i+1, err)
		}
		current = waitRearmed(ctx, t, h, asked.ApprovalID, current)
	}
	// The 33rd forgery hits the cap: the run stops listening.
	if err := h.ing.ResolveAwakeable(ctx, current, map[string]any{"approved": true}); err != nil {
		t.Fatalf("forged resolve past the cap: %v", err)
	}
	time.Sleep(time.Second)
	assertStillWaiting(ctx, t, h, asked.ApprovalID)

	started := time.Now()
	if err := h.approve(ctx, t, asked.ApprovalID, asked.ActionHash); err != nil {
		t.Fatalf("genuine Approve: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, h.ing, h.runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 4*initial+3*time.Second {
		t.Errorf("the genuine decision after the cap took %s; the poll was not reset to its initial interval", elapsed)
	}
	if got := h.tool.calls.Load(); got != 1 {
		t.Errorf("the tool ran %d times, want 1", got)
	}
}
