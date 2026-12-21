package agent_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// approvalTool is a write tool: it reports that a call needs the user's answer
// and counts how often it actually ran.
type approvalTool struct{ calls atomic.Int32 }

func (t *approvalTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "write_note",
		Description: "Write a note.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{"title":{"type":"string"}}}`),
	}
}

func (t *approvalTool) Kind() tools.Kind { return tools.KindLocal }

func (t *approvalTool) Approval() bool { return true }

func (t *approvalTool) Invoke(context.Context, tools.Env, json.RawMessage) (tools.Result, error) {
	t.calls.Add(1)
	return tools.Result{Content: "note created"}, nil
}

// approvalRun is one workflow, endpoint and event stream a test drives.
type approvalRun struct {
	ing   *restatex.Ingress
	js    jetstream.JetStream
	tool  *approvalTool
	runID string
}

// startApprovalRun builds a workflow whose model calls write_note first and
// answers "done" after the tool step. It starts nothing: send starts the run
// with the test's context.
func startApprovalRun(t *testing.T) *approvalRun {
	t.Helper()

	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n == 1 {
			return toolCall("write_note", `{"title":"test"}`)
		}
		return text("done")
	})
	nc, js := testenv.NATS(t)
	tool := &approvalTool{}

	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: tools.NewRegistry(tool),
		Pub:      events.NewPublisher(js),
		Audit:    js,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)
	return &approvalRun{ing: &ing, js: js, tool: tool}
}

// send starts the run and records its ID.
func (r *approvalRun) send(ctx context.Context, t *testing.T) {
	t.Helper()
	var out agent.SendOutput
	if err := r.ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("write a note")}), &out); err != nil {
		t.Fatalf("Send: %v", err)
	}
	r.runID = out.RunID
}

// approvalAsked is the subset of the approval.requested payload a test reads.
type approvalAsked struct {
	Name       string          `json:"name"`
	ApprovalID string          `json:"approval_id"`
	Tool       string          `json:"tool"`
	Level      string          `json:"level"`
	Phrase     string          `json:"phrase"`
	Arguments  json.RawMessage `json:"arguments"`
	Args       json.RawMessage `json:"args"`
	ArgsSHA256 string          `json:"args_sha256"`
	ActionHash string          `json:"action_hash"`
	Label      *labels.Label   `json:"label,omitempty"`
	TimeoutSec int             `json:"timeout_sec"`
}

// waitApprovalRequest waits until the run has published an approval.requested
// event and returns it.
func waitApprovalRequest(ctx context.Context, t *testing.T, js jetstream.JetStream, runID string) approvalAsked {
	t.Helper()

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ch, err := events.Replay(rctx, js, runID, 0)
		if err == nil {
			for e := range ch {
				if e.Type != events.Custom {
					continue
				}
				var asked approvalAsked
				if json.Unmarshal(e.Payload, &asked) == nil && asked.Name == "approval.requested" {
					cancel()
					return asked
				}
			}
		}
		cancel()
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for the approval request: %v", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatal("the run never published approval.requested")
	return approvalAsked{}
}

// replayEvents returns every event the run published up to its terminal event.
func replayEvents(ctx context.Context, t *testing.T, js jetstream.JetStream, runID string) []events.Event {
	t.Helper()
	ch, err := events.Replay(ctx, js, runID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	var out []events.Event
	for e := range ch {
		out = append(out, e)
	}
	return out
}

// TestApprovalApproved proves an approved write runs, and that the answer is
// recorded in the event stream before the tool is called. Since Task 16b the
// approval is answered the only way the run acts on: a signed app decision
// through the gateway, which writes the approval record and delivers it.
func TestApprovalApproved(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	h := startOrderingHarness(t, orderingOpts{waitSeconds: 600})
	asked := waitApprovalRequest(ctx, t, h.js, h.runID)
	if asked.ApprovalID == "" {
		t.Fatal("approval.requested carries an empty approval id")
	}
	if asked.Tool != "write_note" {
		t.Errorf("approval.requested tool = %q, want write_note", asked.Tool)
	}
	if asked.TimeoutSec != 600 {
		t.Errorf("approval.requested timeout_sec = %d, want 600", asked.TimeoutSec)
	}
	if !strings.Contains(string(asked.Arguments), `"title":"test"`) {
		t.Errorf("approval.requested arguments = %s, want the tool arguments", asked.Arguments)
	}

	if err := h.decide(ctx, t, asked.ApprovalID, asked.ActionHash, true); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, h.ing, h.runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if out.Final != "done" {
		t.Errorf("Final = %q, want done", out.Final)
	}
	if got := h.tool.calls.Load(); got != 1 {
		t.Errorf("write_note ran %d times, want 1", got)
	}
	if !messagesContain(out.Messages, "note created") {
		t.Errorf("the model did not see the tool result: %+v", out.Messages)
	}

	evs := replayEvents(ctx, t, h.js, h.runID)
	if !hasResolved(evs, asked.ApprovalID, true, "") {
		t.Errorf("events lack an approved approval.resolved for %s", asked.ApprovalID)
	}
}

// TestApprovalDenied proves a denied tool never runs, and that the model is
// told the user denied it rather than that it failed. The denial is a signed
// app decision through the gateway (Task 16b).
func TestApprovalDenied(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	h := startOrderingHarness(t, orderingOpts{waitSeconds: 600})
	asked := waitApprovalRequest(ctx, t, h.js, h.runID)
	if err := h.decide(ctx, t, asked.ApprovalID, asked.ActionHash, false); err != nil {
		t.Fatalf("Reject: %v", err)
	}

	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, h.ing, h.runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if got := h.tool.calls.Load(); got != 0 {
		t.Errorf("the denied write_note ran %d times, want 0", got)
	}
	if !messagesContain(out.Messages, "the user denied this action") {
		t.Errorf("the model did not see the denial: %+v", out.Messages)
	}

	evs := replayEvents(ctx, t, h.js, h.runID)
	if !hasResolved(evs, asked.ApprovalID, false, "denied") {
		t.Errorf("events lack a denied approval.resolved with reason denied")
	}

	// The audit record labels the app-thread approval denied (the legacy
	// audit test, TestRunEmitsOneAuditRecord, can no longer deny one).
	rec, raw := waitAuditRecord(ctx, t, h.js, h.tk, h.runID)
	found := false
	for _, use := range rec.Tools {
		if use.Name != "write_note" {
			continue
		}
		found = true
		if use.Approval != "denied" || !use.IsError {
			t.Errorf("write_note audit use = %+v, want a denied error result", use)
		}
	}
	if !found {
		t.Errorf("the audit record has no write_note use: %s", raw)
	}
}

// TestLegacyApprovalForgedResolveIgnored (R3 Task 16b): a run that keeps no
// approval record (a legacy, non-app thread) is not approved or denied by a
// resolve of its awakeable: the tool never runs, and the wait ends only by its
// timeout.
func TestLegacyApprovalForgedResolveIgnored(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	restore := agent.SetApprovalTimeoutForTest(5 * time.Second)
	t.Cleanup(restore)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	r := startApprovalRun(t)
	r.send(ctx, t)
	asked := waitApprovalRequest(ctx, t, r.js, r.runID)
	if err := r.ing.ResolveAwakeable(ctx, asked.ApprovalID,
		map[string]any{"approved": true, "by": "attacker"}); err != nil {
		t.Fatalf("forged ResolveAwakeable: %v", err)
	}

	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, r.ing, r.runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if got := r.tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times after a forged approval, want 0", got)
	}
	if !messagesContain(out.Messages, "no approval within") {
		t.Errorf("the model was not told the approval timed out: %+v", out.Messages)
	}
	evs := replayEvents(ctx, t, r.js, r.runID)
	if !hasResolved(evs, asked.ApprovalID, false, "timeout") {
		t.Errorf("events lack a timeout approval.resolved for %s", asked.ApprovalID)
	}
	if hasResolved(evs, asked.ApprovalID, true, "") {
		t.Errorf("the forged approval was recorded as approved")
	}
}

// TestApprovalTimeout proves an unanswered request is a denial: the tool never
// runs and the model is told no approval arrived.
func TestApprovalTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	restore := agent.SetApprovalTimeoutForTest(2 * time.Second)
	t.Cleanup(restore)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	r := startApprovalRun(t)
	r.send(ctx, t)
	asked := waitApprovalRequest(ctx, t, r.js, r.runID)

	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, r.ing, r.runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if got := r.tool.calls.Load(); got != 0 {
		t.Errorf("the timed-out write_note ran %d times, want 0", got)
	}
	if !messagesContain(out.Messages, "no approval within") {
		t.Errorf("the model was not told the approval timed out: %+v", out.Messages)
	}

	evs := replayEvents(ctx, t, r.js, r.runID)
	if !hasResolved(evs, asked.ApprovalID, false, "timeout") {
		t.Errorf("events lack a denied approval.resolved with reason timeout")
	}
}

// TestApprovalRequestedCarriesActionHash proves an app-thread approval request
// carries the action hash over the tool and its arguments, the run's label and
// the runtime's confirmation phrase, and that a signed decision's jti becomes
// the causation id of approval.resolved.
func TestApprovalRequestedCarriesActionHash(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	tool := &destructiveTool{name: "mcp_notes_delete", target: "id"}
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n == 1 {
			return toolCall("mcp_notes_delete", `{"id":"7"}`)
		}
		return text("done")
	})
	settings := appLimitSettings("t1", "s1")
	settings.ApprovalHoldSeconds = 0
	in := appRunInput(settings, "run-action-hash", time.Now().Unix())
	w := appRunWorkflow(llmSrv, tools.NewRegistry(tool))
	_, js := testenv.NATS(t)
	w.Pub = events.NewPublisher(js)
	w.Audit = js
	_, signalsDefs := withApprovalRecords(t, w, js)
	h := startAppLimitsRun(t, w, settings, in, signalsDefs...)

	asked := waitApprovalRequest(ctx, t, h.js, in.RunID)
	wantHash, err := appauth.ActionHash("mcp_notes_delete", json.RawMessage(`{"id":"7"}`))
	if err != nil {
		t.Fatalf("ActionHash: %v", err)
	}
	if asked.ActionHash != wantHash {
		t.Errorf("approval.requested action_hash = %q, want %q", asked.ActionHash, wantHash)
	}
	if asked.Label == nil || asked.Label.Level != "internal" {
		t.Errorf("approval.requested label = %+v, want internal", asked.Label)
	}
	if asked.Tool != "mcp_notes_delete" || string(asked.Arguments) != `{"id":"7"}` {
		t.Errorf("approval.requested tool/arguments = %q / %s, want mcp_notes_delete / the model's arguments", asked.Tool, asked.Arguments)
	}
	if asked.Phrase != "delete 7" {
		t.Errorf("approval.requested phrase = %q, want delete 7", asked.Phrase)
	}

	// The decision is written on the approval record (Task 16b: the run acts
	// only on the record); its author carries the signing command's jti.
	const commandJTI = "appr-command-jti-1"
	decideRecord(ctx, t, h.ing, in.TenantKey, in.RunID, asked.ApprovalID, "approve", "approve:"+commandJTI, "delete 7")
	out := h.finish(ctx, t, in.RunID)
	if out.Final != "done" {
		t.Errorf("Final = %q, want done", out.Final)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("mcp_notes_delete ran %d times, want 1", got)
	}
	evs := replayEvents(ctx, t, h.js, in.RunID)
	for _, e := range evs {
		if e.Type != events.Custom {
			continue
		}
		var resolved struct {
			Name       string `json:"name"`
			ApprovalID string `json:"approval_id"`
			Approved   bool   `json:"approved"`
		}
		if json.Unmarshal(e.Payload, &resolved) == nil && resolved.Name == "approval.resolved" && resolved.ApprovalID == asked.ApprovalID {
			if !resolved.Approved {
				t.Errorf("approval.resolved approved = false, want true")
			}
			if e.CausationID != commandJTI {
				t.Errorf("approval.resolved causation_id = %q, want command jti %q", e.CausationID, commandJTI)
			}
			return
		}
	}
	t.Fatal("no approval.resolved event for the answered approval")
}

// TestActionProfileRefusal proves a tool call whose arguments fail the JCS
// profile (unsafe_number here) refuses the approval request itself: no
// approval.requested event is published and the tool never runs.
func TestActionProfileRefusal(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	tool := &approvalTool{}
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n == 1 {
			return toolCall("write_note", `{"n":9007199254740993}`)
		}
		return text("done")
	})
	settings := appLimitSettings("t1", "s1")
	settings.ApprovalHoldSeconds = 0
	in := appRunInput(settings, "run-action-refusal", time.Now().Unix())
	h := startAppLimitsRun(t, appRunWorkflow(llmSrv, tools.NewRegistry(tool)), settings, in)

	out := h.finish(ctx, t, in.RunID)
	if out.Final != "done" {
		t.Errorf("Final = %q, want done", out.Final)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
	if !messagesContain(out.Messages, "unsafe_number") {
		t.Errorf("the model was not told unsafe_number: %+v", out.Messages)
	}
	for _, e := range replayEvents(ctx, t, h.js, in.RunID) {
		if e.Type != events.Custom {
			continue
		}
		var payload struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(e.Payload, &payload) == nil && payload.Name == "approval.requested" {
			t.Errorf("a profile-refused call published approval.requested")
		}
	}
}

// hasResolved reports whether evs carry the named approval.resolved payload.
func hasResolved(evs []events.Event, approvalID string, approved bool, reason string) bool {
	for _, e := range evs {
		if e.Type != events.Custom {
			continue
		}
		var resolved struct {
			Name       string `json:"name"`
			ApprovalID string `json:"approval_id"`
			Approved   bool   `json:"approved"`
			Reason     string `json:"reason"`
		}
		if json.Unmarshal(e.Payload, &resolved) != nil {
			continue
		}
		if resolved.Name == "approval.resolved" && resolved.ApprovalID == approvalID &&
			resolved.Approved == approved && resolved.Reason == reason {
			return true
		}
	}
	return false
}
