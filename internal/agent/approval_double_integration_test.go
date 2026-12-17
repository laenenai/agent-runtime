package agent_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// destructiveTool is a write tool that declares itself destructive and names
// the argument that identifies its target.
type destructiveTool struct {
	name   string
	target string
	calls  atomic.Int32
}

func (t *destructiveTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        t.name,
		Description: "Delete the named record.",
		Parameters: json.RawMessage(
			`{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}`,
		),
	}
}

func (t *destructiveTool) Kind() tools.Kind { return tools.KindLocal }

func (t *destructiveTool) Approval() bool { return true }

func (t *destructiveTool) Level() tools.ApprovalLevel { return tools.ApprovalDouble }

func (t *destructiveTool) TargetArg() string { return t.target }

func (t *destructiveTool) Invoke(context.Context, tools.Env, json.RawMessage) (tools.Result, error) {
	t.calls.Add(1)
	return tools.Result{Content: "deleted"}, nil
}

// destructiveRun is one workflow, gateway and event stream a test drives.
type destructiveRun struct {
	ing   *restatex.Ingress
	js    jetstream.JetStream
	tool  *destructiveTool
	iss   *authtest.Issuer
	runs  v1connect.RunServiceClient
	runID string
}

// startDestructiveRun starts a run whose model follows script. The gateway is
// the real one, so an approval goes through the same validation a caller sees.
func startDestructiveRun(t *testing.T, tool *destructiveTool, script func(n int32) []string) *destructiveRun {
	t.Helper()

	llmSrv := scriptedLiteLLM(t, script)
	nc, js := testenv.NATS(t)

	w := &agent.RunWorkflow{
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
	)
	iss := testRunIssuer(t)
	srv := httptest.NewServer(apigw.New(apigw.Config{
		DevAuth: true,
		JWKSURL: jwksServerFor(t, iss),
		Issuer:  authtest.DefaultIssuer,
		Replay:  authn.NewMemoryReplayCache(),
	}, js, &ing))
	t.Cleanup(srv.Close)
	return &destructiveRun{
		ing:  &ing,
		js:   js,
		tool: tool,
		iss:  iss,
		runs: v1connect.NewRunServiceClient(srv.Client(), srv.URL),
	}
}

// testRunIssuer mints the run tokens the gateway accepts in these tests. Tokens
// are minted per request because the gateway records every jti: a reused token
// is refused as a replay.
func testRunIssuer(t *testing.T) *authtest.Issuer {
	t.Helper()
	iss, err := authtest.New()
	if err != nil {
		t.Fatalf("run token issuer: %v", err)
	}
	return iss
}

// jwksServerFor publishes iss's public key and returns its URL.
func jwksServerFor(t *testing.T, iss *authtest.Issuer) string {
	t.Helper()
	data, err := iss.JWKS()
	if err != nil {
		t.Fatalf("jwks: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// runToken mints one token for this test's tenant and thread.
func (r *destructiveRun) runToken() (string, error) {
	return r.iss.Mint(authn.RunClaims{
		Subject: "u1",
		Tenant:  "t1",
		Space:   "sp1",
		Thread:  "s1",
	}, authtest.Options{})
}

// gatewayTenantKey is the tenant key of the gateway's callers in these tests:
// the run must belong to the same (issuer, tenant) for its approvals to be
// reachable through the gateway.
var gatewayTenantKey = tenancy.KeyFor(authtest.DefaultIssuer, "t1")

// send starts the run and records its ID. User and Space are the identity the
// gateway's approval token carries, so the run's own user may answer it.
func (r *destructiveRun) send(ctx context.Context, t *testing.T) {
	t.Helper()
	var out agent.SendOutput
	if err := r.ing.Call(ctx, "Thread", agent.ThreadKey(gatewayTenantKey, "s1"), "Send", agent.SendInput{
		Tenant:   "t1",
		Messages: userMessages("do it"),
		User:     "u1",
		Space:    "sp1",
		Roles:    []string{"member"},
	}, &out); err != nil {
		t.Fatalf("Send: %v", err)
	}
	r.runID = out.RunID
}

// approve answers the run's approval through the gateway.
func (r *destructiveRun) approve(ctx context.Context, approvalID string, approved bool, confirmation string) error {
	req := connect.NewRequest(&v1.ApproveRequest{
		RunId:        r.runID,
		ApprovalId:   approvalID,
		Approved:     approved,
		Confirmation: confirmation,
	})
	raw, err := r.runToken()
	if err != nil {
		return err
	}
	req.Header().Set("Authorization", "Bearer "+raw)
	_, err = r.runs.Approve(ctx, req)
	return err
}

// waitApprovals waits until the run has published n approval requests and
// returns them in order.
func waitApprovals(ctx context.Context, t *testing.T, js jetstream.JetStream, runID string, n int) []approvalAsked {
	t.Helper()

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ch, err := events.Replay(rctx, js, runID, 0)
		var out []approvalAsked
		if err == nil {
			for e := range ch {
				if e.Type != events.Custom {
					continue
				}
				var asked approvalAsked
				if json.Unmarshal(e.Payload, &asked) == nil && asked.Name == "approval.requested" {
					out = append(out, asked)
				}
			}
		}
		cancel()
		if len(out) >= n {
			return out
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for %d approval requests: %v", n, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatalf("the run never published %d approval requests", n)
	return nil
}

// workflowPending reports whether the run has not produced its output yet.
func workflowPending(ctx context.Context, ing *restatex.Ingress, runID string) bool {
	var out agent.RunOutput
	err := ing.WorkflowOutput(ctx, "Run", runID, &out)
	if err == nil {
		return false
	}
	var httpErr *restatex.HTTPError
	if !errors.As(err, &httpErr) {
		return false
	}
	return httpErr.Status == 470 ||
		(httpErr.Status == http.StatusNotFound && strings.Contains(httpErr.Body, "invocation not found"))
}

// TestDestructiveNeedsPhrase proves a destructive tool does not run on a bare
// yes: the caller must repeat the runtime's phrase, and a missing confirmation
// leaves the approval pending.
func TestDestructiveNeedsPhrase(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	tool := &destructiveTool{name: "mcp_notes_delete", target: "id"}
	r := startDestructiveRun(t, tool, func(n int32) []string {
		if n == 1 {
			return toolCall("mcp_notes_delete", `{"id":"7"}`)
		}
		return text("done")
	})
	r.send(ctx, t)

	asked := waitApprovals(ctx, t, r.js, r.runID, 1)[0]
	if asked.Level != string(tools.ApprovalDouble) {
		t.Errorf("approval.requested level = %q, want %q", asked.Level, tools.ApprovalDouble)
	}
	if asked.Phrase != "delete 7" {
		t.Errorf("approval.requested phrase = %q, want delete 7", asked.Phrase)
	}
	sum := sha256.Sum256(asked.Args)
	if asked.ArgsSHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("approval.requested args_sha256 = %q, want the hash of args %s", asked.ArgsSHA256, asked.Args)
	}

	// The bare yes the old API accepted is now not enough, and the request is
	// still waiting rather than resolved as a denial.
	err := r.approve(ctx, asked.ApprovalID, true, "")
	if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
		t.Fatalf("Approve without confirmation code = %v, want InvalidArgument (err: %v)", code, err)
	}
	if err != nil && !strings.Contains(err.Error(), "confirmation does not match") {
		t.Errorf("Approve without confirmation error = %q, want it to say the confirmation does not match", err)
	}
	if !workflowPending(ctx, r.ing, r.runID) {
		t.Fatal("the run finished after a missing confirmation; the approval was not left pending")
	}

	// Whitespace is trimmed and case folded before the comparison.
	if err := r.approve(ctx, asked.ApprovalID, true, "  DELETE 7  "); err != nil {
		t.Fatalf("Approve with the phrase: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, r.ing, r.runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if out.Final != "done" {
		t.Errorf("Final = %q, want done", out.Final)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("mcp_notes_delete ran %d times, want 1", got)
	}
	if !messagesContain(out.Messages, "deleted") {
		t.Errorf("the model did not see the tool result: %+v", out.Messages)
	}

	evs := replayEvents(ctx, t, r.js, r.runID)
	if !hasResolved(evs, asked.ApprovalID, true, "") {
		t.Errorf("events lack an approved approval.resolved for %s", asked.ApprovalID)
	}

	rec, raw := waitAuditRecord(ctx, t, r.js, gatewayTenantKey, r.runID)
	var use *audit.ToolUse
	for i := range rec.Tools {
		if rec.Tools[i].Name == "mcp_notes_delete" {
			use = &rec.Tools[i]
		}
	}
	if use == nil {
		t.Fatalf("the audit record has no mcp_notes_delete entry: %s", raw)
	}
	if use.Approval != "approved" || use.Level != string(tools.ApprovalDouble) || !use.DoubleAck {
		t.Errorf("audit tool use = %+v, want approved, level double, double_ack true", *use)
	}
}

// TestDestructiveCannotBypassGateway proves the run itself refuses a
// destructive action whose awakeable was resolved without the phrase, so a
// path that skips the gateway still cannot make the tool run.
func TestDestructiveCannotBypassGateway(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	tool := &destructiveTool{name: "mcp_notes_delete", target: "id"}
	r := startDestructiveRun(t, tool, func(n int32) []string {
		if n == 1 {
			return toolCall("mcp_notes_delete", `{"id":"7"}`)
		}
		return text("done")
	})
	r.send(ctx, t)

	asked := waitApprovals(ctx, t, r.js, r.runID, 1)[0]
	if err := r.ing.ResolveAwakeable(ctx, asked.ApprovalID,
		map[string]any{"approved": true, "by": "u1"}); err != nil {
		t.Fatalf("ResolveAwakeable: %v", err)
	}

	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, r.ing, r.runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("mcp_notes_delete ran %d times without its phrase, want 0", got)
	}
	evs := replayEvents(ctx, t, r.js, r.runID)
	if !hasResolved(evs, asked.ApprovalID, false, agent.ReasonConfirmationFailed) {
		t.Errorf("events lack a denial with reason %q for %s", agent.ReasonConfirmationFailed, asked.ApprovalID)
	}
}

// TestThreeMismatchesDeny proves three wrong confirmations deny the approval:
// the tool never runs, the run continues with a denial, and a later answer is
// refused because the approval is gone.
func TestThreeMismatchesDeny(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	tool := &destructiveTool{name: "mcp_notes_delete", target: "id"}
	r := startDestructiveRun(t, tool, func(n int32) []string {
		if n == 1 {
			return toolCall("mcp_notes_delete", `{"id":"7"}`)
		}
		return text("done")
	})
	r.send(ctx, t)

	asked := waitApprovals(ctx, t, r.js, r.runID, 1)[0]
	for i := 0; i < 3; i++ {
		err := r.approve(ctx, asked.ApprovalID, true, "delete wrong")
		if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
			t.Fatalf("mismatch %d code = %v, want InvalidArgument (err: %v)", i+1, code, err)
		}
	}

	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, r.ing, r.runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("mcp_notes_delete ran %d times after three mismatches, want 0", got)
	}
	if out.Final != "done" {
		t.Errorf("Final = %q, want done", out.Final)
	}

	evs := replayEvents(ctx, t, r.js, r.runID)
	if !hasResolved(evs, asked.ApprovalID, false, "confirmation failed") {
		t.Errorf("events lack a denial with reason confirmation failed for %s", asked.ApprovalID)
	}

	err := r.approve(ctx, asked.ApprovalID, true, "delete 7")
	if code := connect.CodeOf(err); code != connect.CodeFailedPrecondition {
		t.Errorf("Approve after the denial code = %v, want FailedPrecondition (err: %v)", code, err)
	}
}

// TestRetryWithDifferentArgsNeedsNewApproval proves the phrase is bound to one
// approval: after the model retries with different arguments, the earlier
// phrase no longer approves the new call.
func TestRetryWithDifferentArgsNeedsNewApproval(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	tool := &destructiveTool{name: "mcp_notes_delete", target: "id"}
	r := startDestructiveRun(t, tool, func(n int32) []string {
		switch n {
		case 1:
			return toolCall("mcp_notes_delete", `{"id":"a"}`)
		case 2:
			return toolCall("mcp_notes_delete", `{"id":"b"}`)
		default:
			return text("done")
		}
	})
	r.send(ctx, t)

	asked := waitApprovals(ctx, t, r.js, r.runID, 1)
	if got := asked[0].Phrase; got != "delete a" {
		t.Fatalf("first phrase = %q, want delete a", got)
	}
	// The person refuses the first call, so the model retries with another id.
	if err := r.approve(ctx, asked[0].ApprovalID, false, ""); err != nil {
		t.Fatalf("deny the first approval: %v", err)
	}

	asked = waitApprovals(ctx, t, r.js, r.runID, 2)
	second := asked[1]
	if second.ApprovalID == asked[0].ApprovalID {
		t.Fatal("the retry reused the first approval ID")
	}
	if got := second.Phrase; got != "delete b" {
		t.Fatalf("second phrase = %q, want delete b", got)
	}
	if second.ArgsSHA256 == asked[0].ArgsSHA256 {
		t.Error("the two approvals have the same args_sha256 despite different arguments")
	}

	err := r.approve(ctx, second.ApprovalID, true, "delete a")
	if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
		t.Fatalf("approving the new call with the old phrase code = %v, want InvalidArgument (err: %v)", code, err)
	}
	if !workflowPending(ctx, r.ing, r.runID) {
		t.Fatal("the new approval was not left pending after the old phrase was refused")
	}
	if err := r.approve(ctx, second.ApprovalID, true, "delete b"); err != nil {
		t.Fatalf("approve with its own phrase: %v", err)
	}

	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, r.ing, r.runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("mcp_notes_delete ran %d times, want 1", got)
	}
}
