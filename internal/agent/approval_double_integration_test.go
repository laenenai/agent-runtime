package agent_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/authn/authtest"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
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
	ing     *restatex.Ingress
	js      jetstream.JetStream
	tool    *destructiveTool
	app     *appfake.App
	runs    v1connect.RunServiceClient
	runID   string
	lastJTI string
}

// lateResolver lets the Restate endpoint bind ApprovalDelivery before the test
// knows the ingress URL the resolver calls back through.
type lateResolver struct {
	ing  atomic.Pointer[restatex.Ingress]
	fail atomic.Bool
}

func (r *lateResolver) ResolveAwakeable(ctx context.Context, id string, payload any) error {
	if r.fail.Load() {
		return errors.New("approval delivery: test resolver unavailable")
	}
	ing := r.ing.Load()
	if ing == nil {
		return errors.New("approval delivery: ingress is not ready")
	}
	return ing.ResolveAwakeable(ctx, id, payload)
}

const (
	destructiveDeployment = "agent-runtime:test"
	destructiveApprover   = "idn_approver_0000000000000001"
	destructiveMJTI       = "mjti1"
)

// startDestructiveRun starts a run whose model follows script. The gateway is
// the real one, so an approval goes through the same validation a caller sees.
func startDestructiveRun(t *testing.T, tool *destructiveTool, script func(n int32) []string) *destructiveRun {
	t.Helper()

	llmSrv := scriptedLiteLLM(t, script)
	nc, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	app := appfake.Start(t, appfake.Options{Iss: authtest.DefaultIssuer, DeploymentID: destructiveDeployment})
	issuersPath := filepath.Join(t.TempDir(), "issuers.yaml")
	issuersDoc := fmt.Sprintf("deployment_id: %q\nissuers:\n  - iss: %q\n    name: app\n    jwks_url: %q\n    dev: true\n",
		destructiveDeployment, authtest.DefaultIssuer, app.JWKSURL())
	if err := os.WriteFile(issuersPath, []byte(issuersDoc), 0o600); err != nil {
		t.Fatalf("write issuers: %v", err)
	}
	reg, err := appauth.LoadIssuers(issuersPath, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}

	w := &agent.RunWorkflow{
		Issuers:      anyIssuer{},
		LLM:          llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:        "test-model",
		Models:       []string{"test-model"},
		ModelClasses: map[string]string{"test-model": agent.ModelClassLocal},
		MaxSteps:     5,
		Registry:     tools.NewRegistry(tool),
		Pub:          events.NewPublisher(js),
		Audit:        js,
		Records:      records,
		Approvals:    approvals,
	}
	resolver := &lateResolver{}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&agent.ThreadGate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&runsignals.Object{Approvals: approvals}),
		restate.Reflect(&runsignals.Gate{Callers: callerauthtest.Verifier()}),
		restate.Reflect(&agent.ApprovalDelivery{Approvals: approvals, Resolver: resolver}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
		runGate(),
		approvalGate(),
	)
	resolver.ing.Store(&ing)
	srv := httptest.NewServer(apigw.New(apigw.Config{
		DevAuth:      true,
		App:          reg,
		DeploymentID: destructiveDeployment,
		Replay:       authn.NewMemoryReplayCache(),
	}, js, &ing))
	t.Cleanup(srv.Close)
	return &destructiveRun{
		ing:  &ing,
		js:   js,
		tool: tool,
		app:  app,
		runs: v1connect.NewRunServiceClient(srv.Client(), srv.URL),
	}
}

// gatewayTenantKey is the tenant key of the gateway's callers in these tests:
// the run must belong to the same (issuer, tenant) for its approvals to be
// reachable through the gateway.
var gatewayTenantKey = tenancy.KeyFor(authtest.DefaultIssuer, "t1")

// send starts the run and records its ID as an App run with signed settings.
func (r *destructiveRun) send(ctx context.Context, t *testing.T) {
	t.Helper()
	settings := appLimitSettings("t1", "s1")
	settings.Iss = authtest.DefaultIssuer
	settings.Aud = destructiveDeployment
	settings.ApprovalWaitSeconds = 600
	settings.ApprovalHoldSeconds = 0
	internalID := appauth.InternalThreadID(authtest.DefaultIssuer, "s1")
	threadKey := agent.ThreadKey(gatewayTenantKey, internalID)
	var put agent.PutResult
	if err := r.ing.Call(ctx, "Thread", threadKey, "PutSettings", settings, &put); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
	var out agent.SendOutput
	if err := r.ing.Call(ctx, "Thread", threadKey, "Send", withTenantKey(threadKey, agent.SendInput{
		Tenant:          "t1",
		TenantKey:       gatewayTenantKey,
		Messages:        userMessages("do it"),
		User:            "u1",
		Space:           "sp1",
		Roles:           []string{"member"},
		MessageIAT:      time.Now().Unix(),
		MJTI:            destructiveMJTI,
		StartLabel:      settings.Ceiling,
		StartedSettings: settings,
		AppName:         testAppName,
	}), &out); err != nil {
		t.Fatalf("Send: %v", err)
	}
	r.runID = out.RunID
}

// approve answers the run's approval with a signed app_approval command.
func (r *destructiveRun) approve(ctx context.Context, approvalID string, approved bool, confirmation, actionHash string) error {
	decision := "approve"
	if !approved {
		decision = "reject"
	}
	now := time.Now()
	jti := fmt.Sprintf("cmd-double-%d", now.UnixNano())
	r.lastJTI = jti
	raw := r.app.SignApproval(map[string]any{
		"tenant": "t1", "thread": "s1", "mjti": destructiveMJTI,
		"run": r.runID, "approval": approvalID, "action_hash": actionHash,
		"approver": destructiveApprover, "decision": decision, "confirmation": confirmation,
		"jti": jti,
		"iat": now.Unix(), "exp": now.Unix() + 300,
	})
	_, err := r.runs.Approve(ctx, connect.NewRequest(&v1.ApproveRequest{
		RunId:        r.runID,
		ApprovalId:   approvalID,
		Approved:     approved,
		Confirmation: confirmation,
		AppApproval:  raw,
	}))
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
		(httpErr.Status == http.StatusNotFound && strings.Contains(httpErr.Debug(), "invocation not found"))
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
	err := r.approve(ctx, asked.ApprovalID, true, "", asked.ActionHash)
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
	if err := r.approve(ctx, asked.ApprovalID, true, "  DELETE 7  ", asked.ActionHash); err != nil {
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
	causedByJTI := false
	for _, e := range evs {
		if e.Type != events.Custom {
			continue
		}
		var resolved struct {
			Name       string `json:"name"`
			ApprovalID string `json:"approval_id"`
		}
		if json.Unmarshal(e.Payload, &resolved) == nil &&
			resolved.Name == "approval.resolved" && resolved.ApprovalID == asked.ApprovalID &&
			e.CausationID == r.lastJTI {
			causedByJTI = true
		}
	}
	if !causedByJTI {
		t.Errorf("approval.resolved causation_id is not the command jti %q", r.lastJTI)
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
// destructive action whose approval was decided without the phrase, so a
// path that skips the gateway still cannot make the tool run. Since Task 16b
// the run acts on the approval record, never on the awakeable's payload, so
// the bypass is a decision written straight through the signed
// RunSignals/Transition (no gateway phrase check) and then a wake.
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
	objKey, err := runsignals.ObjectKey(gatewayTenantKey, r.runID)
	if err != nil {
		t.Fatal(err)
	}
	approvalKey, err := approvalstate.Key(gatewayTenantKey, r.runID, asked.ApprovalID)
	if err != nil {
		t.Fatal(err)
	}
	var decided runsignals.TransitionResult
	if err := runsignals.CallTransition(ctx, r.ing, objKey, runsignals.TransitionInput{
		ApprovalKey: approvalKey,
		From:        approvalstate.StatePending,
		To:          approvalstate.StateDecided,
		Author:      "approve:bypass-jti",
		Decision:    "approve",
		Approver:    destructiveApprover,
	}, &decided); err != nil || !decided.Won {
		t.Fatalf("Transition pending->decided without the phrase = %+v, %v", decided, err)
	}
	if err := r.ing.ResolveAwakeable(ctx, decided.Current.WakeID(asked.ApprovalID),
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
		err := r.approve(ctx, asked.ApprovalID, true, "delete wrong", asked.ActionHash)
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

	err := r.approve(ctx, asked.ApprovalID, true, "delete 7", asked.ActionHash)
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
	if err := r.approve(ctx, asked[0].ApprovalID, false, "", asked[0].ActionHash); err != nil {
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

	err := r.approve(ctx, second.ApprovalID, true, "delete a", second.ActionHash)
	if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
		t.Fatalf("approving the new call with the old phrase code = %v, want InvalidArgument (err: %v)", code, err)
	}
	if !workflowPending(ctx, r.ing, r.runID) {
		t.Fatal("the new approval was not left pending after the old phrase was refused")
	}
	if err := r.approve(ctx, second.ApprovalID, true, "delete b", second.ActionHash); err != nil {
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
