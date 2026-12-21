package agent_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// withUsage appends the usage chunk an OpenAI-compatible stream sends last.
func withUsage(chunks []string) []string {
	return append(chunks, `{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":2}}`)
}

// demoCatalog writes one skill to a temporary directory and loads it.
func demoCatalog(t *testing.T) *skills.Catalog {
	t.Helper()
	dir := t.TempDir()
	skillDir := filepath.Join(dir, "demo")
	if err := os.MkdirAll(skillDir, 0o750); err != nil {
		t.Fatal(err)
	}
	doc := "---\nname: demo\ndescription: A demonstration skill.\n---\nDo the demonstrated thing.\n"
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	catalog, err := skills.LoadCatalog(os.DirFS(dir))
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	return catalog
}

// waitAuditRecord waits for the run's record on the tenant's audit subject and
// returns it with the raw stored bytes, so a test can also assert that nothing
// from the conversation reached the stream.
func waitAuditRecord(ctx context.Context, t *testing.T, js jetstream.JetStream, tenantKey tenancy.Key, runID string) (audit.RunRecord, string) {
	t.Helper()

	stream, err := js.Stream(ctx, natsx.StreamAuditEvents)
	if err != nil {
		t.Fatalf("Stream %s: %v", natsx.StreamAuditEvents, err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		info, err := stream.Info(ctx)
		if err != nil {
			t.Fatalf("audit stream info: %v", err)
		}
		for seq := uint64(1); seq <= info.State.LastSeq; seq++ {
			msg, err := stream.GetMsg(ctx, seq)
			if err != nil {
				continue
			}
			if msg.Subject != audit.Subject(tenantKey) {
				continue
			}
			var rec audit.RunRecord
			if err := json.Unmarshal(msg.Data, &rec); err != nil {
				t.Fatalf("decode audit record: %v", err)
			}
			if rec.Run == runID {
				return rec, string(msg.Data)
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for the audit record: %v", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatalf("the run published no audit record for %s", runID)
	return audit.RunRecord{}, ""
}

// TestRunEmitsOneAuditRecord proves a finished run publishes exactly one
// record naming the skill it activated, the tools it called and the outcome,
// and that no message text from the conversation is on the stream.
func TestRunEmitsOneAuditRecord(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	// The run is a legacy (non-app) run, which keeps no approval record: since
	// Task 16b nothing can decide its approval through its awakeable, so its
	// write_note ends by the approval timeout, shortened here.
	restore := agent.SetApprovalTimeoutForTest(3 * time.Second)
	t.Cleanup(restore)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		switch n {
		case 1:
			return withUsage(toolCall("activate_skill", `{"name":"demo"}`))
		case 2:
			return withUsage(bashTool("echo hello"))
		case 3:
			return withUsage(toolCall("write_note", `{"title":"test"}`))
		default:
			return withUsage(text("done"))
		}
	})
	nc, js := testenv.NATS(t)
	tool := &approvalTool{}
	registry := tools.NewRegistry(append(append(tools.Builtins(), tools.SandboxTools()...), tool)...)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: registry,
		Skills:   demoCatalog(t),
		Audit:    js,
		Pub:      events.NewPublisher(js),
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)
	startDaemon(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 2})
	waitForNode(ctx, t, js, "n1")
	startBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))

	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send",
		withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{
			Tenant:   "t1",
			Messages: userMessages("SECRET-123: use the demo skill"),
			Skills:   []authn.SkillRef{{Name: "demo", Hash: "sha256:demo"}},
		}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	waitApprovalRequest(ctx, t, js, send.RunID)
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}

	rec, raw := waitAuditRecord(ctx, t, js, testTenantKey("t1"), send.RunID)
	if rec.Schema != audit.Schema {
		t.Errorf("schema = %q, want %q", rec.Schema, audit.Schema)
	}
	if rec.TenantKey != testTenantKey("t1") || rec.Thread != "s1" || rec.Run != send.RunID {
		t.Errorf("record identity = tenant key %q thread %q run %q", rec.TenantKey, rec.Thread, rec.Run)
	}
	if rec.Outcome != audit.OutcomeFinished {
		t.Errorf("outcome = %q, want %q", rec.Outcome, audit.OutcomeFinished)
	}
	if rec.StartedAt.IsZero() || rec.FinishedAt.Before(rec.StartedAt) {
		t.Errorf("timestamps = %v .. %v, want finished at or after started", rec.StartedAt, rec.FinishedAt)
	}
	if !slices.Contains(rec.Models, "test-model") {
		t.Errorf("models = %v, want test-model", rec.Models)
	}
	if len(rec.Skills) != 1 || rec.Skills[0].Name != "demo" {
		t.Fatalf("skills = %+v, want one use of demo", rec.Skills)
	}
	if hash := rec.Skills[0].ContentHash; len(hash) != 64 {
		t.Errorf("skill content hash = %q, want a 64-character hex digest", hash)
	} else if _, err := hex.DecodeString(hash); err != nil {
		t.Errorf("skill content hash = %q, not hex: %v", hash, err)
	}
	if rec.PromptTokens != 40 || rec.CompletionTokens != 8 {
		t.Errorf("tokens = prompt %d completion %d, want 40 and 8", rec.PromptTokens, rec.CompletionTokens)
	}
	if rec.Label != "internal" {
		t.Errorf("label = %q, want internal", rec.Label)
	}

	byName := map[string]audit.ToolUse{}
	for _, use := range rec.Tools {
		byName[use.Name] = use
	}
	for _, want := range []struct {
		name string
		kind string
	}{
		{name: "activate_skill", kind: string(tools.KindSandbox)},
		{name: "bash", kind: string(tools.KindSandbox)},
		{name: "write_note", kind: string(tools.KindLocal)},
	} {
		use, ok := byName[want.name]
		if !ok {
			t.Errorf("tools = %+v, want a use of %s", rec.Tools, want.name)
			continue
		}
		if use.Kind != want.kind {
			t.Errorf("%s kind = %q, want %q", want.name, use.Kind, want.kind)
		}
	}
	if use := byName["write_note"]; use.Approval != "timeout" || !use.IsError {
		t.Errorf("write_note use = %+v, want an unanswered (timeout) error result", use)
	}
	for _, name := range []string{"activate_skill", "bash"} {
		if use := byName[name]; use.Approval != "none" {
			t.Errorf("%s approval = %q, want none", name, use.Approval)
		}
	}

	if rec.Sandbox == nil {
		t.Fatal("sandbox = nil, want the sandbox the run used")
	}
	if rec.Sandbox.Node != "n1" {
		t.Errorf("sandbox node = %q, want n1", rec.Sandbox.Node)
	}
	if want := testSandboxID("t1", "s1"); rec.Sandbox.SandboxID != want {
		t.Errorf("sandbox id = %q, want %q", rec.Sandbox.SandboxID, want)
	}

	info, err := js.Stream(ctx, natsx.StreamAuditEvents)
	if err != nil {
		t.Fatal(err)
	}
	streamInfo, err := info.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if streamInfo.State.Msgs != 1 {
		t.Errorf("AUDIT_EVENTS holds %d messages, want exactly one per run", streamInfo.State.Msgs)
	}
	if strings.Contains(raw, "SECRET-123") {
		t.Errorf("audit stream carries the user message: %s", raw)
	}
}

// TestAuditCarriesSpace proves a finished run's audit record carries the
// verified run token's space and roles, and says that skill hashes were not
// verified yet.
func TestAuditCarriesSpace(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		return withUsage(text("done"))
	})
	nc, js := testenv.NATS(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: tools.NewRegistry(),
		Audit:    js,
		Pub:      events.NewPublisher(js),
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)

	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{
		Tenant:   "t1",
		User:     "u1",
		Messages: userMessages("hello"),
		Space:    "sp9",
		Roles:    []string{"member", "approver"},
	}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}

	rec, _ := waitAuditRecord(ctx, t, js, testTenantKey("t1"), send.RunID)
	if rec.Space != "sp9" {
		t.Errorf("space = %q, want sp9", rec.Space)
	}
	if !slices.Equal(rec.Roles, []string{"member", "approver"}) {
		t.Errorf("roles = %v, want [member approver]", rec.Roles)
	}
	if rec.SkillsVerified {
		t.Error("skills_verified = true, want false until skill hashes are checked")
	}
}

// TestCancelledRunAudited proves a cancelled run still leaves an audit record,
// with the cancelled outcome.
func TestCancelledRunAudited(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n == 1 {
			return withUsage(bashTool("sleep 300"))
		}
		return withUsage(text("done"))
	})
	nc, js := testenv.NATS(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		Image:    "base",
		MaxSteps: 5,
		Registry: tools.NewRegistry(append(tools.Builtins(), tools.SandboxTools()...)...),
		Audit:    js,
		Pub:      events.NewPublisher(js),
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)
	startDaemon(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 1})
	waitForNode(ctx, t, js, "n1")
	startBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))
	// Local backend: the sandbox is an in-process envd, so there is no Docker
	// container to clean up.
	sid := testSandboxID("t1", "s1")

	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send",
		withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("cancel me")}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	waitSandboxExec(ctx, t, &ing, sid)
	if err := ing.Call(ctx, "Run", send.RunID, "Cancel", agent.RunCancelInput{TenantKey: testTenantKey("t1")}, nil); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	waitCtx, waitCancel := context.WithTimeout(ctx, 20*time.Second)
	defer waitCancel()
	var out agent.RunOutput
	if err := waitWorkflowOutput(waitCtx, t, &ing, send.RunID, &out); err == nil {
		t.Fatal("WorkflowOutput succeeded, want the cancelled run to fail")
	}

	rec, _ := waitAuditRecord(ctx, t, js, testTenantKey("t1"), send.RunID)
	if rec.Outcome != audit.OutcomeCancelled {
		t.Errorf("outcome = %q, want %q", rec.Outcome, audit.OutcomeCancelled)
	}
}
