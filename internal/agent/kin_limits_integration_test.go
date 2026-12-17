package agent_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/kinauth"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// kinSettingsThread is the Thread object a limits test needs: the newest
// settings for the run to read, and a no-op Complete. The settings document is
// stored directly, so the test exercises the run's enforcement rather than the
// gateway's verification, which Task 7 already covers.
type kinSettingsThread struct{}

// ServiceName pins the registered object name the Run workflow addresses.
func (*kinSettingsThread) ServiceName() string { return "Thread" }

// PutSettings stores the newest document.
func (*kinSettingsThread) PutSettings(ctx restate.ObjectContext, s kinauth.Settings) (agent.PutResult, error) {
	s.Raw = ""
	restate.Set(ctx, "settings", s)
	return agent.PutResult{Version: s.Version}, nil
}

// Settings returns the stored document.
func (*kinSettingsThread) Settings(ctx restate.ObjectSharedContext) (kinauth.Settings, error) {
	return restate.Get[kinauth.Settings](ctx, "settings")
}

// Complete accepts the run's completion.
func (*kinSettingsThread) Complete(restate.ObjectContext, agent.CompleteInput) error { return nil }

// kinNoopTool is a local tool that counts calls and can hold one call open so a
// test can change the thread's settings while the run is between steps.
type kinNoopTool struct {
	calls   atomic.Int32
	started chan struct{}
	release <-chan struct{}
}

// Spec describes the tool to the model.
func (t *kinNoopTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "noop",
		Description: "Do nothing.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{}}`),
	}
}

// Kind runs the tool in this process.
func (t *kinNoopTool) Kind() tools.Kind { return tools.KindLocal }

// Approval needs no person.
func (t *kinNoopTool) Approval() bool { return false }

// Invoke counts the call and waits when the test asked it to.
func (t *kinNoopTool) Invoke(context.Context, tools.Env, json.RawMessage) (tools.Result, error) {
	t.calls.Add(1)
	if t.started != nil {
		select {
		case t.started <- struct{}{}:
		default:
		}
	}
	if t.release != nil {
		<-t.release
	}
	return tools.Result{Content: "ok"}, nil
}

// kinLimitsHarness is one test's Restate endpoint and event stream.
type kinLimitsHarness struct {
	ing *restatex.Ingress
	js  jetstream.JetStream
}

// kinLimitSettings is a settings document with valid, generous defaults. Each
// test narrows the member it is about.
func kinLimitSettings(tenant, thread string) kinauth.Settings {
	s := kinTestSettings(tenant, thread, "sp1", "o1", 1)
	s.Ceiling = labels.Label{Level: "confidential"}
	s.Limits = kinauth.Limits{ModelCalls: 5, Seconds: 30, MaxApprovalsPerRun: 2, MaxRunSeconds: 600}
	s.ApprovalWaitSeconds = 10
	return s
}

// kinRunInput is the run a Kin message starts. The label must be covered by the
// thread's ceiling.
func kinRunInput(s kinauth.Settings, runID string, msgIAT int64) agent.RunInput {
	return agent.RunInput{
		Tenant:          s.Tenant,
		TenantKey:       tenancy.KeyFor(s.Iss, s.Tenant),
		ThreadID:        s.Thread,
		RunID:           runID,
		Model:           "test-model",
		KinThread:       true,
		MessageIAT:      msgIAT,
		StartLabel:      labels.Label{Level: "internal"},
		StartedSettings: s,
	}
}

// startKinLimitsRun registers the run workflow and the settings thread, stores
// settings, and sends the Kin run.
func startKinLimitsRun(t *testing.T, w *agent.RunWorkflow, settings kinauth.Settings, in agent.RunInput) *kinLimitsHarness {
	t.Helper()

	_, js := testenv.NATS(t)
	if w.Pub == nil {
		w.Pub = events.NewPublisher(js)
		w.Audit = js
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&kinSettingsThread{}),
	)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	key := agent.ThreadKey(tenancy.KeyFor(settings.Iss, settings.Tenant), in.ThreadID)
	var put agent.PutResult
	if err := ing.Call(ctx, "Thread", key, "PutSettings", settings, &put); err != nil {
		t.Fatalf("seed thread settings: %v", err)
	}
	if err := ing.Send(ctx, "Run", in.RunID, "Run", in, nil); err != nil {
		t.Fatalf("start run: %v", err)
	}
	return &kinLimitsHarness{ing: &ing, js: js}
}

// updateKinSettings replaces the thread's stored settings mid-run.
func (h *kinLimitsHarness) updateKinSettings(t *testing.T, settings kinauth.Settings) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var put agent.PutResult
	if err := h.ing.Call(ctx, "Thread", agent.ThreadKey(tenancy.KeyFor(settings.Iss, settings.Tenant), settings.Thread), "PutSettings", settings, &put); err != nil {
		t.Fatalf("update thread settings: %v", err)
	}
}

// finish waits for the run's output.
func (h *kinLimitsHarness) finish(ctx context.Context, t *testing.T, runID string) agent.RunOutput {
	t.Helper()
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, h.ing, runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	return out
}

// kinRunWorkflow is the workflow every limits test drives: one local tool, no
// sandbox, and a scripted model.
func kinRunWorkflow(llmSrv *httptest.Server, registry *tools.Registry) *agent.RunWorkflow {
	return &agent.RunWorkflow{
		LLM:    llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:  "test-model",
		Models: []string{"test-model"},
		// Every existing Kin limits test runs a local model.
		ModelClasses: map[string]string{"test-model": "local"},
		MaxSteps:     5,
		Registry:     registry,
	}
}

// TestKinModelCallsLimit proves model_calls bounds a Kin run: two model calls
// and no more, reported as limit_steps.
func TestKinModelCallsLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		modelCalls.Add(1)
		return toolCall("noop", "{}")
	})
	tool := &kinNoopTool{}
	settings := kinLimitSettings("t1", "s1")
	settings.Limits.ModelCalls = 2
	in := kinRunInput(settings, "run1", time.Now().Unix())

	h := startKinLimitsRun(t, kinRunWorkflow(llmSrv, tools.NewRegistry(tool)), settings, in)
	out := h.finish(ctx, t, in.RunID)

	if out.StopReason != "limit_steps" {
		t.Errorf("StopReason = %q, want limit_steps", out.StopReason)
	}
	if got := modelCalls.Load(); got != 2 {
		t.Errorf("model calls = %d, want 2", got)
	}
	if got := tool.calls.Load(); got != 2 {
		t.Errorf("tool calls = %d, want 2", got)
	}
}

// TestKinTighteningMidRun proves a lowered model_calls applies from the next
// step of a run that is already going.
func TestKinTighteningMidRun(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		n := modelCalls.Add(1)
		if n == 1 {
			entered <- struct{}{}
			<-release
			return toolCall("noop", "{}")
		}
		return text("done")
	})
	tool := &kinNoopTool{}
	settings := kinLimitSettings("t1", "s1")
	settings.Limits.ModelCalls = 5
	in := kinRunInput(settings, "run2", time.Now().Unix())
	h := startKinLimitsRun(t, kinRunWorkflow(llmSrv, tools.NewRegistry(tool)), settings, in)

	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatalf("the first model call never started: %v", ctx.Err())
	}
	tighter := settings
	tighter.Version = 2
	tighter.Limits.ModelCalls = 1
	h.updateKinSettings(t, tighter)
	close(release)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "limit_steps" {
		t.Errorf("StopReason = %q, want limit_steps", out.StopReason)
	}
	if got := modelCalls.Load(); got != 1 {
		t.Errorf("model calls = %d, want 1: the tightened limit applies from the next step", got)
	}
}

// TestKinLooseningNextRun proves a raised model_calls does not extend the run
// that is already going.
func TestKinLooseningNextRun(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		if modelCalls.Add(1) == 1 {
			return toolCall("noop", "{}")
		}
		return text("done")
	})
	tool := &kinNoopTool{started: started, release: release}
	settings := kinLimitSettings("t1", "s1")
	settings.Limits.ModelCalls = 1
	in := kinRunInput(settings, "run3", time.Now().Unix())
	h := startKinLimitsRun(t, kinRunWorkflow(llmSrv, tools.NewRegistry(tool)), settings, in)

	select {
	case <-started:
	case <-ctx.Done():
		t.Fatalf("the tool never started: %v", ctx.Err())
	}
	looser := settings
	looser.Version = 2
	looser.Limits.ModelCalls = 5
	h.updateKinSettings(t, looser)
	close(release)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "limit_steps" {
		t.Errorf("StopReason = %q, want limit_steps", out.StopReason)
	}
	if got := modelCalls.Load(); got != 1 {
		t.Errorf("model calls = %d, want 1: a raised limit applies from the next run", got)
	}
}

// TestKinCeilingStop proves tightening the ceiling below the run's label stops
// the run before its next step.
func TestKinCeilingStop(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		n := modelCalls.Add(1)
		if n == 1 {
			entered <- struct{}{}
			<-release
			return toolCall("noop", "{}")
		}
		return text("done")
	})
	tool := &kinNoopTool{}
	settings := kinLimitSettings("t1", "s1")
	settings.Ceiling = labels.Label{Level: "confidential"}
	in := kinRunInput(settings, "run4", time.Now().Unix())
	h := startKinLimitsRun(t, kinRunWorkflow(llmSrv, tools.NewRegistry(tool)), settings, in)

	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatalf("the first model call never started: %v", ctx.Err())
	}
	tighter := settings
	tighter.Version = 2
	tighter.Ceiling = labels.Label{Level: "public"}
	h.updateKinSettings(t, tighter)
	close(release)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason == "" || out.StopReason == "final" {
		t.Errorf("StopReason = %q, want the run stopped by the ceiling", out.StopReason)
	}
	if got := modelCalls.Load(); got != 1 {
		t.Errorf("model calls = %d, want 1: the run stops before its next step", got)
	}
}

// TestKinApprovalWait proves a Kin thread waits approval_wait_seconds for a
// person, then denies. The wait does not count against limits.seconds. A
// legacy thread keeps the fixed approvalTimeout: TestApprovalApproved asserts
// its request carries 600 seconds.
func TestKinApprovalWait(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		modelCalls.Store(n)
		if n == 1 {
			return toolCall("write_note", `{"title":"test"}`)
		}
		return text("done")
	})
	tool := &approvalTool{}
	settings := kinLimitSettings("t1", "s1")
	settings.ApprovalWaitSeconds = 2
	settings.Limits.Seconds = 30
	settings.Limits.MaxApprovalsPerRun = 2
	in := kinRunInput(settings, "run5", time.Now().Unix())
	startedAt := time.Now()
	h := startKinLimitsRun(t, kinRunWorkflow(llmSrv, tools.NewRegistry(tool)), settings, in)

	asked := waitApprovalRequest(ctx, t, h.js, in.RunID)
	if asked.TimeoutSec != 2 {
		t.Errorf("approval.requested timeout_sec = %d, want 2", asked.TimeoutSec)
	}

	out := h.finish(ctx, t, in.RunID)
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("the timed-out write_note ran %d times, want 0", got)
	}
	if !messagesContain(out.Messages, "no approval within") {
		t.Errorf("the model was not told the approval timed out: %+v", out.Messages)
	}
	if out.StopReason == "limit_time" {
		t.Errorf("StopReason = limit_time: the approval wait must not count against limits.seconds")
	}
	if elapsed := time.Since(startedAt); elapsed < 1900*time.Millisecond {
		t.Errorf("the run finished after %s, want it to wait about 2s", elapsed)
	}
	if modelCalls.Load() != 2 {
		t.Errorf("model calls = %d, want 2", modelCalls.Load())
	}
}

// TestKinApprovalLimit proves a run may ask max_approvals_per_run approvals;
// the request that would exceed it ends the run. approval_wait_seconds = 0
// refuses the first request at once, so the model can ask again immediately.
func TestKinApprovalLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		modelCalls.Add(1)
		return toolCall("write_note", `{"title":"test"}`)
	})
	tool := &approvalTool{}
	settings := kinLimitSettings("t1", "s1")
	settings.ApprovalWaitSeconds = 0
	settings.Limits.MaxApprovalsPerRun = 1
	in := kinRunInput(settings, "run7", time.Now().Unix())
	h := startKinLimitsRun(t, kinRunWorkflow(llmSrv, tools.NewRegistry(tool)), settings, in)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "stopped" {
		t.Errorf("StopReason = %q, want stopped: the second approval request ends the run", out.StopReason)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("the write_note ran %d times, want 0", got)
	}
	if got := modelCalls.Load(); got != 2 {
		t.Errorf("model calls = %d, want 2", got)
	}

	requests := 0
	for _, e := range replayEvents(ctx, t, h.js, in.RunID) {
		if e.Type != events.Custom {
			continue
		}
		var asked struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(e.Payload, &asked) == nil && asked.Name == "approval.requested" {
			requests++
		}
	}
	if requests != 1 {
		t.Errorf("approval requests = %d, want 1: the second is refused without asking", requests)
	}
}

// TestKinModelClassNotAllowed proves a public model may not run under a
// local-only policy, even though the model is on the deployment's allowlist.
func TestKinModelClassNotAllowed(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		modelCalls.Add(1)
		return text("done")
	})
	settings := kinLimitSettings("t1", "s1")
	settings.ModelPolicy = kinauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}}
	in := kinRunInput(settings, "run8", time.Now().Unix())
	w := kinRunWorkflow(llmSrv, tools.NewRegistry(&kinNoopTool{}))
	w.ModelClasses = map[string]string{"test-model": "public"}
	h := startKinLimitsRun(t, w, settings, in)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "stopped" {
		t.Errorf("StopReason = %q, want stopped", out.StopReason)
	}
	if got := modelCalls.Load(); got != 0 {
		t.Errorf("model calls = %d, want 0: a public model may not run under a local-only policy", got)
	}
}

// TestKinModelNotInAllowedModels proves a model outside allowed_models is
// refused even when its class is allowed.
func TestKinModelNotInAllowedModels(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		modelCalls.Add(1)
		return text("done")
	})
	settings := kinLimitSettings("t1", "s1")
	settings.ModelPolicy = kinauth.ModelPolicy{
		AllowedClasses: []string{"MODEL_CLASS_LOCAL"},
		AllowedModels:  []string{"another-local"},
	}
	in := kinRunInput(settings, "run9", time.Now().Unix())
	w := kinRunWorkflow(llmSrv, tools.NewRegistry(&kinNoopTool{}))
	w.ModelClasses = map[string]string{"test-model": "local"}
	h := startKinLimitsRun(t, w, settings, in)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "stopped" {
		t.Errorf("StopReason = %q, want stopped", out.StopReason)
	}
	if got := modelCalls.Load(); got != 0 {
		t.Errorf("model calls = %d, want 0: the model is not in allowed_models", got)
	}
}

// TestKinUnknownModelClassRefused proves the run fails closed when the
// deployment never classified its model.
func TestKinUnknownModelClassRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		modelCalls.Add(1)
		return text("done")
	})
	settings := kinLimitSettings("t1", "s1")
	in := kinRunInput(settings, "run10", time.Now().Unix())
	w := kinRunWorkflow(llmSrv, tools.NewRegistry(&kinNoopTool{}))
	w.ModelClasses = map[string]string{"another-model": "local"}
	h := startKinLimitsRun(t, w, settings, in)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "stopped" {
		t.Errorf("StopReason = %q, want stopped", out.StopReason)
	}
	if got := modelCalls.Load(); got != 0 {
		t.Errorf("model calls = %d, want 0: a model with no class is unknown", got)
	}
}

// TestKinPolicyTightenedRemovesModelMidRun proves a tightened model policy
// that no longer allows the run's model stops the run at its next step.
func TestKinPolicyTightenedRemovesModelMidRun(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		if modelCalls.Add(1) == 1 {
			entered <- struct{}{}
			<-release
			return toolCall("noop", "{}")
		}
		return text("done")
	})
	tool := &kinNoopTool{}
	settings := kinLimitSettings("t1", "s1")
	settings.ModelPolicy = kinauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}}
	in := kinRunInput(settings, "run11", time.Now().Unix())
	w := kinRunWorkflow(llmSrv, tools.NewRegistry(tool))
	w.ModelClasses = map[string]string{"test-model": "local"}
	h := startKinLimitsRun(t, w, settings, in)

	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatalf("the first model call never started: %v", ctx.Err())
	}
	tighter := settings
	tighter.Version = 2
	tighter.ModelPolicy = kinauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_PUBLIC"}}
	h.updateKinSettings(t, tighter)
	close(release)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "stopped" {
		t.Errorf("StopReason = %q, want stopped", out.StopReason)
	}
	if got := modelCalls.Load(); got != 1 {
		t.Errorf("model calls = %d, want 1: the policy tightening applies from the next step", got)
	}
}

// TestKinMaxRunAge proves a run whose message token is already past
// MaxRunEnd stops before its first step.
func TestKinMaxRunAge(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		modelCalls.Add(1)
		return text("done")
	})
	settings := kinLimitSettings("t1", "s1")
	settings.Limits.MaxRunSeconds = 60
	in := kinRunInput(settings, "run6", time.Now().Unix()-61)
	h := startKinLimitsRun(t, kinRunWorkflow(llmSrv, tools.NewRegistry(&kinNoopTool{})), settings, in)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "limit_time" {
		t.Errorf("StopReason = %q, want limit_time", out.StopReason)
	}
	if got := modelCalls.Load(); got != 0 {
		t.Errorf("model calls = %d, want 0: the run was already past its maximum age", got)
	}
}
