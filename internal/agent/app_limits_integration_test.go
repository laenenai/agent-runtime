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
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// appSettingsThread is the Thread object a limits test needs: the newest
// settings for the run to read, and a no-op Complete. The settings document is
// stored directly, so the test exercises the run's enforcement rather than the
// gateway's verification, which Task 7 already covers.
type appSettingsThread struct{}

// ServiceName pins the registered object name the Run workflow addresses.
func (*appSettingsThread) ServiceName() string { return "Thread" }

// PutSettings stores the newest document.
func (*appSettingsThread) PutSettings(ctx restate.ObjectContext, s appauth.Settings) (agent.PutResult, error) {
	s.Raw = ""
	restate.Set(ctx, "settings", s)
	return agent.PutResult{Version: s.Version}, nil
}

// Settings returns the stored document.
func (*appSettingsThread) Settings(ctx restate.ObjectSharedContext) (appauth.Settings, error) {
	return restate.Get[appauth.Settings](ctx, "settings")
}

// Complete accepts the run's completion.
func (*appSettingsThread) Complete(restate.ObjectContext, agent.CompleteInput) error { return nil }

// appNoopTool is a local tool that counts calls and can hold one call open so a
// test can change the thread's settings while the run is between steps.
type appNoopTool struct {
	calls   atomic.Int32
	started chan struct{}
	release <-chan struct{}
}

// Spec describes the tool to the model.
func (t *appNoopTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "noop",
		Description: "Do nothing.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{}}`),
	}
}

// Kind runs the tool in this process.
func (t *appNoopTool) Kind() tools.Kind { return tools.KindLocal }

// Approval needs no person.
func (t *appNoopTool) Approval() bool { return false }

// Invoke counts the call and waits when the test asked it to.
func (t *appNoopTool) Invoke(context.Context, tools.Env, json.RawMessage) (tools.Result, error) {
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

// appLimitsHarness is one test's Restate endpoint and event stream.
type appLimitsHarness struct {
	ing *restatex.Ingress
	js  jetstream.JetStream
}

// appLimitSettings is a settings document with valid, generous defaults. Each
// test narrows the member it is about.
func appLimitSettings(tenant, thread string) appauth.Settings {
	s := appTestSettings(tenant, thread, "sp1", "o1", 1)
	s.Ceiling = labels.Label{Level: "confidential"}
	s.Limits = appauth.Limits{ModelCalls: 5, Seconds: 30, MaxApprovalsPerRun: 2, MaxRunSeconds: 600}
	s.ApprovalWaitSeconds = 10
	return s
}

// appRunInput is the run a App message starts. The label must be covered by the
// thread's ceiling.
func appRunInput(s appauth.Settings, runID string, msgIAT int64) agent.RunInput {
	return agent.RunInput{
		Tenant:          s.Tenant,
		TenantKey:       tenancy.KeyFor(s.Iss, s.Tenant),
		ThreadID:        s.Thread,
		RunID:           runID,
		Model:           "test-model",
		MessageIAT:      msgIAT,
		StartLabel:      labels.Label{Level: "internal"},
		StartedSettings: s,
		AppName:         testAppName,
	}
}

// startAppLimitsRun registers the run workflow and the settings thread, stores
// settings, and sends the App run.
func startAppLimitsRun(t *testing.T, w *agent.RunWorkflow, settings appauth.Settings, in agent.RunInput, extra ...restate.ServiceDefinition) *appLimitsHarness {
	t.Helper()

	var js jetstream.JetStream
	switch {
	case w.Pub == nil:
		_, js = testenv.NATS(t)
		w.Pub = events.NewPublisher(js)
		w.Audit = js
	case w.Audit != nil:
		js = w.Audit
	default:
		_, js = testenv.NATS(t)
	}
	defs := append([]restate.ServiceDefinition{
		restate.Reflect(w),
		restate.Reflect(&appSettingsThread{}),
	}, extra...)
	ing := testenv.RestateEndpoint(t, defs...)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	key := agent.ThreadKey(tenancy.KeyFor(settings.Iss, settings.Tenant), in.ThreadID)
	var put agent.PutResult
	if err := ing.Call(ctx, "Thread", key, "PutSettings", settings, &put); err != nil {
		t.Fatalf("seed thread settings: %v", err)
	}
	if err := testenv.RelaySend(ctx, &ing, testenv.RelayWorkflow, "Run", in.RunID, "Run", in); err != nil {
		t.Fatalf("start run: %v", err)
	}
	return &appLimitsHarness{ing: &ing, js: js}
}

// updateAppSettings replaces the thread's stored settings mid-run.
func (h *appLimitsHarness) updateAppSettings(t *testing.T, settings appauth.Settings) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var put agent.PutResult
	if err := h.ing.Call(ctx, "Thread", agent.ThreadKey(tenancy.KeyFor(settings.Iss, settings.Tenant), settings.Thread), "PutSettings", settings, &put); err != nil {
		t.Fatalf("update thread settings: %v", err)
	}
}

// finish waits for the run's output.
func (h *appLimitsHarness) finish(ctx context.Context, t *testing.T, runID string) agent.RunOutput {
	t.Helper()
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, h.ing, runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	return out
}

// appRunWorkflow is the workflow every limits test drives: one local tool, no
// sandbox, and a scripted model.
func appRunWorkflow(llmSrv *httptest.Server, registry *tools.Registry) *agent.RunWorkflow {
	return &agent.RunWorkflow{
		Issuers: anyIssuer{},
		LLM:     llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:   "test-model",
		Models:  []string{"test-model"},
		// Every existing App limits test runs a local model.
		ModelClasses: map[string]string{"test-model": "local"},
		MaxSteps:     5,
		Registry:     registry,
	}
}

// TestAppModelCallsLimit proves model_calls bounds a App run: two model calls
// and no more, reported as limit_steps.
func TestAppModelCallsLimit(t *testing.T) {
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
	tool := &appNoopTool{}
	settings := appLimitSettings("t1", "s1")
	settings.Limits.ModelCalls = 2
	in := appRunInput(settings, "run1", time.Now().Unix())

	h := startAppLimitsRun(t, appRunWorkflow(llmSrv, tools.NewRegistry(tool)), settings, in)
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

// TestAppTighteningMidRun proves a lowered model_calls applies from the next
// step of a run that is already going.
func TestAppTighteningMidRun(t *testing.T) {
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
	tool := &appNoopTool{}
	settings := appLimitSettings("t1", "s1")
	settings.Limits.ModelCalls = 5
	in := appRunInput(settings, "run2", time.Now().Unix())
	h := startAppLimitsRun(t, appRunWorkflow(llmSrv, tools.NewRegistry(tool)), settings, in)

	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatalf("the first model call never started: %v", ctx.Err())
	}
	tighter := settings
	tighter.Version = 2
	tighter.Limits.ModelCalls = 1
	h.updateAppSettings(t, tighter)
	close(release)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "limit_steps" {
		t.Errorf("StopReason = %q, want limit_steps", out.StopReason)
	}
	if got := modelCalls.Load(); got != 1 {
		t.Errorf("model calls = %d, want 1: the tightened limit applies from the next step", got)
	}
}

// TestAppLooseningNextRun proves a raised model_calls does not extend the run
// that is already going.
func TestAppLooseningNextRun(t *testing.T) {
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
	tool := &appNoopTool{started: started, release: release}
	settings := appLimitSettings("t1", "s1")
	settings.Limits.ModelCalls = 1
	in := appRunInput(settings, "run3", time.Now().Unix())
	h := startAppLimitsRun(t, appRunWorkflow(llmSrv, tools.NewRegistry(tool)), settings, in)

	select {
	case <-started:
	case <-ctx.Done():
		t.Fatalf("the tool never started: %v", ctx.Err())
	}
	looser := settings
	looser.Version = 2
	looser.Limits.ModelCalls = 5
	h.updateAppSettings(t, looser)
	close(release)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "limit_steps" {
		t.Errorf("StopReason = %q, want limit_steps", out.StopReason)
	}
	if got := modelCalls.Load(); got != 1 {
		t.Errorf("model calls = %d, want 1: a raised limit applies from the next run", got)
	}
}

// TestAppCeilingStop proves tightening the ceiling below the run's label stops
// the run before its next step.
func TestAppCeilingStop(t *testing.T) {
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
	tool := &appNoopTool{}
	settings := appLimitSettings("t1", "s1")
	settings.Ceiling = labels.Label{Level: "confidential"}
	in := appRunInput(settings, "run4", time.Now().Unix())
	h := startAppLimitsRun(t, appRunWorkflow(llmSrv, tools.NewRegistry(tool)), settings, in)

	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatalf("the first model call never started: %v", ctx.Err())
	}
	tighter := settings
	tighter.Version = 2
	tighter.Ceiling = labels.Label{Level: "public"}
	h.updateAppSettings(t, tighter)
	close(release)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason == "" || out.StopReason == "final" {
		t.Errorf("StopReason = %q, want the run stopped by the ceiling", out.StopReason)
	}
	if got := modelCalls.Load(); got != 1 {
		t.Errorf("model calls = %d, want 1: the run stops before its next step", got)
	}
}

// TestAppApprovalWait proves a App thread waits approval_wait_seconds for a
// person, then denies. The wait does not count against limits.seconds. A
// legacy thread keeps the fixed approvalTimeout: TestApprovalApproved asserts
// its request carries 600 seconds.
func TestAppApprovalWait(t *testing.T) {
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
	settings := appLimitSettings("t1", "s1")
	settings.ApprovalWaitSeconds = 2
	settings.Limits.Seconds = 30
	settings.Limits.MaxApprovalsPerRun = 2
	in := appRunInput(settings, "run5", time.Now().Unix())
	startedAt := time.Now()
	h := startAppLimitsRun(t, appRunWorkflow(llmSrv, tools.NewRegistry(tool)), settings, in)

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

// TestAppApprovalLimit proves a run may ask max_approvals_per_run approvals;
// the request that would exceed it ends the run. approval_wait_seconds = 0
// refuses the first request at once, so the model can ask again immediately.
func TestAppApprovalLimit(t *testing.T) {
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
	settings := appLimitSettings("t1", "s1")
	settings.ApprovalWaitSeconds = 0
	settings.Limits.MaxApprovalsPerRun = 1
	in := appRunInput(settings, "run7", time.Now().Unix())
	h := startAppLimitsRun(t, appRunWorkflow(llmSrv, tools.NewRegistry(tool)), settings, in)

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

// TestAppModelClassNotAllowed proves a public model may not run under a
// local-only policy, even though the model is on the deployment's allowlist.
func TestAppModelClassNotAllowed(t *testing.T) {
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
	settings := appLimitSettings("t1", "s1")
	settings.ModelPolicy = appauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}}
	in := appRunInput(settings, "run8", time.Now().Unix())
	w := appRunWorkflow(llmSrv, tools.NewRegistry(&appNoopTool{}))
	w.ModelClasses = map[string]string{"test-model": "public"}
	h := startAppLimitsRun(t, w, settings, in)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "stopped" {
		t.Errorf("StopReason = %q, want stopped", out.StopReason)
	}
	if got := modelCalls.Load(); got != 0 {
		t.Errorf("model calls = %d, want 0: a public model may not run under a local-only policy", got)
	}
}

// TestAppModelNotInAllowedModels proves a model outside allowed_models is
// refused even when its class is allowed.
func TestAppModelNotInAllowedModels(t *testing.T) {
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
	settings := appLimitSettings("t1", "s1")
	settings.ModelPolicy = appauth.ModelPolicy{
		AllowedClasses: []string{"MODEL_CLASS_LOCAL"},
		AllowedModels:  []string{"another-local"},
	}
	in := appRunInput(settings, "run9", time.Now().Unix())
	w := appRunWorkflow(llmSrv, tools.NewRegistry(&appNoopTool{}))
	w.ModelClasses = map[string]string{"test-model": "local"}
	h := startAppLimitsRun(t, w, settings, in)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "stopped" {
		t.Errorf("StopReason = %q, want stopped", out.StopReason)
	}
	if got := modelCalls.Load(); got != 0 {
		t.Errorf("model calls = %d, want 0: the model is not in allowed_models", got)
	}
}

// TestAppUnknownModelClassRefused proves the run fails closed when the
// deployment never classified its model.
func TestAppUnknownModelClassRefused(t *testing.T) {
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
	settings := appLimitSettings("t1", "s1")
	in := appRunInput(settings, "run10", time.Now().Unix())
	w := appRunWorkflow(llmSrv, tools.NewRegistry(&appNoopTool{}))
	w.ModelClasses = map[string]string{"another-model": "local"}
	h := startAppLimitsRun(t, w, settings, in)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "stopped" {
		t.Errorf("StopReason = %q, want stopped", out.StopReason)
	}
	if got := modelCalls.Load(); got != 0 {
		t.Errorf("model calls = %d, want 0: a model with no class is unknown", got)
	}
}

// TestAppPolicyTightenedRemovesModelMidRun proves a tightened model policy
// that no longer allows the run's model stops the run at its next step.
func TestAppPolicyTightenedRemovesModelMidRun(t *testing.T) {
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
	tool := &appNoopTool{}
	settings := appLimitSettings("t1", "s1")
	settings.ModelPolicy = appauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_LOCAL"}}
	in := appRunInput(settings, "run11", time.Now().Unix())
	w := appRunWorkflow(llmSrv, tools.NewRegistry(tool))
	w.ModelClasses = map[string]string{"test-model": "local"}
	h := startAppLimitsRun(t, w, settings, in)

	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatalf("the first model call never started: %v", ctx.Err())
	}
	tighter := settings
	tighter.Version = 2
	tighter.ModelPolicy = appauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_PUBLIC"}}
	h.updateAppSettings(t, tighter)
	close(release)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "stopped" {
		t.Errorf("StopReason = %q, want stopped", out.StopReason)
	}
	if got := modelCalls.Load(); got != 1 {
		t.Errorf("model calls = %d, want 1: the policy tightening applies from the next step", got)
	}
}

// TestAppMaxRunAge proves a run whose message token is already past
// MaxRunEnd stops before its first step.
func TestAppMaxRunAge(t *testing.T) {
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
	settings := appLimitSettings("t1", "s1")
	settings.Limits.MaxRunSeconds = 60
	in := appRunInput(settings, "run6", time.Now().Unix()-61)
	h := startAppLimitsRun(t, appRunWorkflow(llmSrv, tools.NewRegistry(&appNoopTool{})), settings, in)

	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "limit_time" {
		t.Errorf("StopReason = %q, want limit_time", out.StopReason)
	}
	if got := modelCalls.Load(); got != 0 {
		t.Errorf("model calls = %d, want 0: the run was already past its maximum age", got)
	}
}

// withApprovalRecords gives an app-limits workflow an approval store, so its
// approvals keep a record a decision can be written to (Task 16b: the run acts
// only on the record), and returns the RunSignals object and its signed gate
// to register with it.
// js must be the workflow's stream.
func withApprovalRecords(t *testing.T, w *agent.RunWorkflow, js jetstream.JetStream) (*approvalstate.Store, []restate.ServiceDefinition) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	w.Approvals = approvals
	return approvals, []restate.ServiceDefinition{
		restate.Reflect(&runsignals.Object{Approvals: approvals}),
		restate.Reflect(&runsignals.Gate{Callers: callerauthtest.Verifier()}),
	}
}

// decideRecord decides a pending approval the way a signed caller does: the
// signed RunSignalsGate/Transition writes the decision on the record, then the
// awakeable the record names is resolved (the payload is advisory). author is
// "approve:<command jti>".
func decideRecord(ctx context.Context, t *testing.T, ing *restatex.Ingress, tk tenancy.Key, runID, approvalID, decision, author, confirmation string) {
	t.Helper()
	objKey, err := runsignals.ObjectKey(tk, runID)
	if err != nil {
		t.Fatal(err)
	}
	approvalKey, err := approvalstate.Key(tk, runID, approvalID)
	if err != nil {
		t.Fatal(err)
	}
	var res runsignals.TransitionResult
	if err := runsignals.CallTransition(ctx, ing, objKey, runsignals.TransitionInput{
		ApprovalKey:  approvalKey,
		From:         approvalstate.StatePending,
		To:           approvalstate.StateDecided,
		Author:       author,
		Decision:     decision,
		Approver:     "idn_approver_1",
		Confirmation: confirmation,
	}, &res); err != nil || !res.Won {
		t.Fatalf("Transition pending->decided = %+v, %v", res, err)
	}
	if err := ing.ResolveAwakeable(ctx, res.Current.WakeID(approvalID), map[string]any{"approved": decision == "approve"}); err != nil {
		t.Fatalf("ResolveAwakeable: %v", err)
	}
}
