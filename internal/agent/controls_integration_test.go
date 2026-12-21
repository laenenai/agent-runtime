package agent_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// controlTool is a tool that counts its invocations, so a test can prove a
// stopped tool was never called rather than only that it answered with an
// error.
type controlTool struct {
	name  string
	calls atomic.Int32
}

func (t *controlTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        t.name,
		Description: "A tool used to prove control enforcement.",
		Parameters:  json.RawMessage(`{"type":"object"}`),
	}
}

func (t *controlTool) Kind() tools.Kind { return tools.KindLocal }

func (t *controlTool) Approval() bool { return false }

func (t *controlTool) Invoke(context.Context, tools.Env, json.RawMessage) (tools.Result, error) {
	t.calls.Add(1)
	return tools.Result{Content: t.name + " ran"}, nil
}

// notReadyControls is a Controls whose first snapshot has not loaded, so the
// workflow must refuse to start a run.
type notReadyControls struct{ ready chan struct{} }

func (c notReadyControls) Snapshot() controls.Snapshot { return controls.Snapshot{} }
func (c notReadyControls) Ready() <-chan struct{}      { return c.ready }

// controlsWatcher starts a watcher over the test's controls bucket and waits
// for its initial snapshot.
func controlsWatcher(ctx context.Context, t *testing.T, js jetstream.JetStream) *controls.Watcher {
	t.Helper()
	w, err := controls.NewWatcher(ctx, js)
	if err != nil {
		t.Fatalf("controls.NewWatcher: %v", err)
	}
	select {
	case <-w.Ready():
		return w
	case <-ctx.Done():
		t.Fatalf("controls watcher never became ready: %v", ctx.Err())
		return nil
	}
}

// putControlSwitch writes one switch straight into the controls bucket. Tests
// are the writer here; the runtime itself only reads.
func putControlSwitch(ctx context.Context, t *testing.T, js jetstream.JetStream,
	kind controls.Kind, name, tenant, reason string,
) {
	t.Helper()
	k := tenancy.Key{}
	if tenant != "" {
		k = testTenantKey(tenant)
	}
	key, err := controls.Key(kind, name, k)
	if err != nil {
		t.Fatalf("controls.Key: %v", err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("controls bucket: %v", err)
	}
	value, err := json.Marshal(controls.Switch{
		State:  "stopped",
		Reason: reason,
		By:     "tester",
		At:     time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("encode switch: %v", err)
	}
	if _, err := kv.Put(ctx, key, value); err != nil {
		t.Fatalf("put switch %s: %v", key, err)
	}
}

// testSkillCatalog loads a one-skill catalog whose skill may name the tools it
// owns.
func testSkillCatalog(t *testing.T, name, allowedTools, body string) *skills.Catalog {
	t.Helper()
	doc := fmt.Sprintf("---\nname: %s\ndescription: A skill used to prove control enforcement.\nallowed-tools: %s\n---\n%s\n",
		name, allowedTools, body)
	catalog, err := skills.LoadCatalog(fstest.MapFS{
		name + "/SKILL.md": &fstest.MapFile{Data: []byte(doc)},
	})
	if err != nil {
		t.Fatalf("load skill catalog: %v", err)
	}
	return catalog
}

// recordingToolsLiteLLM answers every completion with "done" and records the
// tool names each request offered the model.
func recordingToolsLiteLLM(t *testing.T) (*httptest.Server, func() [][]string) {
	t.Helper()
	var (
		mu    sync.Mutex
		lists [][]string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Tools []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		names := make([]string, 0, len(body.Tools))
		for _, tool := range body.Tools {
			names = append(names, tool.Function.Name)
		}
		mu.Lock()
		lists = append(lists, names)
		mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w,
			`{"choices":[{"index":0,"delta":{"role":"assistant","content":"done"}}]}`,
			`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
		)
	}))
	t.Cleanup(srv.Close)
	return srv, func() [][]string {
		mu.Lock()
		defer mu.Unlock()
		out := make([][]string, len(lists))
		for i, names := range lists {
			out[i] = append([]string(nil), names...)
		}
		return out
	}
}

// sendControlRun starts one run through the Thread object and returns its ID.
// Skills are the run token's skill names, when the run needs a catalogue.
func sendControlRun(ctx context.Context, t *testing.T, ing *restatex.Ingress, text string, skillNames ...string) string {
	t.Helper()
	skills := make([]authn.SkillRef, 0, len(skillNames))
	for _, name := range skillNames {
		skills = append(skills, authn.SkillRef{Name: name, Hash: "sha256:" + name})
	}
	var out agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{
		Tenant:   "t1",
		Messages: userMessages(text),
		Skills:   skills,
	}), &out); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if out.RunID == "" {
		t.Fatal("Send returned an empty run ID")
	}
	return out.RunID
}

// runErrorEvent waits for the run to fail and returns its RUN_ERROR event.
func runErrorEvent(ctx context.Context, t *testing.T, ing *restatex.Ingress, js jetstream.JetStream, runID string) events.Event {
	t.Helper()
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, ing, runID, &out); err == nil {
		t.Fatal("WorkflowOutput succeeded, want the run to fail")
	}
	evs := replayEvents(ctx, t, js, runID)
	if len(evs) == 0 {
		t.Fatal("the failed run published no events")
	}
	last := evs[len(evs)-1]
	if last.Type != events.RunError {
		t.Fatalf("last event = %q, want %s", last.Type, events.RunError)
	}
	return last
}

// errorMessage decodes a RUN_ERROR payload.
func errorMessage(t *testing.T, e events.Event) string {
	t.Helper()
	var p struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(e.Payload, &p); err != nil {
		t.Fatalf("decode RUN_ERROR %s: %v", e.Payload, err)
	}
	return p.Message
}

// controlApplied is the subset of the control.applied payload a test reads.
type controlApplied struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Scope  string `json:"scope"`
	Reason string `json:"reason"`
}

// controlAppliedEvents returns every control.applied event in evs.
func controlAppliedEvents(t *testing.T, evs []events.Event) []controlApplied {
	t.Helper()
	var out []controlApplied
	for _, e := range evs {
		if e.Type != events.Custom {
			continue
		}
		var p controlApplied
		if json.Unmarshal(e.Payload, &p) == nil && p.Name == "control.applied" {
			out = append(out, p)
		}
	}
	return out
}

// TestRunRefusedBeforeControlsReady proves boot is fail-closed: without a first
// snapshot the run is refused instead of running unrestricted.
func TestRunRefusedBeforeControlsReady(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(int32) []string { return text("should not run") })
	nc, js := testenv.NATS(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: tools.NewRegistry(),
		Pub:      events.NewPublisher(js),
		Audit:    js,
		Controls: notReadyControls{ready: make(chan struct{})},
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)

	runID := sendControlRun(ctx, t, &ing, "hello")
	last := runErrorEvent(ctx, t, &ing, js, runID)
	if got, want := errorMessage(t, last), "controls not loaded yet"; got != want {
		t.Errorf("RUN_ERROR = %q, want %q", got, want)
	}
}

// TestRunsStoppedForTenant proves a runs switch refuses a new run of that
// tenant before the model is called.
func TestRunsStoppedForTenant(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	nc, js := testenv.NATS(t)
	putControlSwitch(ctx, t, js, controls.KindRuns, "", "t1", "tenant freeze")
	watcher := controlsWatcher(ctx, t, js)

	llmSrv, requested := recordingLiteLLM(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: tools.NewRegistry(),
		Pub:      events.NewPublisher(js),
		Audit:    js,
		Controls: watcher,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)

	runID := sendControlRun(ctx, t, &ing, "hello")
	last := runErrorEvent(ctx, t, &ing, js, runID)
	if got, want := errorMessage(t, last), "runs are stopped for this tenant: tenant freeze"; got != want {
		t.Errorf("RUN_ERROR = %q, want %q", got, want)
	}
	if got := len(requested()); got != 0 {
		t.Errorf("the model was called %d times, want 0", got)
	}
}

// TestStopModelEndsRun proves a stopped model ends the run with RUN_ERROR
// instead of falling back to another model.
func TestStopModelEndsRun(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	nc, js := testenv.NATS(t)
	putControlSwitch(ctx, t, js, controls.KindModel, "test-model", "t1", "model retired")
	watcher := controlsWatcher(ctx, t, js)

	llmSrv, requested := recordingLiteLLM(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: tools.NewRegistry(),
		Pub:      events.NewPublisher(js),
		Audit:    js,
		Controls: watcher,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)

	runID := sendControlRun(ctx, t, &ing, "hello")
	last := runErrorEvent(ctx, t, &ing, js, runID)
	if got, want := errorMessage(t, last), "model stopped: model retired"; got != want {
		t.Errorf("RUN_ERROR = %q, want %q", got, want)
	}
	if got := len(requested()); got != 0 {
		t.Errorf("the model was called %d times, want 0", got)
	}
}

// TestStoppedToolHiddenFromModel proves a stopped tool, and every tool of a
// stopped skill, is absent from the next model request.
func TestStoppedToolHiddenFromModel(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	nc, js := testenv.NATS(t)
	putControlSwitch(ctx, t, js, controls.KindTool, "secret_tool", "t1", "tool incident")
	putControlSwitch(ctx, t, js, controls.KindSkill, "closed-skill", "t1", "skill incident")
	watcher := controlsWatcher(ctx, t, js)

	secret := &controlTool{name: "secret_tool"}
	open := &controlTool{name: "open_tool"}
	skillOnly := &controlTool{name: "skill_only_tool"}
	catalog := testSkillCatalog(t, "closed-skill", "skill_only_tool", "skill body")
	llmSrv, requested := recordingToolsLiteLLM(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: tools.NewRegistry(secret, open, skillOnly),
		Skills:   catalog,
		Pub:      events.NewPublisher(js),
		Audit:    js,
		Controls: watcher,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)

	runID := sendControlRun(ctx, t, &ing, "use a tool", "closed-skill")
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	lists := requested()
	if len(lists) == 0 {
		t.Fatal("the model gateway received no completion request")
	}
	offered := lists[0]
	for _, hidden := range []string{"secret_tool", "skill_only_tool"} {
		if contains(offered, hidden) {
			t.Errorf("model was offered stopped tool %q: %v", hidden, offered)
		}
	}
	if !contains(offered, "open_tool") {
		t.Errorf("model was not offered open_tool: %v", offered)
	}
	if got := secret.calls.Load(); got != 0 {
		t.Errorf("secret_tool ran %d times, want 0", got)
	}
	if got := skillOnly.calls.Load(); got != 0 {
		t.Errorf("skill_only_tool ran %d times, want 0", got)
	}
}

// TestStoppedToolCallReturnsErrorResult proves a call the model makes anyway is
// refused with the operator's reason and the tool is not invoked.
func TestStoppedToolCallReturnsErrorResult(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	nc, js := testenv.NATS(t)
	putControlSwitch(ctx, t, js, controls.KindTool, "secret_tool", "t1", "tool incident")
	watcher := controlsWatcher(ctx, t, js)

	secret := &controlTool{name: "secret_tool"}
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n == 1 {
			return toolCall("secret_tool", `{}`)
		}
		return text("done")
	})
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: tools.NewRegistry(secret),
		Pub:      events.NewPublisher(js),
		Audit:    js,
		Controls: watcher,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)

	runID := sendControlRun(ctx, t, &ing, "call the tool")
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if got := secret.calls.Load(); got != 0 {
		t.Errorf("the stopped tool ran %d times, want 0", got)
	}
	if want := "tool stopped by an operator: tool incident"; !messagesContain(out.Messages, want) {
		t.Errorf("the model did not see %q: %+v", want, out.Messages)
	}
}

// TestStoppedSkillCannotActivate proves activate_skill refuses a stopped skill
// with the operator's reason and does not load its body.
func TestStoppedSkillCannotActivate(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	nc, js := testenv.NATS(t)
	putControlSwitch(ctx, t, js, controls.KindSkill, "closed-skill", "t1", "skill incident")
	watcher := controlsWatcher(ctx, t, js)

	const marker = "SKILL-BODY-MUST-NOT-REACH-THE-MODEL"
	catalog := testSkillCatalog(t, "closed-skill", "", marker)
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n == 1 {
			return toolCall("activate_skill", `{"name":"closed-skill"}`)
		}
		return text("done")
	})
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: tools.NewRegistry(tools.Builtins()...),
		Skills:   catalog,
		Pub:      events.NewPublisher(js),
		Audit:    js,
		Controls: watcher,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)

	runID := sendControlRun(ctx, t, &ing, "activate the skill", "closed-skill")
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if want := "skill stopped by an operator: skill incident"; !messagesContain(out.Messages, want) {
		t.Errorf("the model did not see %q: %+v", want, out.Messages)
	}
	if messagesContain(out.Messages, marker) {
		t.Errorf("the stopped skill's body reached the model: %+v", out.Messages)
	}
}

// flakyControlTool fails its first call after removing a switch and waiting
// until the watcher no longer reports it. Restate then replays the run; a
// journaled decision must still say "stopped", while a re-evaluated one would
// miss the switch and invoke the stopped tool.
type flakyControlTool struct {
	name    string
	js      jetstream.JetStream
	watcher *controls.Watcher
	key     string
	calls   atomic.Int32
}

func (t *flakyControlTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:       t.name,
		Parameters: json.RawMessage(`{"type":"object"}`),
	}
}

func (t *flakyControlTool) Kind() tools.Kind { return tools.KindLocal }

func (t *flakyControlTool) Approval() bool { return false }

func (t *flakyControlTool) Invoke(ctx context.Context, _ tools.Env, _ json.RawMessage) (tools.Result, error) {
	if t.calls.Add(1) != 1 {
		return tools.Result{Content: "flaky ran"}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	kv, err := t.js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		return tools.Result{}, fmt.Errorf("flaky: controls bucket: %w", err)
	}
	if err := kv.Delete(ctx, t.key); err != nil {
		return tools.Result{}, fmt.Errorf("flaky: delete switch: %w", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, stopped := t.watcher.Snapshot().Stopped(controls.KindTool, t.name, testTenantKey("t1"), time.Now().UTC()); !stopped {
			return tools.Result{}, errors.New("flaky: planned failure after the switch was removed")
		}
		select {
		case <-ctx.Done():
			return tools.Result{}, fmt.Errorf("flaky: wait for watcher: %w", ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	return tools.Result{}, errors.New("flaky: watcher still reports the removed switch")
}

// TestReplaySeesSameDecision proves the stop decision is journaled: after a
// crash and replay, the run still sees "stopped" although the switch is gone.
func TestReplaySeesSameDecision(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	nc, js := testenv.NATS(t)
	putControlSwitch(ctx, t, js, controls.KindTool, "guarded_tool", "t1", "replay reason")
	watcher := controlsWatcher(ctx, t, js)
	key, err := controls.Key(controls.KindTool, "guarded_tool", testTenantKey("t1"))
	if err != nil {
		t.Fatalf("controls.Key: %v", err)
	}

	guarded := &controlTool{name: "guarded_tool"}
	flaky := &flakyControlTool{name: "flaky_tool", js: js, watcher: watcher, key: key}
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		switch n {
		case 1:
			return toolCall("guarded_tool", `{}`)
		case 2:
			return toolCall("flaky_tool", `{}`)
		default:
			return text("done")
		}
	})
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: tools.NewRegistry(guarded, flaky),
		Pub:      events.NewPublisher(js),
		Audit:    js,
		Controls: watcher,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)

	runID := sendControlRun(ctx, t, &ing, "call both tools")
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if got := guarded.calls.Load(); got != 0 {
		t.Errorf("the replay invoked the stopped tool %d times, want 0", got)
	}
	if want := "tool stopped by an operator: replay reason"; !messagesContain(out.Messages, want) {
		t.Errorf("the replayed run lost the journaled stop decision; want %q in %+v", want, out.Messages)
	}
	if flaky.calls.Load() < 2 {
		t.Errorf("flaky tool ran %d times, want a failure and a retry", flaky.calls.Load())
	}
}

// TestControlAppliedEventOnce proves the first decision a switch affects
// publishes one control.applied event, not one per decision point.
func TestControlAppliedEventOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	nc, js := testenv.NATS(t)
	putControlSwitch(ctx, t, js, controls.KindTool, "secret_tool", "t1", "tool incident")
	watcher := controlsWatcher(ctx, t, js)

	secret := &controlTool{name: "secret_tool"}
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n <= 2 {
			return toolCall("secret_tool", `{}`)
		}
		return text("done")
	})
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: tools.NewRegistry(secret),
		Pub:      events.NewPublisher(js),
		Audit:    js,
		Controls: watcher,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)

	runID := sendControlRun(ctx, t, &ing, "call it twice")
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, runID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if got := secret.calls.Load(); got != 0 {
		t.Errorf("the stopped tool ran %d times, want 0", got)
	}

	evs := replayEvents(ctx, t, js, runID)
	applied := controlAppliedEvents(t, evs)
	if len(applied) != 1 {
		t.Fatalf("control.applied events = %d, want exactly 1: %+v", len(applied), applied)
	}
	got := applied[0]
	if got.Kind != "tool" || got.Target != "secret_tool" || got.Scope != "tenant" || got.Reason != "tool incident" {
		t.Errorf("control.applied = %+v, want the tool switch and its tenant scope", got)
	}
}

// contains reports whether values contains want.
func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
