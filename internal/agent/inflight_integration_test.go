package agent_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/toolauth"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// startInflightStopper runs the process-wide switch loop over a watcher's
// subscription, the way cmd/runtime does. It stops when ctx ends or the
// subscription closes.
func startInflightStopper(ctx context.Context, t *testing.T, watcher *controls.Watcher, ing *restatex.Ingress) {
	t.Helper()
	switches, stop := watcher.Subscribe()
	t.Cleanup(stop)
	// The runtime's own ingress signs as runtime-internal, the caller
	// SandboxGate/StopCommand and RunSignalsGate/Transition list.
	rt := *ing
	rt.Caller = callerauthtest.Signer(callerauth.RoleRuntimeInternal)
	ing = &rt
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case sw, ok := <-switches:
				if !ok {
					return
				}
				agent.StopInFlight(ctx, sw, ing)
			}
		}
	}()
}

// waitToolCallStart waits until the run has published a TOOL_CALL_START for
// name. It reads the live event stream, so the event may have been published
// before the wait began.
func waitToolCallStart(ctx context.Context, t *testing.T, js jetstream.JetStream, runID, name string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ch, err := events.Replay(rctx, js, runID, 0)
		if err != nil {
			cancel()
			t.Fatalf("Replay: %v", err)
		}
		found := false
		for e := range ch {
			if e.Type != events.ToolCallStart {
				continue
			}
			var p struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(e.Payload, &p) == nil && p.Name == name {
				found = true
				break
			}
		}
		cancel()
		if found {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for tool call %q: %v", name, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatalf("the run never started tool call %q", name)
}

// waitToolResultWithin waits until the run publishes a TOOL_CALL_RESULT whose
// content contains want, and returns how long that took after since. The wait
// itself is bounded by within, so the returned duration is also the proof that
// the stop met the plan's latency.
func waitToolResultWithin(ctx context.Context, t *testing.T, js jetstream.JetStream, runID string, since time.Time, want string, within time.Duration) time.Duration {
	t.Helper()
	rctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	ch, err := events.Replay(rctx, js, runID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	for e := range ch {
		if e.Type != events.ToolCallResult {
			continue
		}
		var p struct {
			Content string `json:"content"`
		}
		if json.Unmarshal(e.Payload, &p) == nil && strings.Contains(p.Content, want) {
			return time.Since(since)
		}
	}
	t.Fatalf("the run published no tool result containing %q within %s", want, within)
	return 0
}

// waitRunErrorWithin waits until the run's event stream carries RUN_ERROR. It
// fails when that does not happen inside within.
func waitRunErrorWithin(ctx context.Context, t *testing.T, js jetstream.JetStream, runID string, within time.Duration) {
	t.Helper()
	rctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	ch, err := events.Replay(rctx, js, runID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	for e := range ch {
		if e.Type == events.RunError {
			return
		}
	}
	t.Fatalf("run %s did not publish RUN_ERROR within %s", runID, within)
}

// slowMCPServer serves one read-only tool that sleeps until its request is
// cancelled. It is the MCP half of the in-flight stop: the runtime's cancel
// must abort the HTTP request, not wait out the call.
func slowMCPServer(t *testing.T, started chan<- struct{}) *httptest.Server {
	t.Helper()
	stop := make(chan struct{})
	srv := mcp.NewServer(&mcp.Implementation{Name: "slow-test", Version: "0.1.0"}, nil)
	type noArgs struct{}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "slow",
		Description: "Sleep until cancelled.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, any, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-stop:
			return nil, nil, context.Canceled
		case <-time.After(30 * time.Second):
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: "finished"}},
			}, nil, nil
		}
	})

	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return srv
	}, nil))
	t.Cleanup(ts.Close)
	// LIFO: this runs before ts.Close, releasing a handler whose call the
	// runtime aborted but whose HTTP request the MCP server did not cancel.
	t.Cleanup(func() { close(stop) })
	return ts
}

// TestStopToolMidCallInterruptsSandbox proves stopping a sandbox tool mid-exec
// kills the running command promptly, returns an operator error to the model,
// and leaves the thread's files intact for the next call.
func TestStopToolMidCallInterruptsSandbox(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	agent.ResetInflightForTest()

	nc, js := testenv.NATS(t)
	watcher := controlsWatcher(ctx, t, js)

	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		switch n {
		case 1:
			return bashTool("echo earlier > earlier.txt")
		case 2:
			return toolCall("python", `{"code":"import time\ntime.sleep(300)"}`)
		case 3:
			return bashTool("cat earlier.txt")
		default:
			return text("done")
		}
	})
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		Image:    "base",
		MaxSteps: 5,
		Registry: tools.NewRegistry(append(tools.Builtins(), tools.SandboxTools()...)...),
		Pub:      events.NewPublisher(js),
		Audit:    js,
		Controls: watcher,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
		runGate(),
	)
	w.Ingress = &ing
	startDaemon(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 1})
	waitForNode(ctx, t, js, "n1")
	startBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))
	startInflightStopper(ctx, t, watcher, &ing)

	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("write then sleep")}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	sid := testSandboxID("t1", "s1")
	waitToolCallStart(ctx, t, js, send.RunID, "python")
	waitSandboxExec(ctx, t, &ing, sid)

	start := time.Now()
	putControlSwitch(ctx, t, js, controls.KindTool, "python", "t1", "sandbox incident")
	elapsed := waitToolResultWithin(ctx, t, js, send.RunID, start, "tool stopped by an operator", 2*time.Second)
	t.Logf("stopped python after %s", elapsed)

	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if want := "tool stopped by an operator: sandbox incident"; !messagesContain(out.Messages, want) {
		t.Errorf("the model did not see %q: %+v", want, out.Messages)
	}
	if !messagesContain(out.Messages, "earlier") {
		t.Errorf("the next call did not see the earlier file: %+v", out.Messages)
	}
}

// TestStopToolAbortsMCPCall proves a stopped MCP tool aborts its in-flight HTTP
// request rather than sleeping out the call.
func TestStopToolAbortsMCPCall(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	agent.ResetInflightForTest()

	nc, js := testenv.NATS(t)
	watcher := controlsWatcher(ctx, t, js)
	started := make(chan struct{}, 1)
	mcpSrv := slowMCPServer(t, started)

	discovered, err := tools.Discover(ctx, tools.DiscoverConfig{URL: mcpSrv.URL, Target: "tools"})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n == 1 {
			return toolCall("mcp_slow", `{}`)
		}
		return text("done")
	})
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate tool signing key: %v", err)
	}
	kid, err := toolauth.KeyID(pub)
	if err != nil {
		t.Fatalf("tool key id: %v", err)
	}
	w := &agent.RunWorkflow{
		Issuers:       anyIssuer{},
		LLM:           llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:         "test-model",
		Models:        []string{"test-model"},
		MaxSteps:      5,
		Registry:      tools.NewRegistry(discovered...),
		MCPKeys:       testMCPKeys{},
		Pub:           events.NewPublisher(js),
		Audit:         js,
		Controls:      watcher,
		Signer:        toolauth.NewSigner(priv, kid),
		BaselineTools: []string{"slow"},
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
		runGate(),
	)
	w.Ingress = &ing
	startInflightStopper(ctx, t, watcher, &ing)

	var send agent.SendOutput
	sendInput := agent.SendInput{
		Tenant:   "t1",
		Messages: userMessages("call the slow tool"),
		User:     "u1",
		Space:    "sp1",
		Roles:    []string{"member"},
	}
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), sendInput), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatalf("the MCP tool never started: %v", ctx.Err())
	case <-time.After(30 * time.Second):
		t.Fatal("the MCP tool never started")
	}

	start := time.Now()
	putControlSwitch(ctx, t, js, controls.KindTool, "mcp_slow", "t1", "mcp incident")
	elapsed := waitToolResultWithin(ctx, t, js, send.RunID, start, "tool stopped by an operator", 2*time.Second)
	t.Logf("stopped the MCP call after %s", elapsed)

	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if want := "tool stopped by an operator: mcp incident"; !messagesContain(out.Messages, want) {
		t.Errorf("the model did not see %q: %+v", want, out.Messages)
	}
	if messagesContain(out.Messages, "finished") {
		t.Errorf("the aborted MCP call still returned its result: %+v", out.Messages)
	}
}

// TestKillRunsCancelsRunningRuns proves a tenant's runs switch ends that
// tenant's running runs promptly and never touches another tenant's run.
func TestKillRunsCancelsRunningRuns(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	agent.ResetInflightForTest()

	nc, js := testenv.NATS(t)
	watcher := controlsWatcher(ctx, t, js)

	bStarted := make(chan struct{}, 1)
	releaseB := make(chan struct{})
	var bOnce sync.Once
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		quick := false
		for _, m := range body.Messages {
			if m.Role == "user" && strings.Contains(m.Content, "quick") {
				quick = true
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		if quick {
			bOnce.Do(func() { bStarted <- struct{}{} })
			select {
			case <-releaseB:
			case <-r.Context().Done():
				return
			}
			writeSSE(w, text("done")...)
			return
		}
		writeSSE(w, toolCall("python", `{"code":"import time\ntime.sleep(300)"}`)...)
	}))
	t.Cleanup(llmSrv.Close)

	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		Image:    "base",
		MaxSteps: 5,
		Registry: tools.NewRegistry(append(tools.Builtins(), tools.SandboxTools()...)...),
		Pub:      events.NewPublisher(js),
		Audit:    js,
		Controls: watcher,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
		runGate(),
	)
	w.Ingress = &ing
	startDaemon(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 3})
	waitForNode(ctx, t, js, "n1")
	startBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))
	startInflightStopper(ctx, t, watcher, &ing)

	sends := make(map[string]agent.SendOutput, 3)
	for _, tc := range []struct {
		thread string
		tenant string
		text   string
	}{
		{testThreadKey("t1", "s1"), "t1", "sleep one"},
		{testThreadKey("t1", "s2"), "t1", "sleep two"},
		{testThreadKey("t2", "b1"), "t2", "quick finish"},
	} {
		var out agent.SendOutput
		if err := ing.Call(ctx, "Thread", tc.thread, "Send", withTenantKey(tc.thread, agent.SendInput{Tenant: tc.tenant, Messages: userMessages(tc.text)}), &out); err != nil {
			t.Fatalf("Send %s: %v", tc.thread, err)
		}
		sends[tc.thread] = out
	}

	for _, sid := range []string{testSandboxID("t1", "s1"), testSandboxID("t1", "s2")} {
		waitSandboxExec(ctx, t, &ing, sid)
	}
	select {
	case <-bStarted:
	case <-ctx.Done():
		t.Fatalf("the tenant-B run never reached the model: %v", ctx.Err())
	case <-time.After(30 * time.Second):
		t.Fatal("the tenant-B run never reached the model")
	}

	putControlSwitch(ctx, t, js, controls.KindRuns, "", "t1", "tenant freeze")
	killCtx, killCancel := context.WithTimeout(ctx, 2*time.Second)
	defer killCancel()
	for _, thread := range []string{testThreadKey("t1", "s1"), testThreadKey("t1", "s2")} {
		waitRunErrorWithin(killCtx, t, js, sends[thread].RunID, 2*time.Second)
	}

	// The tenant-B run is still waiting on the model and must not have ended.
	peekCtx, peekCancel := context.WithTimeout(ctx, 200*time.Millisecond)
	var peek agent.RunOutput
	if err := waitWorkflowOutput(peekCtx, t, &ing, sends[testThreadKey("t2", "b1")].RunID, &peek); err == nil {
		peekCancel()
		t.Fatal("the tenant-B run ended before it was released; the runs switch crossed tenants")
	}
	peekCancel()

	close(releaseB)
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, sends[testThreadKey("t2", "b1")].RunID, &out); err != nil {
		t.Fatalf("tenant-B WorkflowOutput: %v", err)
	}
	if out.Final != "done" {
		t.Errorf("tenant-B Final = %q, want done", out.Final)
	}
}

// TestPendingApprovalDeniedWhenToolStopped proves an approval already waiting
// when its tool is stopped resolves as an operator denial, and the tool never
// runs.
func TestPendingApprovalDeniedWhenToolStopped(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	agent.ResetInflightForTest()

	nc, js := testenv.NATS(t)
	watcher := controlsWatcher(ctx, t, js)

	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n == 1 {
			return toolCall("write_note", `{"title":"test"}`)
		}
		return text("done")
	})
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
		Controls: watcher,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
		runGate(),
	)
	w.Ingress = &ing
	startInflightStopper(ctx, t, watcher, &ing)

	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "a1"), "Send", withTenantKey(testThreadKey("t1", "a1"), agent.SendInput{Tenant: "t1", Messages: userMessages("write a note")}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	asked := waitApprovalRequest(ctx, t, js, send.RunID)

	putControlSwitch(ctx, t, js, controls.KindTool, "write_note", "t1", "approval incident")

	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("the stopped write_note ran %d times, want 0", got)
	}
	if !messagesContain(out.Messages, "stopped by an operator") {
		t.Errorf("the model was not told an operator stopped the tool: %+v", out.Messages)
	}
	evs := replayEvents(ctx, t, js, send.RunID)
	if !hasResolved(evs, asked.ApprovalID, false, "stopped by an operator") {
		t.Errorf("events lack a denied approval.resolved for %s with the operator reason", asked.ApprovalID)
	}
}
