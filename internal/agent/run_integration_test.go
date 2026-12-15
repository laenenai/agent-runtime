package agent_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/sandbox/bridge"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// fakeLiteLLM answers the first completion with a python tool call, the second
// with an unknown tool call and the third with the text "42". The first
// response waits for release, so a test can observe a run that is still active.
func fakeLiteLLM(t *testing.T, release <-chan struct{}) *httptest.Server {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		n := calls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		switch n {
		case 1:
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			writeSSE(w,
				`{"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"python","arguments":"{\"code\":\"print(6*7)\"}"}}]}}]}`,
				`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
				`{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5}}`,
			)
		case 2:
			writeSSE(w,
				`{"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_2","type":"function","function":{"name":"no_such_tool","arguments":"{}"}}]}}]}`,
				`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
				`{"choices":[],"usage":{"prompt_tokens":20,"completion_tokens":5}}`,
			)
		default:
			writeSSE(w,
				`{"choices":[{"index":0,"delta":{"role":"assistant","content":"42"}}]}`,
				`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
				`{"choices":[],"usage":{"prompt_tokens":30,"completion_tokens":1}}`,
			)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeSSE(w http.ResponseWriter, chunks ...string) {
	var b strings.Builder
	for _, chunk := range chunks {
		b.WriteString("data: ")
		b.WriteString(chunk)
		b.WriteString("\n\n")
	}
	b.WriteString("data: [DONE]\n\n")
	_, _ = w.Write([]byte(b.String()))
}

// TestRunEndToEnd runs the whole agent path against a real Restate server: the
// Session object schedules the Run workflow, the workflow talks to a fake
// LiteLLM, runs python in the local sandbox backend, and streams events.
func TestRunEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	release := make(chan struct{})
	llmSrv := fakeLiteLLM(t, release)

	nc, js := testenv.NATS(t)

	w := &agent.RunWorkflow{
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Image:    "base",
		MaxSteps: 5,
		Registry: tools.NewRegistry(append(tools.Builtins(), tools.SandboxTools()...)...),
		Pub:      events.NewPublisher(js),
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.SessionObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js}),
	)
	startDaemon(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 2})
	startBridge(ctx, t, js, nc, ingress{&ing}, events.NewPublisher(js))

	var first agent.SendOutput
	if err := ing.Call(ctx, "Session", "t1/s1", "Send", agent.SendInput{Message: "what is 6*7?"}, &first); err != nil {
		t.Fatalf("first Send: %v", err)
	}
	if first.RunID == "" {
		t.Fatal("first Send returned an empty run ID")
	}

	// The first completion is held open, so the run is certainly still active.
	var second agent.SendOutput
	err := ing.Call(ctx, "Session", "t1/s1", "Send", agent.SendInput{Message: "again"}, &second)
	if err == nil {
		t.Fatal("second Send while a run is active succeeded, want a 409")
	}
	if !strings.Contains(err.Error(), "run in progress") {
		t.Fatalf("second Send error = %v, want it to mention \"run in progress\"", err)
	}

	close(release)

	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, first.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	if out.Final != "42" {
		t.Errorf("Final = %q, want 42", out.Final)
	}
	if out.StopReason != "final" {
		t.Errorf("StopReason = %q, want final", out.StopReason)
	}
	if len(out.Messages) != 5 {
		t.Fatalf("Messages = %d, want assistant, tool, assistant, tool, assistant: %+v", len(out.Messages), out.Messages)
	}
	if out.Messages[1].Role != "tool" || !strings.Contains(out.Messages[1].Content, "42") {
		t.Errorf("python result = %+v, want the output containing 42", out.Messages[1])
	}
	if out.Messages[3].Role != "tool" || out.Messages[3].Content != "ERROR: unknown tool: no_such_tool" {
		t.Errorf("unknown-tool result = %+v, want the error result", out.Messages[3])
	}

	// Every event the run published is in RUN_EVENTS and can be replayed. The
	// unknown tool still has to be visible to a viewer: a start event naming
	// what the model tried and an error result.
	evCh, err := events.Replay(ctx, js, first.RunID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	seen := map[events.Type]bool{}
	var (
		toolStarts  []string
		toolResults []string
	)
	for e := range evCh {
		seen[e.Type] = true
		switch e.Type {
		case events.ToolCallStart:
			toolStarts = append(toolStarts, string(e.Payload))
		case events.ToolCallResult:
			toolResults = append(toolResults, string(e.Payload))
		}
		if e.Terminal() {
			break
		}
	}
	for _, want := range []events.Type{events.RunStarted, events.ToolCallStart, events.ToolCallResult, events.RunFinished} {
		if !seen[want] {
			t.Errorf("replayed events are missing %s: %v", want, seen)
		}
	}
	if !anyContains(toolStarts, `"name":"no_such_tool"`) {
		t.Errorf("TOOL_CALL_START payloads = %v, want one naming no_such_tool", toolStarts)
	}
	if !anyContains(toolResults, "42") {
		t.Errorf("TOOL_CALL_RESULT payloads = %v, want one containing 42", toolResults)
	}
	unknown := resultPayload(toolResults, "no_such_tool")
	if !strings.Contains(unknown, `"is_error":true`) || !strings.Contains(unknown, "unknown tool: no_such_tool") {
		t.Errorf("unknown-tool TOOL_CALL_RESULT = %q, want is_error and the refusal", unknown)
	}
}

// anyContains reports whether any payload contains want.
func anyContains(payloads []string, want string) bool {
	for _, p := range payloads {
		if strings.Contains(p, want) {
			return true
		}
	}
	return false
}

// resultPayload returns the first tool-result payload containing want.
func resultPayload(payloads []string, want string) string {
	for _, p := range payloads {
		if strings.Contains(p, want) {
			return p
		}
	}
	return ""
}

// TestRunEndsWhenModelKeepsFailing proves a model outage ends the run instead
// of being retried forever: the retry budget turns into RUN_ERROR, and the
// Session is unlocked so the user can try again.
func TestRunEndsWhenModelKeepsFailing(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	restore := agent.SetModelMaxAttemptsForTest(2)
	t.Cleanup(restore)

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "model down", http.StatusInternalServerError)
	}))
	t.Cleanup(llmSrv.Close)

	nc, js := testenv.NATS(t)
	w := &agent.RunWorkflow{
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Image:    "base",
		MaxSteps: 5,
		Registry: tools.NewRegistry(append(tools.Builtins(), tools.SandboxTools()...)...),
		Pub:      events.NewPublisher(js),
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.SessionObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js}),
	)
	startDaemon(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 2})
	startBridge(ctx, t, js, nc, ingress{&ing}, events.NewPublisher(js))

	var first agent.SendOutput
	if err := ing.Call(ctx, "Session", "t1/s1", "Send", agent.SendInput{Message: "hello"}, &first); err != nil {
		t.Fatalf("first Send: %v", err)
	}

	// Without a retry bound this run would never finish and this wait would
	// time out.
	waitCtx, waitCancel := context.WithTimeout(ctx, 20*time.Second)
	defer waitCancel()
	var out agent.RunOutput
	if err := waitWorkflowOutput(waitCtx, t, &ing, first.RunID, &out); err == nil {
		t.Fatal("WorkflowOutput succeeded, want the run to fail after the retry budget")
	} else {
		t.Logf("run ended with: %v", err)
	}

	// The replayed event stream ends with RUN_ERROR, not with a model step
	// that is still being retried.
	evCtx, evCancel := context.WithTimeout(ctx, 10*time.Second)
	defer evCancel()
	evCh, err := events.Replay(evCtx, js, first.RunID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	var last events.Type
	for e := range evCh {
		last = e.Type
	}
	if last != events.RunError {
		t.Fatalf("last replayed event = %q, want %s", last, events.RunError)
	}

	// The failed run cleared active_run, so the same session accepts a new
	// message.
	var second agent.SendOutput
	if err := ing.Call(ctx, "Session", "t1/s1", "Send", agent.SendInput{Message: "try again"}, &second); err != nil {
		t.Fatalf("Send after a failed run: %v", err)
	}
	if second.RunID == "" || second.RunID == first.RunID {
		t.Errorf("second run ID = %q, want a new run", second.RunID)
	}
}

// waitWorkflowOutput polls the workflow's output. Restate's output endpoint is
// a peek: it answers 470 until the invocation has completed, and the plan's
// one-shot ing.WorkflowOutput therefore has to be retried while the run ends.
func waitWorkflowOutput(ctx context.Context, t *testing.T, ing *restatex.Ingress, runID string, out *agent.RunOutput) error {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for {
		err := ing.WorkflowOutput(ctx, "Run", runID, out)
		if err == nil {
			return nil
		}
		var httpErr *restatex.HTTPError
		if !errors.As(err, &httpErr) {
			return err
		}
		notReady := httpErr.Status == 470 ||
			(httpErr.Status == http.StatusNotFound && strings.Contains(httpErr.Body, "invocation not found"))
		if !notReady {
			return err
		}
		if time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// ingress adapts the Restate ingress client to the two calls the bridge makes.
type ingress struct{ ing *restatex.Ingress }

func (i ingress) GetAssignment(ctx context.Context, sid string) (session.Assignment, error) {
	var a session.Assignment
	err := i.ing.Call(ctx, "SandboxSession", sid, "GetAssignment", nil, &a)
	return a, err
}

func (i ingress) ResolveAwakeable(ctx context.Context, id string, payload any) error {
	return i.ing.ResolveAwakeable(ctx, id, payload)
}

func startDaemon(ctx context.Context, t *testing.T, nc *nats.Conn, js jetstream.JetStream, cfg node.Config) {
	t.Helper()
	d := node.New(cfg, nc, js, node.NewLocalManager(t.TempDir()))
	dctx, dcancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- d.Run(dctx) }()
	t.Cleanup(func() {
		dcancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("sandboxd stopped: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("sandboxd did not stop")
		}
	})
}

func startBridge(ctx context.Context, t *testing.T, js jetstream.JetStream, nc *nats.Conn, ing bridge.Ingress, pub events.Publisher) {
	t.Helper()
	b := bridge.New(js, nc, ing, pub)
	bctx, bcancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- b.Run(bctx) }()
	t.Cleanup(func() {
		bcancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("bridge stopped: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("bridge did not stop")
		}
	})
}
