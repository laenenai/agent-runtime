package agent_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/keyring"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/outputgrant"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/s3post"
	"github.com/laenenai/agent-runtime/internal/sandbox/bridge"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	sandboxproto "github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/tenancy"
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

// userMessages is the caller-held conversation for one user turn.
func userMessages(text string) []llm.Message {
	return []llm.Message{{Role: "user", Content: text}}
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
// Thread object schedules the Run workflow, the workflow talks to a fake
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
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Image:    "base",
		MaxSteps: 5,
		Registry: tools.NewRegistry(append(tools.Builtins(), tools.SandboxTools()...)...),
		Pub:      events.NewPublisher(js),
		Audit:    js,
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

	var first agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("what is 6*7?")}), &first); err != nil {
		t.Fatalf("first Send: %v", err)
	}
	if first.RunID == "" {
		t.Fatal("first Send returned an empty run ID")
	}

	// The first completion is held open, so the run is certainly still active.
	var second agent.SendOutput
	err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("again")}), &second)
	if err == nil {
		t.Fatal("second Send while a run is active succeeded, want a 409")
	}
	if !strings.Contains(testenv.ErrDetail(err), "run in progress") {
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

// TestRunReturnsNewMessages proves RUN_FINISHED carries what the caller must
// append to its own conversation: the assistant tool call, the tool result and
// the final assistant message, in order.
func TestRunReturnsNewMessages(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n == 1 {
			return toolCall("no_such_tool", `{}`)
		}
		return text("42")
	})
	nc, js := testenv.NATS(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		MaxSteps: 5,
		Registry: tools.NewRegistry(),
		Pub:      events.NewPublisher(js),
		Audit:    js,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)

	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send",
		withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("run a tool")}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}

	payload := waitRunFinishedPayload(ctx, t, js, send.RunID)
	var final struct {
		NewMessages []struct {
			ID         string `json:"id"`
			Role       string `json:"role"`
			Content    string `json:"content"`
			ToolCallID string `json:"toolCallId"`
			ToolCalls  []struct {
				ID        string `json:"id"`
				Name      string `json:"name"`
				Arguments string `json:"arguments"`
			} `json:"toolCalls"`
		} `json:"new_messages"`
	}
	if err := json.Unmarshal([]byte(payload), &final); err != nil {
		t.Fatalf("decode RUN_FINISHED %q: %v", payload, err)
	}
	if len(final.NewMessages) != 3 {
		t.Fatalf("new_messages = %d, want assistant call, tool result and final assistant: %s",
			len(final.NewMessages), payload)
	}
	call, result, answer := final.NewMessages[0], final.NewMessages[1], final.NewMessages[2]
	if call.Role != "assistant" || len(call.ToolCalls) != 1 || call.ToolCalls[0].Name != "no_such_tool" {
		t.Fatalf("first new message = %+v, want the assistant tool call", call)
	}
	if call.ID == "" || call.ToolCalls[0].ID == "" {
		t.Errorf("assistant message or tool call has no id: %+v", call)
	}
	if result.Role != "tool" || result.ToolCallID != call.ToolCalls[0].ID {
		t.Errorf("second new message = %+v, want the tool result answering %q", result, call.ToolCalls[0].ID)
	}
	if !strings.Contains(result.Content, "unknown tool") {
		t.Errorf("tool result = %q, want the unknown-tool refusal", result.Content)
	}
	if answer.Role != "assistant" || answer.Content != "42" {
		t.Errorf("third new message = %+v, want the final assistant answer 42", answer)
	}
	for i, m := range final.NewMessages {
		if m.ID == "" {
			t.Errorf("new_messages[%d] has no id", i)
		}
	}
}

// waitRunFinishedPayload replays a run until RUN_FINISHED and returns its
// payload.
func waitRunFinishedPayload(ctx context.Context, t *testing.T, js jetstream.JetStream, runID string) string {
	t.Helper()
	ch, err := events.Replay(ctx, js, runID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	for e := range ch {
		if e.Type == events.RunFinished {
			return string(e.Payload)
		}
	}
	t.Fatal("the run published no RUN_FINISHED")
	return ""
}

// TestThreadKeepsNoTranscript proves the Thread object's state is coordination
// only: after a run, no key named history or transcript exists, and no key
// outside the known coordination set does either.
func TestThreadKeepsNoTranscript(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(int32) []string { return text("ok") })
	nc, js := testenv.NATS(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		MaxSteps: 5,
		Registry: tools.NewRegistry(),
		Pub:      events.NewPublisher(js),
		Audit:    js,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)

	const secret = "the user message the thread must not keep"
	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send",
		withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages(secret)}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}

	var keys []string
	if err := testenv.RelayCall(ctx, &ing, testenv.RelayObject, "Thread", testThreadKey("t1", "s1"), "StateKeys", nil, &keys); err != nil {
		t.Fatalf("StateKeys: %v", err)
	}
	if len(keys) == 0 {
		t.Fatal("the Thread state is empty, so the test proves nothing")
	}
	allowed := []string{"active_run", "settings", "last_used"}
	for _, key := range keys {
		if !slices.Contains(allowed, key) {
			t.Errorf("Thread state key %q is not coordination state; it may hold message text", key)
		}
	}
}

// TestThreadStateExpires proves a thread's coordination state is cleared after
// it has been idle for the TTL.
func TestThreadStateExpires(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	// Not parallel: overrides the process-global thread state TTL. The explicit
	// TTL is short but long enough that a loaded machine cannot expire the
	// state before the test observes last_used; waitBound only bounds the hang.
	restore := agent.SetThreadStateTTLForTest(10 * time.Second)
	t.Cleanup(restore)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(int32) []string { return text("ok") })
	nc, js := testenv.NATS(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		MaxSteps: 5,
		Registry: tools.NewRegistry(),
		Pub:      events.NewPublisher(js),
		Audit:    js,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)

	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t2", "s2"), "Send",
		withTenantKey(testThreadKey("t2", "s2"), agent.SendInput{Tenant: "t2", Messages: userMessages("hello")}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	// Check the precondition right after Send, before waiting for the run to
	// finish: under load the run can outlast the TTL, and then the state is
	// already gone by the time the output is ready.
	var keys []string
	if err := testenv.RelayCall(ctx, &ing, testenv.RelayObject, "Thread", testThreadKey("t2", "s2"), "StateKeys", nil, &keys); err != nil {
		t.Fatalf("StateKeys before expiry: %v", err)
	}
	if !slices.Contains(keys, "last_used") {
		t.Fatalf("state keys = %v, want last_used before expiry", keys)
	}

	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}

	deadline := time.Now().Add(waitBound)
	for {
		keys = nil
		if err := testenv.RelayCall(ctx, &ing, testenv.RelayObject, "Thread", testThreadKey("t2", "s2"), "StateKeys", nil, &keys); err != nil {
			t.Fatalf("StateKeys: %v", err)
		}
		if len(keys) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("state keys = %v after the TTL, want none", keys)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for the state to expire: %v", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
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

// recordingLiteLLM answers every completion with the text "ok" and records the
// model each request named.
func recordingLiteLLM(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var (
		mu     sync.Mutex
		models []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Model string `json:"model"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		models = append(models, body.Model)
		mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w,
			`{"choices":[{"index":0,"delta":{"role":"assistant","content":"ok"}}]}`,
			`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
		)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), models...)
	}
}

// TestRunUsesRequestedModel proves the model named on the message is the one
// sent to the gateway, not the workflow's default.
func TestRunUsesRequestedModel(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	llmSrv, requested := recordingLiteLLM(t)
	nc, js := testenv.NATS(t)

	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model", "glm"},
		Image:    "base",
		MaxSteps: 5,
		Registry: tools.NewRegistry(append(tools.Builtins(), tools.SandboxTools()...)...),
		Pub:      events.NewPublisher(js),
		Audit:    js,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)

	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send",
		withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("hello"), Model: "glm"}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}

	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	got := requested()
	if len(got) == 0 {
		t.Fatal("the model gateway received no completion request")
	}
	if got[0] != "glm" {
		t.Errorf("model = %q, want %q", got[0], "glm")
	}
}

// scriptedLiteLLM answers the nth completion with the chunks response returns.
// A test builds a run's tool calls and final text as an explicit script.
func scriptedLiteLLM(t *testing.T, response func(n int32) []string) *httptest.Server {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, response(calls.Add(1))...)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// toolCall returns the SSE chunks for one tool call.
func toolCall(name, arguments string) []string {
	return []string{
		`{"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"` + name + `","arguments":` + strconv.Quote(arguments) + `}}]}}]}`,
		`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
	}
}

// text returns the SSE chunks for a plain final answer.
func text(content string) []string {
	return []string{
		`{"choices":[{"index":0,"delta":{"role":"assistant","content":` + strconv.Quote(content) + `}}]}`,
		`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
	}
}

// bashTool is toolCall for the bash tool with one script.
func bashTool(script string) []string {
	return toolCall("bash", `{"code":`+strconv.Quote(script)+`}`)
}

// TestCancelKeepsSandbox proves /cancel ends a run inside a long exec promptly
// but keeps the thread's sandbox and its files: the next run reads the file an
// earlier run wrote.
func TestCancelKeepsSandbox(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		switch n {
		case 1:
			return bashTool("echo kept > kept.txt")
		case 2:
			return text("wrote it")
		case 3:
			return bashTool("sleep 300")
		case 4:
			return bashTool("cat kept.txt")
		default:
			return text("read it")
		}
	})
	nc, js := testenv.NATS(t)
	t.Cleanup(func() { _ = nc.Flush() })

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
	sid := testSandboxID("t1", "s1")

	// Run 1 writes a file and finishes; the sandbox stays for the thread.
	var first agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("write")}), &first); err != nil {
		t.Fatalf("first Send: %v", err)
	}
	var firstOut agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, first.RunID, &firstOut); err != nil {
		t.Fatalf("first WorkflowOutput: %v", err)
	}

	// Run 2 sleeps in a sandbox exec and is cancelled.
	var second agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("sleep")}), &second); err != nil {
		t.Fatalf("second Send: %v", err)
	}
	waitSandboxExec(ctx, t, &ing, sid)
	start := time.Now()
	if err := ing.Call(ctx, "Run", second.RunID, "Cancel", agent.RunCancelInput{TenantKey: testTenantKey("t1")}, nil); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	wctx, wcancel := context.WithTimeout(ctx, 10*time.Second)
	defer wcancel()
	var out agent.RunOutput
	if err := waitWorkflowOutput(wctx, t, &ing, second.RunID, &out); err == nil {
		t.Fatal("WorkflowOutput succeeded, want the cancelled run to fail")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("run took %s to end after Cancel, want <= 10s", elapsed)
	}

	evCh, err := events.Replay(ctx, js, second.RunID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	var last events.Event
	for e := range evCh {
		last = e
	}
	if last.Type != events.RunError {
		t.Fatalf("last event = %q, want %s", last.Type, events.RunError)
	}
	if want := `{"message":"cancelled by user"}`; string(last.Payload) != want {
		t.Errorf("RUN_ERROR payload = %s, want %s", last.Payload, want)
	}

	// Run 3 sees the file run 1 wrote: the sandbox was not destroyed.
	var third agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("read")}), &third); err != nil {
		t.Fatalf("third Send: %v", err)
	}
	var thirdOut agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, third.RunID, &thirdOut); err != nil {
		t.Fatalf("third WorkflowOutput: %v", err)
	}
	if !messagesContain(thirdOut.Messages, "kept") {
		t.Errorf("run after cancel did not see kept.txt: %+v", thirdOut.Messages)
	}
}

// TestSandboxPersistsAcrossRuns proves one sandbox serves both runs of a
// thread: Python variables and workspace files survive, and Docker holds
// exactly one container for the thread.
func TestSandboxPersistsAcrossRuns(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate and the sandbox container")
	}
	vms, dockerNode := requireDockerSandbox(t)
	sid := testSandboxID("t1", "s1")
	// Registered before the daemon and the bridge: t.Cleanup is LIFO, so the
	// sandboxd that owns the container stops it first and this cleanup then
	// removes only what is left. It is scoped to dockerNode, so a concurrent
	// run of the same suite cannot lose its sandbox to it.
	removeSandboxAt(t, sid, dockerNode)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		switch n {
		case 1:
			return toolCall("python", `{"code":"x = 41"}`)
		case 2:
			return bashTool("mkdir -p out && echo hello > out/a.txt")
		case 3:
			return text("first done")
		case 4:
			return toolCall("python", `{"code":"print(x+1)"}`)
		case 5:
			return bashTool("cat out/a.txt")
		default:
			return text("second done")
		}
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
		Pub:      events.NewPublisher(js),
		Audit:    js,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)
	startDaemonWith(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 1}, vms)
	waitForNode(ctx, t, js, "n1")
	startBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))

	var first agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("first")}), &first); err != nil {
		t.Fatalf("first Send: %v", err)
	}
	var firstOut agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, first.RunID, &firstOut); err != nil {
		t.Fatalf("first WorkflowOutput: %v", err)
	}

	var second agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("second")}), &second); err != nil {
		t.Fatalf("second Send: %v", err)
	}
	var secondOut agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, second.RunID, &secondOut); err != nil {
		t.Fatalf("second WorkflowOutput: %v", err)
	}
	if !messagesContain(secondOut.Messages, "42") {
		t.Errorf("second run lost the Python variable: %+v", secondOut.Messages)
	}
	if !messagesContain(secondOut.Messages, "hello") {
		t.Errorf("second run lost the workspace file: %+v", secondOut.Messages)
	}
	if got := countSandboxes(t, sid, dockerNode); got != 1 {
		t.Errorf("sandbox containers for %s = %d, want exactly 1", sid, got)
	}
}

// TestSandboxCleanupOnlyRemovesOwnNode proves the cleanup a sandbox test runs at
// the end cannot remove another node's live sandbox. Every test in this package
// uses the same tenant and thread, so two runs on one Docker host share the
// sandbox id and a session-only selector would remove both: the other run's
// next command then fails with `Post "http://envd/exec": EOF`, the intermittent
// gate failure this guards. Only the node label keeps the two apart.
func TestSandboxCleanupOnlyRemovesOwnNode(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for the sandbox container")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	vmsA, nodeA := requireDockerSandbox(t)
	vmsB, nodeB := requireDockerSandbox(t)
	sid := testSandboxID("t1", "s1")
	spec := node.VMSpec{SessionID: sid, Tenant: "t1", Image: "base", VCPU: 1, MemMiB: 256}

	// A malformed id must be refused before it reaches a docker argument.
	if err := removeSandboxesAt(ctx, "../escape", nodeA); err == nil {
		t.Error("cleanup accepted an invalid session id")
	}

	vmA, err := vmsA.Start(ctx, spec)
	if err != nil {
		t.Fatalf("start sandbox on %s: %v", nodeA, err)
	}
	t.Cleanup(func() { _ = vmA.Destroy(context.Background()) })
	vmB, err := vmsB.Start(ctx, spec)
	if err != nil {
		t.Fatalf("start sandbox on %s: %v", nodeB, err)
	}
	t.Cleanup(func() { _ = vmB.Destroy(context.Background()) })

	// One sandbox id, two live nodes: the state a concurrent test run creates.
	for _, n := range []string{nodeA, nodeB} {
		// #nosec G204 -- node IDs are generated by this test package.
		if err := exec.CommandContext(ctx, "docker", "inspect", node.DockerContainerName(n, sid)).Run(); err != nil {
			t.Fatalf("container on %s missing before cleanup: %v", n, err)
		}
	}

	if err := removeSandboxesAt(ctx, sid, nodeA); err != nil {
		t.Fatalf("remove %s's sandbox: %v", nodeA, err)
	}
	// #nosec G204 -- node IDs are generated by this test package.
	if err := exec.CommandContext(ctx, "docker", "inspect", node.DockerContainerName(nodeA, sid)).Run(); err == nil {
		t.Errorf("cleanup left its own container on %s", nodeA)
	}
	// #nosec G204 -- node IDs are generated by this test package.
	if err := exec.CommandContext(ctx, "docker", "inspect", node.DockerContainerName(nodeB, sid)).Run(); err != nil {
		t.Errorf("cleanup removed node %s's live sandbox: %v", nodeB, err)
	}
}

// TestIdleExpiryArchivesAndRestores proves the idle timer archives the
// workspace and destroys the sandbox, and that the next run restores the files
// with a visible notice.
func TestIdleExpiryArchivesAndRestores(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}

	// Not parallel: overrides the process-global sandbox lifecycle defaults.
	// The 10 s idle window leaves headroom for a loaded machine while still
	// being far shorter than the production default, and waitForArchive
	// below bounds only a hang.
	oldIdle, oldMax := session.Lifecycle()
	session.SetLifecycle(10*time.Second, time.Hour)
	t.Cleanup(func() { session.SetLifecycle(oldIdle, oldMax) })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		switch n {
		case 1:
			return bashTool("echo kept > out.txt")
		case 2:
			return text("first done")
		case 3:
			return bashTool("cat out.txt")
		default:
			return text("second done")
		}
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
		Pub:      events.NewPublisher(js),
		Audit:    js,
	}
	keys := testenv.Keys(t)
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: keys}),
		sandboxGate(),
	)
	base := t.TempDir()
	startDaemonWith(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 1}, node.NewLocalManager(base))
	waitForNode(ctx, t, js, "n1")
	startBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))
	sid := testSandboxID("t1", "s1")

	var first agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("write")}), &first); err != nil {
		t.Fatalf("first Send: %v", err)
	}
	var firstOut agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, first.RunID, &firstOut); err != nil {
		t.Fatalf("first WorkflowOutput: %v", err)
	}

	waitForArchiveAndNoWorkspace(ctx, t, js, keys, testTenantKey("t1"), "s1", base, sid)

	var second agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("read")}), &second); err != nil {
		t.Fatalf("second Send: %v", err)
	}
	var secondOut agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, second.RunID, &secondOut); err != nil {
		t.Fatalf("second WorkflowOutput: %v", err)
	}
	tool := firstToolContent(secondOut.Messages)
	if !strings.HasPrefix(tool, "[sandbox restored: files kept, Python variables reset]\n") {
		t.Errorf("first tool result = %q, want the restore prefix", tool)
	}
	if !strings.Contains(tool, "kept") {
		t.Errorf("first tool result = %q, want the restored file's content", tool)
	}
}

// TestRunFinishedListsUnexported proves RUN_FINISHED names the files a run
// changed but did not export, and omits the ones it did export.
func TestRunFinishedListsUnexported(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		switch n {
		case 1:
			return bashTool("echo pdf > a.pdf; echo ok > b.txt")
		case 2:
			return toolCall("export_artifact", `{"path":"b.txt"}`)
		default:
			return text("done")
		}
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
		Pub:      events.NewPublisher(js),
		Audit:    js,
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

	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("export")}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}

	evCh, err := events.Replay(ctx, js, send.RunID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	var payload string
	for e := range evCh {
		if e.Type == events.RunFinished {
			payload = string(e.Payload)
		}
	}
	var final struct {
		Unexported []string `json:"unexported"`
	}
	if err := json.Unmarshal([]byte(payload), &final); err != nil {
		t.Fatalf("decode RUN_FINISHED %q: %v", payload, err)
	}
	if !slices.Contains(final.Unexported, "a.pdf") {
		t.Errorf("unexported = %v, want a.pdf", final.Unexported)
	}
	if slices.Contains(final.Unexported, "b.txt") {
		t.Errorf("unexported = %v, want the exported b.txt omitted", final.Unexported)
	}
}

// TestUnexportedIgnoresHiddenPaths proves tool caches and profile directories
// (fontconfig, dconf, LibreOffice, skills) are never named as work the agent
// left behind, because they are not the user's files.
func TestUnexportedIgnoresHiddenPaths(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		switch n {
		case 1:
			return bashTool("mkdir -p out .cache/x .lo-profile; " +
				"echo pdf > out/report.pdf; echo cache > .cache/x/y; echo profile > .lo-profile/z")
		default:
			return text("done")
		}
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
		Pub:      events.NewPublisher(js),
		Audit:    js,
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

	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("work")}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}

	evCh, err := events.Replay(ctx, js, send.RunID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	var payload string
	for e := range evCh {
		if e.Type == events.RunFinished {
			payload = string(e.Payload)
		}
	}
	var final struct {
		Unexported []string `json:"unexported"`
	}
	if err := json.Unmarshal([]byte(payload), &final); err != nil {
		t.Fatalf("decode RUN_FINISHED %q: %v", payload, err)
	}
	if want := []string{"out/report.pdf"}; !slices.Equal(final.Unexported, want) {
		t.Errorf("unexported = %v, want %v", final.Unexported, want)
	}
}

// TestRunUploadsExportWithGrant proves the runtime core delivers what
// export_artifact put in temporary storage: the object lands in the app's
// bucket under the resolved key, its bytes match, and RUN_FINISHED and the
// artifact.exported event name it with the plaintext hash.
func TestRunUploadsExportWithGrant(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate and SeaweedFS")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	sw := testenv.StartSeaweedFS(t)
	policy, err := s3post.Sign(s3post.Config{
		Endpoint:  sw.S3URL,
		Bucket:    sw.Bucket,
		AccessKey: sw.AccessKey,
		SecretKey: sw.SecretKey,
	}, "dev/s1/${filename}", 1<<20, 5*time.Minute, time.Now())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	grant := outputgrant.Grant{
		URL:      policy.URL,
		Fields:   policy.Fields,
		MaxBytes: 1 << 20,
		Expires:  policy.Expires,
	}

	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		switch n {
		case 1:
			return bashTool("printf 'report\\n' > out.txt")
		case 2:
			return toolCall("export_artifact", `{"path":"out.txt"}`)
		default:
			return text("exported")
		}
	})
	nc, js := testenv.NATS(t)
	keys := testenv.Keys(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		Image:    "base",
		MaxSteps: 5,
		Registry: tools.NewRegistry(append(tools.Builtins(), tools.SandboxTools()...)...),
		Outputs: outputgrant.NewUploader(outputgrant.Config{
			// The uploader's encryption path has its own test; this test is
			// about the core wiring, so the tenant accepts plaintext.
			PlaintextTenants: []string{"t1"},
			AllowedHosts:     []string{strings.TrimPrefix(sw.S3URL, "http://")},
			AllowPrivate:     true,
		}),
		Pub:   events.NewPublisher(js),
		Audit: js,
		JS:    js,
		Keys:  keys,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: keys}),
		sandboxGate(),
	)
	startDaemon(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 1})
	waitForNode(ctx, t, js, "n1")
	startBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))

	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{
		Tenant:      "t1",
		Messages:    userMessages("export a report"),
		OutputGrant: &grant,
	}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}

	evCh, err := events.Replay(ctx, js, send.RunID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	var (
		payload     string
		announced   []outputgrant.Artifact
		announcedAt string
	)
	for e := range evCh {
		switch e.Type {
		case events.RunFinished:
			payload = string(e.Payload)
		case events.Custom:
			var custom struct {
				Name      string                 `json:"name"`
				Artifacts []outputgrant.Artifact `json:"artifacts"`
			}
			if json.Unmarshal(e.Payload, &custom) == nil && custom.Name == "artifact.exported" {
				announced = custom.Artifacts
				announcedAt = string(e.Payload)
			}
		}
	}
	// The grant is a bearer credential: neither event may carry its URL or a
	// signed field.
	for _, secret := range []string{grant.URL, grant.Fields["policy"], grant.Fields["x-amz-signature"]} {
		if secret == "" {
			continue
		}
		if strings.Contains(payload, secret) || strings.Contains(announcedAt, secret) {
			t.Error("a run event carries the output grant")
		}
	}
	var final struct {
		Artifacts []outputgrant.Artifact `json:"artifacts"`
	}
	if err := json.Unmarshal([]byte(payload), &final); err != nil {
		t.Fatalf("decode RUN_FINISHED %q: %v", payload, err)
	}
	if len(final.Artifacts) != 1 {
		t.Fatalf("RUN_FINISHED artifacts = %+v, want one", final.Artifacts)
	}
	artifact := final.Artifacts[0]
	if artifact.Key != "dev/s1/out.txt" {
		t.Errorf("key = %q, want dev/s1/out.txt", artifact.Key)
	}
	if artifact.Name != "out.txt" || artifact.Size != int64(len("report\n")) {
		t.Errorf("artifact = %+v, want out.txt of 7 bytes", artifact)
	}
	wantSum := sha256.Sum256([]byte("report\n"))
	if artifact.Sha256 != hex.EncodeToString(wantSum[:]) {
		t.Errorf("sha256 = %q, want the plaintext's", artifact.Sha256)
	}
	if len(announced) != 1 || announced[0].Key != artifact.Key {
		t.Errorf("artifact.exported = %+v, want the same artifact", announced)
	}
	if got := sw.Object(t, artifact.Key); string(got) != "report\n" {
		t.Errorf("stored object = %q, want %q", got, "report\n")
	}
}

// TestStagedInputNotListedUnexported proves a caller's uploaded input is not
// reported as work the agent left behind. Staging writes the file after the run
// started, so without excluding RunInput.Files it would look modified.
func TestStagedInputNotListedUnexported(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n == 1 {
			return bashTool("cat s.csv")
		}
		return text("read it")
	})
	nc, js := testenv.NATS(t)
	keys := testenv.Keys(t)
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
		Keys:     keys,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: keys}),
		sandboxGate(),
	)
	startDaemon(ctx, t, nc, js, node.Config{NodeID: "n1", Capacity: 1})
	waitForNode(ctx, t, js, "n1")
	startBridge(ctx, t, js, nc, bridgeIngress(&ing), events.NewPublisher(js))

	store, err := natsx.WorkspaceBucket(ctx, js, testTenantKey("t1"), keys)
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	const uploadKey = "uploads/s1/upload1/s.csv"
	if _, err := store.Put(ctx, testTenantKey("t1"), "s1", uploadKey, bytes.NewReader([]byte("a,b\n1,2\n"))); err != nil {
		t.Fatalf("stage input: %v", err)
	}

	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{
		Tenant:   "t1",
		Messages: userMessages("read the csv"),
		Files:    []sandboxproto.StageFile{{ObjectKey: uploadKey, Path: "s.csv"}},
	}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}

	evCh, err := events.Replay(ctx, js, send.RunID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	var payload string
	for e := range evCh {
		if e.Type == events.RunFinished {
			payload = string(e.Payload)
		}
	}
	var final struct {
		Unexported []string `json:"unexported"`
	}
	if err := json.Unmarshal([]byte(payload), &final); err != nil {
		t.Fatalf("decode RUN_FINISHED %q: %v", payload, err)
	}
	if len(final.Unexported) != 0 {
		t.Fatalf("unexported = %v, want none: the input was staged, not created by the agent", final.Unexported)
	}
}

// waitBound is the upper bound on a condition poll. It only bounds a hang;
// the expected path returns as soon as the condition holds.
const waitBound = 60 * time.Second

// waitForNode waits until a node's heartbeat is in sandbox_nodes, so a Send
// cannot race the daemon's first claim and wait out the production claim
// timeout.
func waitForNode(ctx context.Context, t *testing.T, js jetstream.JetStream, nodeID string) {
	t.Helper()
	kv, err := js.KeyValue(ctx, natsx.KVSandboxNodes)
	if err != nil {
		t.Fatalf("sandbox_nodes: %v", err)
	}
	deadline := time.Now().Add(waitBound)
	for {
		if _, err := kv.Get(ctx, nodeID); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("node %s never published a heartbeat", nodeID)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for node %s: %v", nodeID, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// waitForArchiveAndNoWorkspace waits until the thread's archive exists and the
// sandbox's local workspace directory is gone.
func waitForArchiveAndNoWorkspace(ctx context.Context, t *testing.T, js jetstream.JetStream, keys keyring.KeyManager, tenantKey tenancy.Key, thread, base, sid string) {
	t.Helper()
	store, err := natsx.WorkspaceBucket(ctx, js, tenantKey, keys)
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	deadline := time.Now().Add(waitBound)
	for {
		_, aerr := store.Stat(ctx, tenantKey, thread, "threads/"+thread+"/workspace.tar.gz")
		_, serr := os.Stat(filepath.Join(base, sid))
		if aerr == nil && os.IsNotExist(serr) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("archive err = %v, workspace stat err = %v; want archive present and sandbox gone", aerr, serr)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for expiry: %v", ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// countSandboxes counts the Docker containers labelled with sid on this test's
// node. The node filter keeps a concurrent run of the same suite on the same
// Docker host out of the count: all tests in this package share one sandbox id.
func countSandboxes(t *testing.T, sid, nodeID string) int {
	t.Helper()
	if !natsx.ValidID(sid) || !natsx.ValidID(nodeID) {
		t.Fatalf("count sandboxes: %v", natsx.ErrInvalidID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// #nosec G204 -- sid and nodeID are generated by this test package.
	out, err := exec.CommandContext(ctx, "docker", "ps", "-aq",
		"--filter", "label=agent-runtime.session="+sid,
		"--filter", "label=agent-runtime.node="+nodeID).Output()
	if err != nil {
		t.Fatalf("list containers: %v", err)
	}
	return len(strings.Fields(string(out)))
}

// messagesContain reports whether any tool message carries want.
func messagesContain(messages []llm.Message, want string) bool {
	for _, m := range messages {
		if m.Role == "tool" && strings.Contains(m.Content, want) {
			return true
		}
	}
	return false
}

// firstToolContent is the first tool message's content.
func firstToolContent(messages []llm.Message) string {
	for _, m := range messages {
		if m.Role == "tool" {
			return m.Content
		}
	}
	return ""
}

// waitSandboxExec waits until the sandbox is active and a command is waiting on
// its result, which is when the exec is running in the sandbox.
func waitSandboxExec(ctx context.Context, t *testing.T, ing *restatex.Ingress, sid string) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		var a session.AssignmentView
		if err := ing.Call(ctx, "SandboxSession", sid, "GetAssignment", nil, &a); err == nil {
			if a.Status == session.StatusActive && a.Busy {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for the sandbox exec: %v", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatal("the sandbox exec did not start")
}

// TestRunEndsWhenModelKeepsFailing proves a model outage ends the run instead
// of being retried forever: the retry budget turns into RUN_ERROR, and the
// Thread is unlocked so the user can try again.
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
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Image:    "base",
		MaxSteps: 5,
		Registry: tools.NewRegistry(append(tools.Builtins(), tools.SandboxTools()...)...),
		Pub:      events.NewPublisher(js),
		Audit:    js,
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

	var first agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("hello")}), &first); err != nil {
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
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("try again")}), &second); err != nil {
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
			(httpErr.Status == http.StatusNotFound && strings.Contains(httpErr.Debug(), "invocation not found"))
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

// bridgeIngress is the bridge's production Ingress over ing, signed with the
// bridge's caller key, as cmd/bridge runs it.
func bridgeIngress(ing *restatex.Ingress) bridge.Ingress {
	c := *ing
	c.Caller = callerauthtest.Signer(callerauth.RoleBridge)
	return bridge.RestateIngress{Ingress: &c}
}

// runtimeIngress is a copy of ing signed as runtime-internal, the caller
// the runtime's own goroutines (the in-flight stopper, the hold and abandon
// sweeps) sign their gate calls with, as cmd/runtime runs them.
func runtimeIngress(ing *restatex.Ingress) *restatex.Ingress {
	c := *ing
	c.Caller = callerauthtest.Signer(callerauth.RoleRuntimeInternal)
	return &c
}

// runGate is RunGate over the test caller registry: the gateway's CancelRun,
// the in-flight stopper and the abandon sweep reach Run/Cancel and
// Run/Abandon through it (R3 Task 16g).
func runGate() restate.ServiceDefinition {
	return agent.RunGateDefinition(&agent.RunGate{Callers: callerauthtest.Verifier()})
}

// approvalGate is ApprovalDeliveryGate over the test caller registry: the
// gateway's approval delivery goes through it (R3 Task 16g).
func approvalGate() restate.ServiceDefinition {
	return agent.ApprovalDeliveryGateDefinition(&agent.ApprovalDeliveryGate{Callers: callerauthtest.Verifier()})
}

// sandboxGate is SandboxGate over the test caller registry: the bridge
// delivers results and the in-flight stopper stops commands through it.
func sandboxGate() restate.ServiceDefinition {
	return session.GateDefinition(&session.Gate{Callers: callerauthtest.Verifier()})
}

func startDaemon(ctx context.Context, t *testing.T, nc *nats.Conn, js jetstream.JetStream, cfg node.Config) {
	t.Helper()
	startDaemonWith(ctx, t, nc, js, cfg, node.NewLocalManager(t.TempDir()))
}

// startDaemonWith runs a sandbox node with the given backend and stops it at
// the end of the test.
func startDaemonWith(ctx context.Context, t *testing.T, nc *nats.Conn, js jetstream.JetStream, cfg node.Config, vms node.VMManager) {
	t.Helper()
	d := node.New(cfg, nc, js, vms)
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

// requireDockerSandbox returns the Docker backend and the random node ID that
// scopes its containers, skipping when the Docker daemon or the sandbox image is
// unavailable. It never uses a build tag.
func requireDockerSandbox(t *testing.T) (node.VMManager, string) {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skipf("docker: docker CLI not found: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "info").CombinedOutput(); err != nil {
		t.Skipf("docker: daemon unavailable: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.CommandContext(ctx, "docker", "image", "inspect", "agent-sandbox-base:dev").CombinedOutput(); err != nil {
		t.Skipf("docker: image agent-sandbox-base:dev is missing (%v: %s); run mise run image-docker",
			err, strings.TrimSpace(string(out)))
	}
	nodeID := testDockerNode(t)
	vms, err := node.NewDockerManager(node.DockerConfig{NodeID: nodeID})
	if err != nil {
		t.Fatalf("NewDockerManager: %v", err)
	}
	return vms, nodeID
}

// removeSandboxAt registers cleanup that removes this test node's containers and
// workspace volume for sid. Every test in this package uses the same tenant and
// thread, so two runs on one Docker host (another checkout of this repository,
// a dev stack) share the sandbox id. The node label is part of every selector,
// so this cleanup can never reach a sandbox this process does not own.
func removeSandboxAt(t *testing.T, sid, nodeID string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := removeSandboxesAt(ctx, sid, nodeID); err != nil {
			t.Errorf("remove sandbox %s on node %s: %v", sid, nodeID, err)
		}
	})
}

// removeSandboxesAt removes every container labelled with both sid and nodeID,
// then that node's workspace volume. A container or volume already gone is not
// an error: Destroy and a crashed earlier attempt may have removed one.
func removeSandboxesAt(ctx context.Context, sid, nodeID string) error {
	if !natsx.ValidID(sid) || !natsx.ValidID(nodeID) {
		return fmt.Errorf("sandbox cleanup: %w", natsx.ErrInvalidID)
	}
	// #nosec G204 -- both IDs passed natsx.ValidID and become Docker filter values.
	out, err := exec.CommandContext(ctx, "docker", "ps", "-aq",
		"--filter", "label=agent-runtime.session="+sid,
		"--filter", "label=agent-runtime.node="+nodeID).Output()
	if err != nil {
		return fmt.Errorf("list containers: %w", err)
	}
	for _, id := range strings.Fields(string(out)) {
		// #nosec G204 -- ID printed by docker ps.
		if out, err := exec.CommandContext(ctx, "docker", "rm", "-f", id).CombinedOutput(); err != nil && !dockerMissing(out) {
			return fmt.Errorf("remove container: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}
	// #nosec G204 -- the volume name is built from two validated IDs.
	if out, err := exec.CommandContext(ctx, "docker", "volume", "rm", node.DockerVolumeName(nodeID, sid)).CombinedOutput(); err != nil && !dockerMissing(out) {
		return fmt.Errorf("remove volume: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// dockerMissing reports Docker's "already gone" messages, which cleanup treats
// as success so a repeated or overlapping cleanup stays idempotent.
func dockerMissing(out []byte) bool {
	s := strings.ToLower(string(out))
	return strings.Contains(s, "no such container") ||
		strings.Contains(s, "no such volume") ||
		strings.Contains(s, "already in progress")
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

// A client that sends its next message the moment it sees RUN_FINISHED (or
// RUN_ERROR) must find the thread free: the run releases the thread before
// it announces the end.
func TestThreadFreeWhenRunEndIsPublished(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	llmSrv, _ := recordingLiteLLM(t)
	nc, js := testenv.NATS(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Image:    "base",
		MaxSteps: 5,
		Registry: tools.NewRegistry(append(tools.Builtins(), tools.SandboxTools()...)...),
		Pub:      events.NewPublisher(js),
		Audit:    js,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&session.Object{NC: nc, JS: js, Keys: testenv.Keys(t)}),
		sandboxGate(),
	)

	for i := 0; i < 3; i++ {
		var send agent.SendOutput
		if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send", withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("hello")}), &send); err != nil {
			t.Fatalf("Send %d right after the previous run ended: %v", i+1, err)
		}
		ch, err := events.Replay(ctx, js, send.RunID, 0)
		if err != nil {
			t.Fatal(err)
		}
		for range ch { // drains until RUN_FINISHED / RUN_ERROR closes it
		}
	}
}

// testDockerNode is a Docker node ID unique to this test, so concurrent test
// packages and a running dev stack never share container names or sweeps.
func testDockerNode(t *testing.T) string {
	t.Helper()
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "agt" + hex.EncodeToString(b)
}
