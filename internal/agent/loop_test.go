package agent_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// scripted is a Durable that replays fixed completions and tool results,
// recording the step IDs it was asked for so the loop's naming is asserted.
type scripted struct {
	t            *testing.T
	models       []llm.Completion
	tools        []tools.Result
	modelStepIDs []string
	toolStepIDs  []string
	modelReqs    []llm.CompletionRequest
	compactions  []compaction
}

// compaction is one context.compacted notice the loop asked the Durable to
// journal.
type compaction struct {
	stepID string
	event  agent.ContextCompacted
}

func (s *scripted) Compact(stepID string, event agent.ContextCompacted) error {
	s.compactions = append(s.compactions, compaction{stepID: stepID, event: event})
	return nil
}

func (s *scripted) Model(stepID string, req llm.CompletionRequest) (llm.Completion, error) {
	s.modelStepIDs = append(s.modelStepIDs, stepID)
	s.modelReqs = append(s.modelReqs, req)
	if len(s.models) == 0 {
		s.t.Fatalf("scripted: unexpected model call %s", stepID)
	}
	c := s.models[0]
	s.models = s.models[1:]
	return c, nil
}

func (s *scripted) Tool(stepID string, call llm.ToolCall) (tools.Result, error) {
	s.toolStepIDs = append(s.toolStepIDs, stepID)
	if len(s.tools) == 0 {
		s.t.Fatalf("scripted: unexpected tool call %s (%s)", stepID, call.Name)
	}
	r := s.tools[0]
	s.tools = s.tools[1:]
	return r, nil
}

// withID returns call with a different ID, so one scripted completion can hold
// several tool calls that the loop must number independently.
func withID(call llm.ToolCall, id string) llm.ToolCall {
	call.ID = id
	return call
}

func TestLoopFinalAnswer(t *testing.T) {
	t.Parallel()
	d := &scripted{t: t, models: []llm.Completion{{Message: llm.Message{Role: "assistant", Content: "done"}, FinishReason: "stop"}}}

	out, err := agent.Loop(d, agent.LoopInput{MaxSteps: 5})
	if err != nil {
		t.Fatalf("Loop: %v", err)
	}
	if out.Final != "done" {
		t.Errorf("Final = %q, want %q", out.Final, "done")
	}
	if out.Steps != 1 {
		t.Errorf("Steps = %d, want 1", out.Steps)
	}
	if out.StopReason != "final" {
		t.Errorf("StopReason = %q, want final", out.StopReason)
	}
	assertStrings(t, "model step IDs", d.modelStepIDs, []string{"m1"})
	if len(out.Messages) != 1 || out.Messages[0].Content != "done" {
		t.Errorf("Messages = %+v, want the one assistant message", out.Messages)
	}
}

func TestLoopToolThenFinal(t *testing.T) {
	t.Parallel()
	call := llm.ToolCall{ID: "c1", Name: "python", Arguments: json.RawMessage(`{"code":"print(1)"}`)}
	d := &scripted{
		t: t,
		models: []llm.Completion{
			{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{call, withID(call, "c2")}}},
			{Message: llm.Message{Role: "assistant", Content: "1"}},
		},
		tools: []tools.Result{{Content: "exit_code: 0"}, {Content: "bad", IsError: true}},
	}

	out, err := agent.Loop(d, agent.LoopInput{MaxSteps: 5})
	if err != nil {
		t.Fatalf("Loop: %v", err)
	}
	assertStrings(t, "tool step IDs", d.toolStepIDs, []string{"t1-0", "t1-1"})
	assertStrings(t, "model step IDs", d.modelStepIDs, []string{"m1", "m2"})

	wantRoles := []string{"assistant", "tool", "tool", "assistant"}
	if len(out.Messages) != len(wantRoles) {
		t.Fatalf("Messages length = %d, want %d: %+v", len(out.Messages), len(wantRoles), out.Messages)
	}
	for i, role := range wantRoles {
		if out.Messages[i].Role != role {
			t.Errorf("Messages[%d].Role = %q, want %q", i, out.Messages[i].Role, role)
		}
	}
	if out.Messages[1].ToolCallID != "c1" {
		t.Errorf("Messages[1].ToolCallID = %q, want c1", out.Messages[1].ToolCallID)
	}
	if out.Messages[2].Content != "ERROR: bad" {
		t.Errorf("Messages[2].Content = %q, want %q", out.Messages[2].Content, "ERROR: bad")
	}
	if out.Final != "1" {
		t.Errorf("Final = %q, want 1", out.Final)
	}
	if out.StopReason != "final" {
		t.Errorf("StopReason = %q, want final", out.StopReason)
	}

	if len(d.modelReqs) != 2 {
		t.Fatalf("model requests = %d, want 2", len(d.modelReqs))
	}
	if got := len(d.modelReqs[1].Messages); got != 3 {
		t.Fatalf("second model request has %d messages, want the 3 prior new messages: %+v", got, d.modelReqs[1].Messages)
	}
	if d.modelReqs[1].Messages[0].Role != "assistant" || len(d.modelReqs[1].Messages[0].ToolCalls) != 2 {
		t.Errorf("second request first message = %+v, want the assistant tool-call message", d.modelReqs[1].Messages[0])
	}
}

func TestLoopMaxSteps(t *testing.T) {
	t.Parallel()
	call := llm.ToolCall{ID: "c1", Name: "python", Arguments: json.RawMessage(`{"code":"while True: pass"}`)}
	d := &scripted{
		t: t,
		models: []llm.Completion{
			{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{call}}},
			{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{withID(call, "c2")}}},
		},
		tools: []tools.Result{{Content: "exit_code: 0"}, {Content: "exit_code: 0"}},
	}

	out, err := agent.Loop(d, agent.LoopInput{MaxSteps: 2})
	if err != nil {
		t.Fatalf("Loop: %v", err)
	}
	if out.StopReason != "max_steps" {
		t.Errorf("StopReason = %q, want max_steps", out.StopReason)
	}
	if len(d.modelStepIDs) != 2 {
		t.Errorf("model calls = %d, want 2", len(d.modelStepIDs))
	}
	if out.Steps != 2 {
		t.Errorf("Steps = %d, want 2", out.Steps)
	}
}

func assertStrings(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("%s = %v, want %v", what, got, want)
	}
}

// TestLoopPublishesContextCompacted drives a two-step run through a window too
// small for its history. Every step drops the same two older messages, and each
// step journals one context.compacted notice with what it dropped.
func TestLoopPublishesContextCompacted(t *testing.T) {
	t.Parallel()
	call := llm.ToolCall{ID: "c1", Name: "python", Arguments: json.RawMessage(`{"code":"print(1)"}`)}
	d := &scripted{
		t: t,
		models: []llm.Completion{
			{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{call}}},
			{Message: llm.Message{Role: "assistant", Content: "done"}},
		},
		tools: []tools.Result{{Content: strings.Repeat("x", 5000)}},
	}

	out, err := agent.Loop(d, agent.LoopInput{
		System: "sys",
		Model:  "small-model",
		Window: 9000, // 808 tokens after the 8192 output reserve
		History: []llm.Message{
			{Role: "user", Content: strings.Repeat("a", 4000)},
			{Role: "assistant", Content: strings.Repeat("b", 4000)},
			{Role: "user", Content: "the newest question"},
		},
		MaxSteps: 5,
	})
	if err != nil {
		t.Fatalf("Loop: %v", err)
	}
	if out.StopReason != "final" {
		t.Errorf("StopReason = %q, want final", out.StopReason)
	}

	want := []compaction{
		{stepID: "m1", event: agent.ContextCompacted{Name: "context.compacted", Dropped: 2, Kept: 3, Window: 9000}},
		{stepID: "m2", event: agent.ContextCompacted{Name: "context.compacted", Dropped: 2, Kept: 5, Window: 9000}},
	}
	if len(d.compactions) != len(want) {
		t.Fatalf("compaction notices = %+v, want one per step: %+v", d.compactions, want)
	}
	for i := range want {
		if d.compactions[i] != want[i] {
			t.Errorf("compaction %d = %+v, want %+v", i, d.compactions[i], want[i])
		}
	}

	// The second step's request carries the trimmed history, with the note
	// right after the system message.
	if len(d.modelReqs) != 2 {
		t.Fatalf("model requests = %d, want 2", len(d.modelReqs))
	}
	second := d.modelReqs[1].Messages
	if len(second) < 2 || second[0].Role != "system" || second[1].Content != note(2) {
		t.Errorf("second request = %v, want the system message, the omission note and the run's messages", second)
	}
}
