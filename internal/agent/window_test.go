package agent_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/llm"
)

// note is the message FitWindow inserts after the system message when it has
// dropped n earlier messages. Spelling it out here is deliberate: a viewer
// reads it, so its exact text is part of the behaviour.
func note(n int) string {
	return fmt.Sprintf("[%d earlier messages omitted to fit the context window]", n)
}

func roles(msgs []llm.Message) []string {
	out := make([]string, len(msgs))
	for i, m := range msgs {
		out[i] = m.Role
	}
	return out
}

func TestFitWindowKeepsSystemAndNewest(t *testing.T) {
	t.Parallel()
	msgs := []llm.Message{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: strings.Repeat("a", 400)},
		{Role: "assistant", Content: strings.Repeat("b", 400)},
		{Role: "user", Content: strings.Repeat("c", 400)},
		{Role: "assistant", Content: strings.Repeat("d", 400)},
		{Role: "user", Content: "newest question"},
	}

	kept, dropped := agent.FitWindow(msgs, 100, 20, agent.EstimateTokens)
	if dropped != 4 {
		t.Fatalf("dropped = %d, want the four older messages: kept %v", dropped, roles(kept))
	}
	if len(kept) == 0 || kept[0].Role != "system" || kept[0].Content != "sys" {
		t.Fatalf("kept[0] = %+v, want the system message", kept)
	}
	if newest := kept[len(kept)-1]; newest.Role != "user" || newest.Content != "newest question" {
		t.Errorf("last kept message = %+v, want the newest user message", newest)
	}
	for _, m := range kept {
		if strings.HasPrefix(m.Content, strings.Repeat("a", 10)) {
			t.Errorf("an older user message survived: %+v", m)
		}
	}

	// The window can be too small for what must be kept. The system message and
	// the newest user message are still there: the model can answer a shorter
	// context, not a truncated question.
	kept, dropped = agent.FitWindow(msgs, 10, 20, agent.EstimateTokens)
	if dropped != 4 {
		t.Errorf("over-budget dropped = %d, want 4", dropped)
	}
	if len(kept) != 3 || kept[0].Role != "system" || kept[len(kept)-1].Content != "newest question" {
		t.Errorf("over-budget kept = %v, want system, note and the newest user message", roles(kept))
	}
}

func TestFitWindowDropsToolPairsTogether(t *testing.T) {
	t.Parallel()
	msgs := []llm.Message{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: strings.Repeat("a", 400)},
		{Role: "assistant", ToolCalls: []llm.ToolCall{
			{ID: "c1", Name: "python", Arguments: []byte(`{"code":"print(1)"}`)},
			{ID: "c2", Name: "python", Arguments: []byte(`{"code":"print(2)"}`)},
		}},
		{Role: "tool", ToolCallID: "c1", Content: "exit_code:"},
		{Role: "tool", ToolCallID: "c2", Content: "exit_code:"},
		{Role: "user", Content: "newest"},
	}

	// What fits after dropping the earlier user message: the tool call block
	// stays whole, with both results.
	kept, dropped := agent.FitWindow(msgs, 140, 20, agent.EstimateTokens)
	if dropped != 1 {
		t.Fatalf("dropped = %d, want only the earlier user message: kept %v", dropped, roles(kept))
	}
	var calls, results int
	for _, m := range kept {
		calls += len(m.ToolCalls)
		if m.Role == "tool" {
			results++
		}
	}
	if calls != 2 || results != 2 {
		t.Errorf("kept %d tool calls and %d results, want both calls and both results: %v", calls, results, roles(kept))
	}

	// The same history, one drop further: the assistant message and both of its
	// results go together, so the model never sees a call without its answer or
	// an answer without its call.
	kept, dropped = agent.FitWindow(msgs, 80, 20, agent.EstimateTokens)
	if dropped != 4 {
		t.Fatalf("dropped = %d, want the user message and the three tool-pair messages: kept %v", dropped, roles(kept))
	}
	for _, m := range kept {
		if m.Role == "tool" || len(m.ToolCalls) > 0 {
			t.Errorf("a tool call or result survived without its pair: %+v", m)
		}
	}
	if kept[len(kept)-1].Content != "newest" {
		t.Errorf("last kept message = %+v, want the newest user message", kept[len(kept)-1])
	}

	// A result that does not sit directly after its call still travels with it,
	// at every trim depth.
	split := []llm.Message{
		{Role: "user", Content: strings.Repeat("z", 300)},
		{Role: "assistant", ToolCalls: []llm.ToolCall{
			{ID: "c1", Name: "python", Arguments: []byte(`{"code":"print(1)"}`)},
		}},
		{Role: "user", Content: "a remark in between"},
		{Role: "tool", ToolCallID: "c1", Content: "exit_code:"},
		{Role: "user", Content: "newest"},
	}
	for window := 20; window <= 200; window += 5 {
		kept, _ := agent.FitWindow(split, window, 20, agent.EstimateTokens)
		assertToolPairs(t, kept)
	}
	for window := 20; window <= 400; window += 5 {
		kept, _ := agent.FitWindow(msgs, window, 20, agent.EstimateTokens)
		assertToolPairs(t, kept)
	}
}

// assertToolPairs fails when kept holds a tool result whose call is gone, or a
// call whose results are gone: either sends the model an invalid conversation.
func assertToolPairs(t *testing.T, kept []llm.Message) {
	t.Helper()
	calls := map[string]bool{}
	results := map[string]bool{}
	for _, m := range kept {
		for _, call := range m.ToolCalls {
			calls[call.ID] = true
		}
		if m.Role == "tool" {
			results[m.ToolCallID] = true
		}
	}
	for id := range results {
		if !calls[id] {
			t.Errorf("kept a tool result %q without its call: %v", id, roles(kept))
		}
	}
	for id := range calls {
		if !results[id] {
			t.Errorf("kept a tool call %q without its result: %v", id, roles(kept))
		}
	}
}

func TestFitWindowNoopWhenItFits(t *testing.T) {
	t.Parallel()
	msgs := []llm.Message{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "what is 6*7?"},
		{Role: "assistant", Content: "42"},
		{Role: "user", Content: "and 7*7?"},
	}

	kept, dropped := agent.FitWindow(msgs, 131072, 8192, agent.EstimateTokens)
	if dropped != 0 {
		t.Errorf("dropped = %d, want 0", dropped)
	}
	if len(kept) != len(msgs) {
		t.Fatalf("kept %d messages, want all %d: %v", len(kept), len(msgs), roles(kept))
	}
	for i := range msgs {
		if kept[i].Role != msgs[i].Role || kept[i].Content != msgs[i].Content || kept[i].ToolCallID != msgs[i].ToolCallID || len(kept[i].ToolCalls) != len(msgs[i].ToolCalls) {
			t.Errorf("kept[%d] = %+v, want %+v unchanged", i, kept[i], msgs[i])
		}
	}
}

func TestFitWindowInsertsNote(t *testing.T) {
	t.Parallel()
	msgs := []llm.Message{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: strings.Repeat("a", 400)},
		{Role: "assistant", Content: strings.Repeat("b", 400)},
		{Role: "user", Content: "newest"},
	}

	kept, dropped := agent.FitWindow(msgs, 100, 20, agent.EstimateTokens)
	if dropped != 2 {
		t.Fatalf("dropped = %d, want 2", dropped)
	}
	if len(kept) != len(msgs)-dropped+1 {
		t.Fatalf("kept %d messages, want %d after the note", len(kept), len(msgs)-dropped+1)
	}
	if kept[1].Role != "user" || kept[1].Content != note(dropped) {
		t.Errorf("kept[1] = %+v, want the omission note %q", kept[1], note(dropped))
	}

	// Without a system message the note opens the conversation.
	kept, dropped = agent.FitWindow(msgs[1:], 100, 20, agent.EstimateTokens)
	if dropped == 0 {
		t.Fatalf("dropped = 0, want a trimmed history")
	}
	if kept[0].Role != "user" || kept[0].Content != note(dropped) {
		t.Errorf("kept[0] = %+v, want the omission note %q", kept[0], note(dropped))
	}
}

func TestEstimateTokens(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		msg  llm.Message
		want int
	}{
		{"empty", llm.Message{}, 5}, // ceil(16/3.5)
		{"content", llm.Message{Content: "abcd"}, 6},
		{
			name: "arguments",
			msg: llm.Message{ToolCalls: []llm.ToolCall{
				{Arguments: []byte(`{"a":1}`)}, // 7
				{Arguments: []byte(`{}`)},      // 2
			}},
			want: 8, // ceil((9+16)/3.5)
		},
	}
	for _, tt := range tests {
		if got := agent.EstimateTokens(tt.msg); got != tt.want {
			t.Errorf("%s: EstimateTokens = %d, want %d", tt.name, got, tt.want)
		}
	}
}
