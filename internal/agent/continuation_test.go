package agent

import (
	"encoding/json"
	"testing"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/llm"
)

// TestHeldDecisionMatches (Kin review, item 3) proves the continuation's
// decision applies only to the held call: the same call id, tool name and
// action hash. A call that reuses the id with another tool or other arguments
// is not the held call.
func TestHeldDecisionMatches(t *testing.T) {
	args := json.RawMessage(`{"title":"test"}`)
	hash, err := appauth.ActionHash("write_note", args)
	if err != nil {
		t.Fatalf("ActionHash: %v", err)
	}
	held := &heldDecision{callID: "call_1", tool: "write_note", actionHash: hash, approved: true}
	cases := []struct {
		name string
		call llm.ToolCall
		want bool
	}{
		{"the held call", llm.ToolCall{ID: "call_1", Name: "write_note", Arguments: args}, true},
		{"another id", llm.ToolCall{ID: "call_2", Name: "write_note", Arguments: args}, false},
		{"another tool", llm.ToolCall{ID: "call_1", Name: "delete_note", Arguments: args}, false},
		{"other arguments", llm.ToolCall{ID: "call_1", Name: "write_note", Arguments: json.RawMessage(`{"title":"x"}`)}, false},
	}
	for _, tc := range cases {
		if got := held.matches(tc.call); got != tc.want {
			t.Errorf("%s: matches = %v, want %v", tc.name, got, tc.want)
		}
	}
}
