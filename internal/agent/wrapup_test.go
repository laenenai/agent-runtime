package agent_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// wrapUpNotice is the text the loop shows the model two steps before its limit.
const wrapUpNotice = "[runtime] 2 steps left in this run. Stop checking or exploring now: export_artifact every file the user asked for, then answer with the result. If something is unfinished, say what."

// endless is a Durable whose model never stops: every completion asks for one
// more tool call. It records every request it was sent.
type endless struct {
	reqs []llm.CompletionRequest
}

func (e *endless) Model(stepID string, req llm.CompletionRequest) (llm.Completion, error) {
	e.reqs = append(e.reqs, req)
	call := llm.ToolCall{ID: "c-" + stepID, Name: "python", Arguments: json.RawMessage(`{"code":"print(1)"}`)}
	return llm.Completion{Message: llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{call}}}, nil
}

func (e *endless) Tool(string, llm.ToolCall) (tools.Result, error) {
	return tools.Result{Content: "exit_code: 0"}, nil
}

func (e *endless) Compact(string, agent.ContextCompacted) error { return nil }

// noticeCount counts the wrap-up notices in one request.
func noticeCount(req llm.CompletionRequest) int {
	n := 0
	for _, m := range req.Messages {
		if m.Content == wrapUpNotice {
			n++
		}
	}
	return n
}

// TestWrapUpNoticeTwoStepsBeforeLimit proves the model is told, two steps
// before the limit, that the run is about to end: step maxSteps-1 is the first
// request that carries the notice, the last step still carries it once, and it
// never reaches the messages the loop returns to the caller.
func TestWrapUpNoticeTwoStepsBeforeLimit(t *testing.T) {
	t.Parallel()
	d := &endless{}
	out, err := agent.Loop(d, agent.LoopInput{
		System:   "sys",
		History:  []llm.Message{{Role: "user", Content: "make a deck"}},
		MaxSteps: 6,
	})
	if err != nil {
		t.Fatalf("Loop: %v", err)
	}
	if out.StopReason != "max_steps" || out.Steps != 6 || len(d.reqs) != 6 {
		t.Fatalf("stop = %q after %d steps (%d requests), want max_steps after 6", out.StopReason, out.Steps, len(d.reqs))
	}
	want := []int{0, 0, 0, 0, 1, 1}
	for i, req := range d.reqs {
		if got := noticeCount(req); got != want[i] {
			t.Errorf("request for step %d carries the notice %d times, want %d", i+1, got, want[i])
		}
	}
	// The notice is a runtime message the model reads, placed after the tool
	// results of step 4, and it stays there on step 6.
	fifth := d.reqs[4].Messages
	if last := fifth[len(fifth)-1]; last.Role != "user" || last.Content != wrapUpNotice {
		t.Errorf("step 5 ends with %+v, want the user-role notice", last)
	}
	sixth := d.reqs[5].Messages
	if got := sixth[len(sixth)-3]; got.Content != wrapUpNotice {
		t.Errorf("step 6 message %d = %+v, want the notice before step 5's call and result", len(sixth)-3, got)
	}
	for i, m := range out.Messages {
		if m.Content == wrapUpNotice {
			t.Errorf("returned message %d is the notice; it must not reach the caller's history", i)
		}
	}
}

// TestNoWrapUpForTinyBudgets proves a run too short to wrap up in gets no
// notice at all.
func TestNoWrapUpForTinyBudgets(t *testing.T) {
	t.Parallel()
	for _, maxSteps := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("max %d", maxSteps), func(t *testing.T) {
			t.Parallel()
			d := &endless{}
			if _, err := agent.Loop(d, agent.LoopInput{
				History:  []llm.Message{{Role: "user", Content: "go"}},
				MaxSteps: maxSteps,
			}); err != nil {
				t.Fatalf("Loop: %v", err)
			}
			for i, req := range d.reqs {
				if noticeCount(req) != 0 {
					t.Errorf("request for step %d carries the notice", i+1)
				}
			}
		})
	}
}
