// Package agent is the runtime's agent loop and its durable Restate shape.
//
// The loop is pure: it asks a Durable for one model completion or one tool
// result at a time, names every step, and folds the tool results back into the
// transcript. The Run workflow supplies the Durable that journals each step in
// Restate, so a crashed invocation replays the model calls and tool executions
// it already performed instead of repeating them.
//
// Invariants:
//   - A completed tool call always contributes exactly one tool message, whose
//     ToolCallID matches the call; an error result is prefixed "ERROR: " so the
//     model can tell a failed attempt from data.
//   - A model call is "m<i>" and tool call j of model call i is "t<i>-<j>",
//     both counting from one. The names are the durable journal's keys.
package agent

import (
	"fmt"

	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// DefaultMaxSteps bounds a run whose LoopInput does not set MaxSteps.
const DefaultMaxSteps = 25

// Durable is the loop's only dependency. Each method is one durable step: the
// Run workflow journals it, so a retry returns the recorded result rather than
// calling the model or the sandbox again.
type Durable interface {
	// Model runs the model completion named stepID.
	Model(stepID string, req llm.CompletionRequest) (llm.Completion, error)
	// Tool runs the tool call named stepID.
	Tool(stepID string, call llm.ToolCall) (tools.Result, error)
}

// LoopInput is one agent turn. System is prepended as a system message when
// non-empty; History is the transcript before this loop.
type LoopInput struct {
	System   string
	Model    string
	History  []llm.Message
	Tools    []llm.ToolSpec
	MaxSteps int
}

// LoopOutput is the messages this loop added, the final text, how many model
// calls it made, and why it stopped.
type LoopOutput struct {
	Messages   []llm.Message
	Final      string
	Steps      int
	StopReason string
}

// Loop runs model calls until the model answers without a tool call or
// MaxSteps model calls have been made. A Durable error is returned as is: the
// loop does not decide whether a transport fault is retryable.
func Loop(d Durable, in LoopInput) (LoopOutput, error) {
	maxSteps := in.MaxSteps
	if maxSteps <= 0 {
		maxSteps = DefaultMaxSteps
	}

	base := make([]llm.Message, 0, len(in.History)+1)
	if in.System != "" {
		base = append(base, llm.Message{Role: "system", Content: in.System})
	}
	base = append(base, in.History...)

	var out LoopOutput
	for i := 1; i <= maxSteps; i++ {
		req := llm.CompletionRequest{
			Model:    in.Model,
			Messages: append(append([]llm.Message(nil), base...), out.Messages...),
			Tools:    in.Tools,
		}
		completion, err := d.Model(fmt.Sprintf("m%d", i), req)
		if err != nil {
			return LoopOutput{}, fmt.Errorf("agent: model step m%d: %w", i, err)
		}
		out.Steps = i
		out.Messages = append(out.Messages, completion.Message)
		if completion.Message.Content != "" {
			out.Final = completion.Message.Content
		}

		if len(completion.Message.ToolCalls) == 0 {
			out.StopReason = "final"
			return out, nil
		}
		for j, call := range completion.Message.ToolCalls {
			stepID := fmt.Sprintf("t%d-%d", i, j)
			result, err := d.Tool(stepID, call)
			if err != nil {
				return LoopOutput{}, fmt.Errorf("agent: tool step %s: %w", stepID, err)
			}
			content := result.Content
			if result.IsError {
				content = "ERROR: " + content
			}
			out.Messages = append(out.Messages, llm.Message{
				Role:       "tool",
				ToolCallID: call.ID,
				Content:    content,
			})
		}
	}
	out.StopReason = "max_steps"
	return out, nil
}
