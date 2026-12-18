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
//   - A model step is fitted into the model's window before it runs; the trim
//     drops whole tool-call pairs and always keeps the newest user message.
//   - Two steps before the limit the model reads one wrap-up notice. It is a
//     runtime message in the requests only: it is never part of the messages
//     the loop returns, so it never reaches the caller's history.
package agent

import (
	"fmt"

	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// DefaultMaxSteps bounds a run whose LoopInput does not set MaxSteps.
const DefaultMaxSteps = 25

// wrapUpNotice is what the model reads from the step two before the limit on.
// Without it a model spends its last steps checking and ends the run without
// handing over the file it already made.
const wrapUpNotice = "[runtime] 2 steps left in this run. Stop checking or exploring now: " +
	"export_artifact every file the user asked for, then answer with the result. If something is unfinished, say what."

// wrapUpMinSteps is the smallest limit that gets a wrap-up notice: a shorter
// run has no room to act on it.
const wrapUpMinSteps = 4

// StepBudget is an optional extension of Durable. After every step the loop
// asks it for the run's step limit, given the current one; it may only raise
// it. It must derive the answer from journaled results alone, so a replay
// runs the same number of steps.
type StepBudget interface {
	StepBudget(current int) int
}

// StepGuard is an optional extension of Durable. Before every model step the
// loop asks it whether the run may take that step. A non-empty reason ends the
// loop normally with that stop reason; an error is a failure of the check
// itself. done is the number of model calls already made. A App run uses the
// boundary to apply tightened settings from the next step.
type StepGuard interface {
	CheckStep(done int) (string, error)
}

// BudgetStopReasoner is an optional extension of Durable. When the loop stops
// because the step budget ran out, it asks for the reason to report, given the
// model calls it made. It must derive the answer from the run's own state, not
// the clock.
type BudgetStopReasoner interface {
	BudgetStopReason(done int) string
}

// Durable is the loop's only dependency. Each method is one durable step: the
// Run workflow journals it, so a retry returns the recorded result rather than
// calling the model or the sandbox again.
type Durable interface {
	// Model runs the model completion named stepID.
	Model(stepID string, req llm.CompletionRequest) (llm.Completion, error)
	// Tool runs the tool call named stepID.
	Tool(stepID string, call llm.ToolCall) (tools.Result, error)
	// Compact journals the context.compacted notice for a model step that had
	// to drop earlier messages to fit the window.
	Compact(stepID string, c ContextCompacted) error
}

// LoopInput is one agent turn. System is prepended as a system message when
// non-empty; History is the transcript before this loop. Window is the model's
// input window in tokens; zero means DefaultContextWindow.
type LoopInput struct {
	System   string
	Model    string
	Window   int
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
//
// Every model step is fitted into the model's window first, so a run whose
// history grew past the window keeps its newest turn instead of failing the
// call. A trimmed step journals one context.compacted notice.
func Loop(d Durable, in LoopInput) (LoopOutput, error) {
	maxSteps := in.MaxSteps
	if maxSteps <= 0 {
		maxSteps = DefaultMaxSteps
	}
	window := in.Window
	if window <= 0 {
		window = DefaultContextWindow
	}

	base := make([]llm.Message, 0, len(in.History)+1)
	if in.System != "" {
		base = append(base, llm.Message{Role: "system", Content: in.System})
	}
	base = append(base, in.History...)

	var out LoopOutput
	// wrapUpAt is the index in out.Messages the wrap-up notice sits before,
	// or -1 until the run is two steps from its limit. It depends only on the
	// step counter and the budget, so a replay places it identically.
	wrapUpAt := -1
	for i := 1; i <= maxSteps; i++ {
		if g, ok := d.(StepGuard); ok {
			reason, err := g.CheckStep(i - 1)
			if err != nil {
				return LoopOutput{}, fmt.Errorf("agent: check limits before m%d: %w", i, err)
			}
			if reason != "" {
				out.StopReason = reason
				return out, nil
			}
		}
		stepID := fmt.Sprintf("m%d", i)
		if wrapUpAt < 0 && maxSteps >= wrapUpMinSteps && i >= maxSteps-1 {
			wrapUpAt = len(out.Messages)
		}
		msgs, dropped := FitWindow(append(append([]llm.Message(nil), base...), out.Messages...), window, outputReserve, EstimateTokens)
		if wrapUpAt >= 0 {
			msgs = withWrapUp(msgs, len(out.Messages)-wrapUpAt)
		}
		if dropped > 0 {
			if err := d.Compact(stepID, ContextCompacted{
				Name:    contextCompactedName,
				Dropped: dropped,
				Kept:    len(msgs),
				Window:  window,
			}); err != nil {
				return LoopOutput{}, fmt.Errorf("agent: publish context.compacted for %s: %w", stepID, err)
			}
		}
		req := llm.CompletionRequest{
			Model:    in.Model,
			Messages: msgs,
			Tools:    in.Tools,
		}
		completion, err := d.Model(stepID, req)
		if err != nil {
			// A refused model step (model_key_unavailable) ends the run with
			// that outcome, as a refused tool step does.
			if reason, stopped := stopReasonOf(err); stopped {
				out.StopReason = reason
				return out, nil
			}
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
				if reason, stopped := stopReasonOf(err); stopped {
					out.StopReason = reason
					return out, nil
				}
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
		// A budget raised by this step's results applies from the next step.
		if b, ok := d.(StepBudget); ok {
			if raised := b.StepBudget(maxSteps); raised > maxSteps {
				maxSteps = raised
			}
		}
	}
	out.StopReason = "max_steps"
	if r, ok := d.(BudgetStopReasoner); ok {
		if reason := r.BudgetStopReason(out.Steps); reason != "" {
			out.StopReason = reason
		}
	}
	return out, nil
}

// withWrapUp returns msgs with the wrap-up notice inserted before the last
// after messages. It is added after the window fit, which only drops messages
// older than the newest user message, so the messages after the notice (this
// run's own) are still the last ones; a fit that dropped into them puts the
// notice right after the system message.
func withWrapUp(msgs []llm.Message, after int) []llm.Message {
	at := len(msgs) - after
	head := 0
	if len(msgs) > 0 && msgs[0].Role == "system" {
		head = 1
	}
	if at < head {
		at = head
	}
	out := make([]llm.Message, 0, len(msgs)+1)
	out = append(out, msgs[:at]...)
	out = append(out, llm.Message{Role: "user", Content: wrapUpNotice})
	return append(out, msgs[at:]...)
}
