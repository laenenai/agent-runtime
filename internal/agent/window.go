package agent

import (
	"fmt"

	"github.com/laenenai/agent-runtime/internal/llm"
)

// outputReserve is the room every model step leaves for the completion it is
// about to ask for. A step that fills the window with input leaves the model no
// room to answer.
const outputReserve = 8192

// contextCompactedName is the CUSTOM event a trimmed step publishes.
const contextCompactedName = "context.compacted"

// ContextCompacted is the CUSTOM payload for a model step that had to drop
// earlier messages to fit the model's window. It carries counts, never text:
// Dropped is how many messages of the history went, Kept is how many the step
// sends (the omission notice included), and Window is the model's input window
// in tokens.
type ContextCompacted struct {
	Name    string `json:"name"`
	Dropped int    `json:"dropped"`
	Kept    int    `json:"kept"`
	Window  int    `json:"window"`
}

// EstimateTokens is a conservative token count for one message, used only to
// fit a step into the model's window. It is deliberately not exact: 3.5 bytes
// per token over-counts English and under-counts some scripts, and the +16
// covers the per-message framing the wire protocol adds.
func EstimateTokens(m llm.Message) int {
	arguments := 0
	for _, call := range m.ToolCalls {
		arguments += len(call.Arguments)
	}
	// ceil((n) / 3.5) == ceil(2n / 7), without a float.
	n := len(m.Content) + arguments + 16
	return (2*n + 6) / 7
}

// FitWindow trims msgs so that the messages a model step sends fit in
// window-reserve tokens, as measured by size.
//
// The system message (index 0, when present) and the newest user message are
// always kept, and nothing newer than that user message is dropped: in the loop
// the messages after it are the tool call and its results that this step
// answers, and a provider rejects a result whose call is gone. The oldest
// messages go first. An assistant message that carries tool calls is one unit
// with the tool messages that answer it, so a trim never separates a call from
// its result.
//
// When anything is dropped, the result carries one extra user message right
// after the system message saying how many messages were omitted, and its own
// size counts against the window.
func FitWindow(msgs []llm.Message, window, reserve int, size func(llm.Message) int) (kept []llm.Message, dropped int) {
	if len(msgs) == 0 {
		return nil, 0
	}
	budget := window - reserve

	head := 0
	if msgs[0].Role == "system" {
		head = 1
	}
	tail := len(msgs)
	for i := len(msgs) - 1; i >= head; i-- {
		if msgs[i].Role == "user" {
			tail = i
			break
		}
	}

	total := 0
	for _, m := range msgs {
		total += size(m)
	}

	// Units are contiguous and start at head: drop them in order. An assistant
	// message that carries tool calls is one unit with its results, including a
	// result that does not immediately follow it. A result that sits at or
	// after the protected tail cannot be dropped, so neither can its call.
	units := make([][2]int, 0, tail-head)
	for i := head; i < tail; {
		end := i + 1
		if msgs[i].Role == "assistant" && len(msgs[i].ToolCalls) > 0 {
			for end < len(msgs) && msgs[end].Role == "tool" {
				end++
			}
			for j := end; j < len(msgs); j++ {
				if msgs[j].Role == "tool" && answersCall(msgs[i], msgs[j].ToolCallID) {
					end = j + 1
				}
			}
			if end > tail {
				break
			}
		}
		units = append(units, [2]int{i, end})
		i = end
	}

	removed, cut := 0, 0
	for cut < len(units) {
		if fits(total-removed, dropped, budget, size) {
			break
		}
		from, to := units[cut][0], units[cut][1]
		for _, m := range msgs[from:to] {
			removed += size(m)
		}
		dropped += to - from
		cut++
	}
	if dropped == 0 {
		return msgs, 0
	}

	out := make([]llm.Message, 0, len(msgs)-dropped+1)
	out = append(out, msgs[:head]...)
	out = append(out, llm.Message{Role: "user", Content: omissionNote(dropped)})
	out = append(out, msgs[head+dropped:]...)
	return out, dropped
}

// fits reports whether dropping dropped messages has brought the step within
// budget, counting the omission note the drop inserts.
func fits(remaining, dropped, budget int, size func(llm.Message) int) bool {
	if dropped == 0 {
		return remaining <= budget
	}
	return remaining+size(llm.Message{Role: "user", Content: omissionNote(dropped)}) <= budget
}

// answersCall reports whether m's tool call IDs include id.
func answersCall(m llm.Message, id string) bool {
	for _, call := range m.ToolCalls {
		if id != "" && call.ID == id {
			return true
		}
	}
	return false
}

// omissionNote is what a trimmed conversation tells the model about the gap.
func omissionNote(dropped int) string {
	return fmt.Sprintf("[%d earlier messages omitted to fit the context window]", dropped)
}
