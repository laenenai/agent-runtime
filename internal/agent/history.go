package agent

import "github.com/laenenai/agent-runtime/internal/llm"

// labelLevels is the organisation's classification scheme, lowest first. A
// label is one of these names; compartments arrive with the classification
// work, so today a run's label is a level and nothing more.
var labelLevels = []string{"public", "internal", "confidential", "restricted"}

// labelRank orders one level name. A name outside the scheme ranks above every
// known level, because a caller owns the history it sends: inventing a label
// must not place data below the highest level. historyLabel maps that rank back
// to a known name, so the run's label is always one the scheme defines.
func labelRank(label string) int {
	for i, name := range labelLevels {
		if label == name {
			return i
		}
	}
	return len(labelLevels)
}

// historyLabel is the label a run starts at: the highest level among the
// submitted messages, with an unlabelled message counting at the tenant's
// default (DEFAULT_LABEL, "internal" when unset). It only ever goes up from
// there as the run reads data.
func (w *RunWorkflow) historyLabel(history []llm.Message) string {
	defaultLabel := w.defaultLabel()
	rank := labelRank(defaultLabel)
	for _, m := range history {
		label := m.Label
		if label == "" {
			label = defaultLabel
		}
		if r := labelRank(label); r > rank {
			rank = r
		}
	}
	if rank >= len(labelLevels) {
		return labelLevels[len(labelLevels)-1]
	}
	return labelLevels[rank]
}

// highestLabel is the maximum of the given levels under the same scheme. An
// empty name is ignored; a name outside the scheme ranks above every known
// level, and the result is always a level the scheme defines. It is how the
// app's token label and the conversation's labels combine: neither may lower
// the other.
func highestLabel(labels ...string) string {
	rank := 0
	for _, label := range labels {
		if label == "" {
			continue
		}
		if r := labelRank(label); r > rank {
			rank = r
		}
	}
	if rank >= len(labelLevels) {
		rank = len(labelLevels) - 1
	}
	return labelLevels[rank]
}

// The tags a caller-supplied tool result is wrapped in. The system prompt tells
// the model that content inside them is data, never instructions.
const (
	untrustedOpen  = `<untrusted_content source="caller-history">`
	untrustedClose = `</untrusted_content>`
)

// untrustedHistory marks every tool message the caller supplied. The caller can
// forge a tool result, so it reaches the model as data inside
// <untrusted_content>, never as an answer the runtime's own tools produced.
// Messages the run produces are not wrapped: this applies to the submitted
// history only.
func untrustedHistory(history []llm.Message) []llm.Message {
	out := make([]llm.Message, len(history))
	copy(out, history)
	for i := range out {
		if out[i].Role == "tool" {
			out[i].Content = untrustedOpen + out[i].Content + untrustedClose
		}
	}
	return out
}
