package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// StepMeta identifies one step for the events its execution publishes.
type StepMeta struct {
	TenantKey tenancy.Key
	RunID     string
	StepID    string
	// CorrelationID is the run's correlation id. CauseID is the STEP_STARTED
	// causation; StepStartedID and StepFinishedID are drawn by the caller
	// outside the Run step so a retried step keeps the same event ids.
	CorrelationID  string
	CauseID        string
	StepStartedID  string
	StepFinishedID string
	TraceID        string
}

// StreamModelStep runs one model completion and publishes its stream as AG-UI
// events. Each execution gets a fresh attempt ID, so a retried step's partial
// output is distinguishable from the attempt it replaces even though both
// carry the same StepID.
func StreamModelStep(ctx context.Context, c llm.Client, pub events.Publisher, m StepMeta, req llm.CompletionRequest) (llm.Completion, error) {
	switch {
	case c == nil:
		return llm.Completion{}, errors.New("agent: model step: no client")
	case pub == nil:
		return llm.Completion{}, errors.New("agent: model step: no event publisher")
	}
	attempt, err := newAttemptID()
	if err != nil {
		return llm.Completion{}, err
	}

	base := m.StepStartedID
	if base == "" {
		base = attempt
	}
	counts := make(map[events.Type]int)
	nextID := func(t events.Type) string {
		switch t {
		case events.StepStarted:
			return base
		case events.StepFinished:
			if m.StepFinishedID != "" {
				return m.StepFinishedID
			}
		}
		n := counts[t]
		counts[t] = n + 1
		return derivedEventID(base, t, n)
	}

	var pubErr error
	last := m.CauseID
	publish := func(t events.Type, payload any) {
		if pubErr != nil {
			return
		}
		raw, err := encodePayload(payload)
		if err != nil {
			pubErr = fmt.Errorf("agent: encode %s: %w", t, err)
			return
		}
		id := nextID(t)
		event := events.Event{
			TenantKey:     m.TenantKey,
			RunID:         m.RunID,
			EventID:       id,
			CorrelationID: m.CorrelationID,
			CausationID:   last,
			TraceID:       m.TraceID,
			StepID:        m.StepID,
			Attempt:       attempt,
			Type:          t,
			Payload:       raw,
		}
		last = id
		if err := pub.Publish(ctx, event); err != nil {
			pubErr = fmt.Errorf("agent: publish %s: %w", t, err)
		}
	}

	publish(events.StepStarted, nil)
	publish(events.TextMessageStart, nil)

	completion, err := c.Stream(ctx, req, func(d llm.Delta) {
		if d.Text != "" {
			publish(events.TextMessageContent, textDelta{Delta: d.Text})
		}
		if d.ArgsFragment != "" {
			publish(events.ToolCallArgs, toolCallDelta{ToolCallID: d.ToolCallID, Delta: d.ArgsFragment})
		}
	})
	if err != nil {
		return llm.Completion{}, fmt.Errorf("agent: model stream: %w", err)
	}

	publish(events.TextMessageEnd, nil)
	publish(events.StepFinished, nil)
	if pubErr != nil {
		return llm.Completion{}, pubErr
	}
	return completion, nil
}

// textDelta is the TEXT_MESSAGE_CONTENT payload.
type textDelta struct {
	Delta string `json:"delta"`
}

// toolCallDelta is the TOOL_CALL_ARGS payload. The tool call ID is empty on
// fragments the provider sent before it named the call.
type toolCallDelta struct {
	ToolCallID string `json:"tool_call_id,omitempty"`
	Delta      string `json:"delta"`
}

// newAttemptID returns a random attempt ID. It is generated inside the Run
// step, so a replay returns the recorded one rather than a new attempt.
func newAttemptID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("agent: attempt id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// derivedEventID returns a deterministic v4-shaped event id for an event within
// a step, derived from the step's base id and a per-type counter. It lets a
// retried attempt reproduce every streamed event's id without touching the
// handler's random source inside a Restore Run step.
func derivedEventID(base string, t events.Type, n int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d", base, t, n)))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func encodePayload(payload any) (json.RawMessage, error) {
	if payload == nil {
		return nil, nil
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return raw, nil
}
