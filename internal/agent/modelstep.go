package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
)

// StepMeta identifies one step for the events its execution publishes.
type StepMeta struct {
	Tenant string
	RunID  string
	StepID string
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

	var pubErr error
	publish := func(t events.Type, payload any) {
		if pubErr != nil {
			return
		}
		raw, err := encodePayload(payload)
		if err != nil {
			pubErr = fmt.Errorf("agent: encode %s: %w", t, err)
			return
		}
		event := events.Event{
			Tenant:  m.Tenant,
			RunID:   m.RunID,
			StepID:  m.StepID,
			Attempt: attempt,
			Type:    t,
			Payload: raw,
		}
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
