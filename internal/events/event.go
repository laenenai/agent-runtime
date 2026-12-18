// Package events defines the run event envelope that streams from the agent
// loop to clients, and its transport over NATS JetStream.
//
// Event types are AG-UI's. The envelope adds tenant key, run, step and
// attempt: a step retried after a crash publishes under a new Attempt, so a
// client discards partial output from earlier attempts of the same StepID.
//
// Invariant: an Event is routed by RunID, which must pass natsx.ValidID; the
// publisher refuses anything else, so a run ID can never widen the subject. Its
// TenantKey is the opaque key derived from the verified issuer and tenant; the
// raw tenant id never appears in an event.
package events

import (
	"context"
	"encoding/json"
	"time"

	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// Type is an AG-UI event type.
type Type string

// AG-UI event types used by the runtime.
const (
	RunStarted         Type = "RUN_STARTED"
	RunFinished        Type = "RUN_FINISHED"
	RunError           Type = "RUN_ERROR"
	StepStarted        Type = "STEP_STARTED"
	StepFinished       Type = "STEP_FINISHED"
	TextMessageStart   Type = "TEXT_MESSAGE_START"
	TextMessageContent Type = "TEXT_MESSAGE_CONTENT"
	TextMessageEnd     Type = "TEXT_MESSAGE_END"
	ToolCallStart      Type = "TOOL_CALL_START"
	ToolCallArgs       Type = "TOOL_CALL_ARGS"
	ToolCallEnd        Type = "TOOL_CALL_END"
	ToolCallResult     Type = "TOOL_CALL_RESULT"
	StateSnapshot      Type = "STATE_SNAPSHOT"
	Custom             Type = "CUSTOM"
)

// Event is one run event.
//
// Seq is set only on events read back by Replay: it is the JetStream stream
// sequence, monotonic within a run but not contiguous across runs.
type Event struct {
	TenantKey     tenancy.Key     `json:"tenant_key"`
	RunID         string          `json:"run_id"`
	EventID       string          `json:"event_id"`
	CorrelationID string          `json:"correlation_id,omitempty"`
	CausationID   string          `json:"causation_id,omitempty"`
	TraceID       string          `json:"trace_id,omitempty"`
	Seq           uint64          `json:"seq,omitempty"`
	StepID        string          `json:"step_id,omitempty"`
	Attempt       string          `json:"attempt,omitempty"`
	Type          Type            `json:"type"`
	Payload       json.RawMessage `json:"payload,omitempty"`
	TS            time.Time       `json:"ts"`

	// MsgID, when non-empty, is sent as the JetStream Nats-Msg-Id header so
	// the stream deduplicates a republished event within its duplicate window.
	// It is transport metadata and never part of the event envelope.
	MsgID string `json:"-"`
}

// Terminal reports whether e ends its run's event stream.
func (e Event) Terminal() bool { return e.Type == RunFinished || e.Type == RunError }

// Subject is the NATS subject carrying a run's events.
func Subject(runID string) string { return "run." + runID + ".events" }

// Publisher publishes run events.
type Publisher interface {
	Publish(ctx context.Context, e Event) error
}
