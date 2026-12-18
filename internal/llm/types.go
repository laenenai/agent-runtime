// Package llm is the runtime's client for OpenAI-compatible chat completion
// endpoints. In production that endpoint is LiteLLM, which fronts local and
// public models; the runtime's model gateway decides which model alias a run
// may use, and this package only speaks the wire protocol.
//
// Invariant: the API key never appears in an error, a log line or a returned
// value. Errors carry the HTTP status and a bounded excerpt of the response
// body only.
package llm

import (
	"context"
	"encoding/json"
)

// Message is one chat message. Role is "system", "user", "assistant" or
// "tool". An assistant message may carry ToolCalls; a tool message answers
// the call named by ToolCallID.
//
// Label is the message's data-classification level. It is conversation
// metadata the runtime keeps with the message (to size the run's label), not
// part of the wire request: the client encodes only Role, Content, ToolCalls
// and ToolCallID for the model.
type Message struct {
	Role       string
	Content    string
	ToolCalls  []ToolCall
	ToolCallID string
	Label      string
}

// ToolCall is a model's request to run a tool. Arguments is the raw JSON
// object the model produced; it is untrusted and may be malformed.
type ToolCall struct {
	ID        string
	Name      string
	Arguments json.RawMessage
}

// ToolSpec describes a tool to the model. Parameters is a JSON Schema object.
type ToolSpec struct {
	Name        string
	Description string
	Parameters  json.RawMessage
}

// Metadata is the LiteLLM metadata object every model call carries. It names
// the app and a keyed tenancy tag and nothing else (never a tenant, person,
// thread or run id, and never the tn_ tenancy key).
type Metadata struct {
	App     string `json:"app"`
	Tenancy string `json:"tenancy"`
}

// CompletionRequest is one chat completion call. APIKey overrides the client's
// deployment key for this call only; it is never logged or put in an error.
type CompletionRequest struct {
	Model    string
	Messages []Message
	Tools    []ToolSpec
	APIKey   string
	Metadata Metadata
}

// Usage is the token accounting the endpoint reported.
type Usage struct {
	PromptTokens     int
	CompletionTokens int
}

// Completion is the fully accumulated result of a streamed call.
type Completion struct {
	Message      Message
	FinishReason string
	Usage        Usage
}

// Delta is one streamed increment: either text, or a fragment of a tool
// call's arguments (ToolCallIndex identifies the call; ToolCallID and
// ToolName are set on the fragment that first names it).
type Delta struct {
	Text          string
	ToolCallIndex int
	ToolCallID    string
	ToolName      string
	ArgsFragment  string
}

// Client streams chat completions. onDelta is called synchronously, in
// order, for every increment; the returned Completion is the accumulation of
// all of them.
type Client interface {
	Stream(ctx context.Context, req CompletionRequest, onDelta func(Delta)) (Completion, error)
}
