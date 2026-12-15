// Package audit publishes one content-free record per finished run to the
// AUDIT_EVENTS stream.
//
// A record is what an auditor needs to answer who ran what, with which skills
// and tools, and how it ended. It deliberately cannot answer what was said:
// the type has no field for message text, tool arguments, tool output or file
// names, and ToolUse carries only the tool's name. The conversation lives in
// the caller's history and the run's journal, never here.
//
// Invariants:
//   - Every record goes to audit.<tenant>.run, and tenant and run pass
//     natsx.ValidID before either becomes part of a subject or a message ID.
//   - A run's message ID is run/<run_id>, so a run replayed after a crash
//     leaves one message on the stream rather than two.
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
)

// Schema identifies the record's shape. A consumer that does not understand it
// must skip the record rather than guess.
const Schema = "agent-runtime.audit.run.v1"

// Outcomes a run can end with.
const (
	OutcomeFinished  = "finished"
	OutcomeError     = "error"
	OutcomeCancelled = "cancelled"
)

// RunRecord is one run's content-free audit record.
type RunRecord struct {
	Schema     string    `json:"schema"`
	Tenant     string    `json:"tenant"`
	User       string    `json:"user,omitempty"`
	Thread     string    `json:"thread"`
	Run        string    `json:"run"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	// Outcome is finished, error or cancelled.
	Outcome string `json:"outcome"`
	// Models is the set of models the run called, in first-use order.
	Models []string `json:"models,omitempty"`
	// Skills is the set of skills the run activated.
	Skills []SkillUse `json:"skills,omitempty"`
	// Tools is every tool call the run attempted, in call order.
	Tools []ToolUse `json:"tools,omitempty"`
	// Sandbox is the sandbox the run used, or nil when it used none.
	Sandbox          *SandboxUse `json:"sandbox,omitempty"`
	Label            string      `json:"label,omitempty"`
	PromptTokens     int         `json:"prompt_tokens"`
	CompletionTokens int         `json:"completion_tokens"`
}

// SkillUse names an activated skill and the hash of the content the run used,
// so an auditor can tell which immutable version ran.
type SkillUse struct {
	Name        string `json:"name"`
	ContentHash string `json:"content_hash"`
}

// ToolUse names one tool call. It records the tool's name and kind, whether the
// result was an error, and the approval outcome; it does not record the
// arguments or the result.
type ToolUse struct {
	Name string `json:"name"`
	Kind string `json:"kind,omitempty"`
	// IsError is true when the model received an error result.
	IsError bool `json:"is_error,omitempty"`
	// Approval is none, approved, denied or timeout.
	Approval string `json:"approval"`
}

// SandboxUse identifies the sandbox a run executed tools in.
type SandboxUse struct {
	Node      string `json:"node"`
	SandboxID string `json:"sandbox_id"`
}

// Subject is the NATS subject carrying a tenant's audit records. tenant must
// pass natsx.ValidID; Publish checks it before using the result.
func Subject(tenant string) string { return "audit." + tenant + ".run" }

// Publish writes rec to the tenant's audit subject with Nats-Msg-Id
// run/<run_id>. The message ID makes a republished record a no-op, so a run
// that is retried after a crash still produces exactly one message.
func Publish(ctx context.Context, js jetstream.JetStream, rec RunRecord) error {
	if !natsx.ValidID(rec.Tenant) {
		return fmt.Errorf("audit: publish: tenant: %w", natsx.ErrInvalidID)
	}
	if !natsx.ValidID(rec.Run) {
		return fmt.Errorf("audit: publish: run: %w", natsx.ErrInvalidID)
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("audit: encode run %s: %w", rec.Run, err)
	}
	if _, err := js.Publish(ctx, Subject(rec.Tenant), data, jetstream.WithMsgID("run/"+rec.Run)); err != nil {
		return fmt.Errorf("audit: publish run %s: %w", rec.Run, err)
	}
	return nil
}
