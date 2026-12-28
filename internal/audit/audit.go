// Package audit publishes content-free operational records to the AUDIT_EVENTS
// stream: one per finished run, one per control switch change, and one per
// intake that fetched input files from presigned URLs.
//
// A run record is what an auditor needs to answer who ran what, with which
// skills and tools, and how it ended. It deliberately cannot answer what was
// said: the type has no field for message text, tool arguments, tool output or
// file names, and ToolUse carries only the tool's name. The conversation lives
// in the caller's history and the run's journal, never here.
//
// A control record says which switch an operator set or removed, for which
// scope, why, and until when. Its reason is the one operator-supplied string the
// record carries, because the reason is shown to the model and the user; it is
// never interpolated into an error.
//
// An input record says which files one request staged and their plaintext
// digests. It has no field for the presigned URL or its host: the URL is a
// bearer credential.
//
// Invariants:
//   - Every record goes to audit.<tenant key>.<kind>, and a tenant key passes
//     tenancy.ParseKey before it becomes part of a subject or a message ID. The
//     raw tenant id never appears in a record or subject. A global record uses
//     the fixed tenant token "_global".
//   - A run's message ID is run/<run_id>, so a run replayed after a crash
//     leaves one message on the stream rather than two.
//   - A control record's message ID is control/<kv revision>, so retrying the
//     same change cannot duplicate it and two changes cannot collapse into one.
//   - An input record's message ID is input/<run_id>, so a retried intake
//     leaves one record.
//   - An app control's message ID is derived from its tenant key, exact stop
//     record key and seq, never its issuer-scoped JTI, so a re-signed retry
//     dedupes without collapsing commands from different issuers.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/otel/trace"

	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// Schema identifies the record's shape. A consumer that does not understand it
// must skip the record rather than guess.
const Schema = "agent-runtime.audit.run.v1"

// Outcomes a run can end with.
const (
	OutcomeFinished         = "finished"
	OutcomeError            = "error"
	OutcomeCancelled        = "cancelled"
	OutcomeAwaitingApproval = "awaiting_approval"
	OutcomeRefused          = "refused"
)

// RunRecord is one run's content-free audit record.
type RunRecord struct {
	Schema     string      `json:"schema"`
	TenantKey  tenancy.Key `json:"tenant_key"`
	User       string      `json:"user,omitempty"`
	Thread     string      `json:"thread"`
	Run        string      `json:"run"`
	StartedAt  time.Time   `json:"started_at"`
	FinishedAt time.Time   `json:"finished_at"`
	// Outcome is finished, error, cancelled, awaiting_approval or refused.
	Outcome string `json:"outcome"`
	// RefusalReason is the fixed refusal code when Outcome is refused. It
	// carries a bounded reason, never content.
	RefusalReason string `json:"refusal_reason,omitempty"`
	// Models is the set of models the run called, in first-use order.
	Models []string `json:"models,omitempty"`
	// Skills is the set of skills the run activated.
	Skills []SkillUse `json:"skills,omitempty"`
	// Tools is every tool call the run attempted, in call order.
	Tools []ToolUse `json:"tools,omitempty"`
	// Sandbox is the sandbox the run used, or nil when it used none.
	Sandbox *SandboxUse `json:"sandbox,omitempty"`
	// Image is the sandbox image the run last executed tools in.
	Image string `json:"image,omitempty"`
	Label string `json:"label,omitempty"`
	// Space is the verified run token's space. Roles are the roles that token
	// carried: they are claims the runtime enforced, not job titles.
	Space string   `json:"space,omitempty"`
	Roles []string `json:"roles,omitempty"`
	// SkillsVerified is true when every skill bundle's canonical hash was
	// checked against the version the run token approved; false when the
	// runtime used a catalog it did not verify.
	SkillsVerified   bool `json:"skills_verified"`
	PromptTokens     int  `json:"prompt_tokens"`
	CompletionTokens int  `json:"completion_tokens"`
	// OutputsEncrypted is true when a run with an output grant encrypted its
	// exports to the app's recipient. A plaintext delivery is only possible
	// for a tenant in OUTPUT_PLAINTEXT_TENANTS, and the record says so.
	OutputsEncrypted bool `json:"outputs_encrypted"`
	// MaxSteps is the run's step limit at its end: the deployment's default,
	// or the higher budget an activated skill declared (x-runtime.max-steps),
	// capped by MAX_STEPS_CEILING.
	MaxSteps      int    `json:"max_steps,omitempty"`
	EventID       string `json:"event_id"`
	CorrelationID string `json:"correlation_id,omitempty"`
	CausationID   string `json:"causation_id,omitempty"`
	TraceID       string `json:"trace_id,omitempty"`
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
	// Level is the acknowledgement the call required: none, single or double.
	Level string `json:"level"`
	// DoubleAck is true when a destructive call's typed phrase was confirmed.
	DoubleAck bool `json:"double_ack"`
}

// SandboxUse identifies the sandbox a run executed tools in.
type SandboxUse struct {
	Node      string `json:"node"`
	SandboxID string `json:"sandbox_id"`
}

// ControlSchema identifies a control record's shape.
const ControlSchema = "agent-runtime.audit.control.v1"

// The actions a control record reports.
const (
	ActionStop   = "stop"
	ActionResume = "resume"
)

// ControlRecord is one switch change: who did what, for which scope, why, and
// until when. Reason is caller-supplied text and the only free-form content
// this record carries.
type ControlRecord struct {
	Schema string `json:"schema"`
	Action string `json:"action"`
	Kind   string `json:"kind"`
	// Name is the target's qualified name for name-kinded targets, or its id
	// for id-kinded targets. App tenant controls use the command's tenant id;
	// app thread controls use the issuer-scoped internal thread id.
	Name      string      `json:"name,omitempty"`
	Hash      string      `json:"hash,omitempty"`
	Space     string      `json:"space,omitempty"`
	TenantKey tenancy.Key `json:"tenant_key,omitzero"`
	Reason    string      `json:"reason,omitempty"`
	// By names the operator, or the app issuer as "app:<issuer>" for app controls.
	By             string     `json:"by"`
	At             time.Time  `json:"at"`
	Until          *time.Time `json:"until,omitempty"`
	PreviousReason string     `json:"previous_reason,omitempty"`
	EventID        string     `json:"event_id"`
	CorrelationID  string     `json:"correlation_id,omitempty"`
	CausationID    string     `json:"causation_id,omitempty"`
	TraceID        string     `json:"trace_id,omitempty"`
}

// Subject is the NATS subject carrying a tenant's run audit records. key must
// be a well-formed tenant key; Publish checks it before using the result.
func Subject(key tenancy.Key) string { return "audit." + key.String() + ".run" }

// InputSchema identifies an intake record's shape.
const InputSchema = "agent-runtime.audit.input.v1"

// InputRecord is one request's content-free intake record: which run it belonged
// to and what each staged file was. It has no URL and no host field; the
// presigned URL is a bearer credential.
type InputRecord struct {
	Schema        string            `json:"schema"`
	TenantKey     tenancy.Key       `json:"tenant_key"`
	Thread        string            `json:"thread"`
	Run           string            `json:"run"`
	Files         []InputFileRecord `json:"files,omitempty"`
	EventID       string            `json:"event_id"`
	CorrelationID string            `json:"correlation_id,omitempty"`
	CausationID   string            `json:"causation_id,omitempty"`
	TraceID       string            `json:"trace_id,omitempty"`
}

// InputFileRecord is one input that landed in temporary storage. SHA256 is the
// hex digest of the plaintext the sandbox received.
type InputFileRecord struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// InputSubject is the NATS subject carrying a tenant's input audit records.
// PublishInput checks the key before using the result.
func InputSubject(key tenancy.Key) string { return "audit." + key.String() + ".input" }

// ControlSubject is the NATS subject carrying control records for key. The
// zero key is the global scope. PublishControl checks the key before using the
// result.
func ControlSubject(key tenancy.Key) string {
	if key.IsZero() {
		return "audit._global.control"
	}
	return "audit." + key.String() + ".control"
}

// Publish writes rec to the tenant's audit subject with Nats-Msg-Id
// run/<run_id>. The message ID makes a republished record a no-op, so a run
// that is retried after a crash still produces exactly one message.
func Publish(ctx context.Context, js jetstream.JetStream, rec RunRecord) error {
	if err := validateTenantKey(rec.TenantKey); err != nil {
		return fmt.Errorf("audit: publish: tenant key: %w", err)
	}
	if !natsx.ValidID(rec.Run) {
		return fmt.Errorf("audit: publish: run: %w", natsx.ErrInvalidID)
	}
	fillAuditIDs(ctx, &rec.CorrelationID, &rec.TraceID)
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("audit: encode run %s: %w", rec.Run, err)
	}
	if err := publishMsg(ctx, js, Subject(rec.TenantKey), data, "run/"+rec.Run); err != nil {
		return fmt.Errorf("audit: publish run %s: %w", rec.Run, err)
	}
	return nil
}

// PublishInput writes one intake record to the tenant's input subject with
// Nats-Msg-Id input/<run_id>, so a retried intake leaves one record. Every
// identifier that reaches the subject or message ID is validated first; the
// record carries no URL.
func PublishInput(ctx context.Context, js jetstream.JetStream, rec InputRecord) error {
	if err := validateTenantKey(rec.TenantKey); err != nil {
		return fmt.Errorf("audit: publish input: tenant key: %w", err)
	}
	if !natsx.ValidID(rec.Thread) {
		return fmt.Errorf("audit: publish input: thread: %w", natsx.ErrInvalidID)
	}
	if !natsx.ValidID(rec.Run) {
		return fmt.Errorf("audit: publish input: run: %w", natsx.ErrInvalidID)
	}
	fillAuditIDs(ctx, &rec.CorrelationID, &rec.TraceID)
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("audit: encode input for run %s: %w", rec.Run, err)
	}
	if err := publishMsg(ctx, js, InputSubject(rec.TenantKey), data, "input/"+rec.Run); err != nil {
		return fmt.Errorf("audit: publish input for run %s: %w", rec.Run, err)
	}
	return nil
}

// PublishControl writes rec to the control subject for its scope with
// Nats-Msg-Id control/<revision>, where revision is the control store's
// revision of the change. The message ID makes a republished record a no-op
// without collapsing two distinct changes.
func PublishControl(ctx context.Context, js jetstream.JetStream, rec ControlRecord, revision uint64) error {
	if !rec.TenantKey.IsZero() {
		if err := validateTenantKey(rec.TenantKey); err != nil {
			return fmt.Errorf("audit: publish control: tenant key: %w", err)
		}
	}
	switch rec.Action {
	case ActionStop, ActionResume:
	default:
		return fmt.Errorf("audit: publish control: unknown action %q", rec.Action)
	}
	if revision == 0 {
		return errors.New("audit: publish control: revision is zero")
	}
	fillAuditIDs(ctx, &rec.CorrelationID, &rec.TraceID)
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("audit: encode control %s: %w", rec.Action, err)
	}
	msgID := fmt.Sprintf("control/%d", revision)
	if err := publishMsg(ctx, js, ControlSubject(rec.TenantKey), data, msgID); err != nil {
		return fmt.Errorf("audit: publish control %s: %w", rec.Action, err)
	}
	return nil
}

// PublishAppControl writes an applied or repeated app stop or resume with a
// Nats-Msg-Id derived from the stored command identity. The tenant key includes
// the issuer, so issuer-scoped JTIs cannot collide across tenants and changing
// only the JTI on a same-seq retry does not change the dedupe identity.
func PublishAppControl(ctx context.Context, js jetstream.JetStream, rec ControlRecord, stopKey string, seq uint64) error {
	if err := validateTenantKey(rec.TenantKey); err != nil {
		return fmt.Errorf("audit: publish app control: tenant key: %w", err)
	}
	switch rec.Action {
	case ActionStop, ActionResume:
	default:
		return fmt.Errorf("audit: publish app control: unknown action %q", rec.Action)
	}
	if stopKey == "" {
		return errors.New("audit: publish app control: stop key is required")
	}
	if !appcontrols.ValidateStopKeyShape(stopKey) {
		return errors.New("audit: publish app control: invalid stop key")
	}
	if seq == 0 {
		return errors.New("audit: publish app control: seq is zero")
	}
	fillAuditIDs(ctx, &rec.CorrelationID, &rec.TraceID)
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("audit: encode app control %s: %w", rec.Action, err)
	}
	msgID := appControlMessageID(rec.TenantKey.String(), stopKey, seq)
	if err := publishMsg(ctx, js, ControlSubject(rec.TenantKey), data, msgID); err != nil {
		return fmt.Errorf("audit: publish app control %s: %w", rec.Action, err)
	}
	return nil
}

// appControlMessageID hashes unambiguous length-prefixed fields: tenant key,
// exact stop record key and decimal seq. Each string is prefixed by its uint64
// big-endian byte length, matching the runtime's other SHA-256 idempotency IDs.
func appControlMessageID(tenantKey, stopKey string, seq uint64) string {
	h := sha256.New()
	field := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		_, _ = h.Write(n[:])
		_, _ = h.Write([]byte(s))
	}
	field(tenantKey)
	field(stopKey)
	field(strconv.FormatUint(seq, 10))
	return "appcontrol/" + hex.EncodeToString(h.Sum(nil)[:16])
}

// SignalSchema identifies a run-signal anomaly record's shape (§17).
const SignalSchema = "agent-runtime.audit.signal.v1"

// The outcomes a signal record reports: signals dropped at the cutoff, dropped
// after the signals capability was removed, an app's STALE answer (a runtime
// fault), and a signal refused because the per-run seq is exhausted.
const (
	SignalExpired       = "expired"
	SignalCapabilityOff = "capability_off"
	SignalStale         = "stale"
	SignalSeqExhausted  = "seq_exhausted"
)

// SignalRecord is one run-signal anomaly: which run, what happened and how
// many signals it covered. It has no field for a signal body: no tool, no
// arguments, no label, no confirmation phrase.
type SignalRecord struct {
	Schema    string      `json:"schema"`
	TenantKey tenancy.Key `json:"tenant_key"`
	Run       string      `json:"run"`
	Outcome   string      `json:"outcome"`
	// Kinds lists the dropped or refused signals' kinds, in queue order.
	Kinds         []string  `json:"kinds,omitempty"`
	Count         int       `json:"count"`
	At            time.Time `json:"at"`
	EventID       string    `json:"event_id"`
	CorrelationID string    `json:"correlation_id,omitempty"`
	TraceID       string    `json:"trace_id,omitempty"`
}

// SignalSubject is the NATS subject carrying a tenant's signal records.
func SignalSubject(key tenancy.Key) string { return "audit." + key.String() + ".signal" }

// PublishSignal writes rec to the tenant's signal subject with Nats-Msg-Id
// signal/<event id>, so a retried publish of the same record leaves one
// message. The event id must be a valid id.
func PublishSignal(ctx context.Context, js jetstream.JetStream, rec SignalRecord) error {
	if err := validateTenantKey(rec.TenantKey); err != nil {
		return fmt.Errorf("audit: publish signal: tenant key: %w", err)
	}
	if !natsx.ValidID(rec.Run) {
		return fmt.Errorf("audit: publish signal: run: %w", natsx.ErrInvalidID)
	}
	if !natsx.ValidID(rec.EventID) {
		return fmt.Errorf("audit: publish signal: event id: %w", natsx.ErrInvalidID)
	}
	switch rec.Outcome {
	case SignalExpired, SignalCapabilityOff, SignalStale, SignalSeqExhausted:
	default:
		return errors.New("audit: publish signal: unknown outcome")
	}
	rec.Schema = SignalSchema
	fillAuditIDs(ctx, &rec.CorrelationID, &rec.TraceID)
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("audit: encode signal record: %w", err)
	}
	if err := publishMsg(ctx, js, SignalSubject(rec.TenantKey), data, "signal/"+rec.EventID); err != nil {
		return fmt.Errorf("audit: publish signal record: %w", err)
	}
	return nil
}

// validateTenantKey checks that key is a well-formed tenant key read back or
// derived before it becomes part of a subject or message ID.
func validateTenantKey(key tenancy.Key) error {
	_, err := tenancy.ParseKey(key.String())
	return err
}

// publishMsg publishes data to subject with the W3C trace context in ctx as a
// message header and msgID for JetStream deduplication.
func publishMsg(ctx context.Context, js jetstream.JetStream, subject string, data []byte, msgID string) error {
	msg := nats.NewMsg(subject)
	msg.Data = data
	natsx.InjectTrace(ctx, msg.Header)
	_, err := js.PublishMsg(ctx, msg, jetstream.WithMsgID(msgID))
	return err
}

// fillAuditIDs sets the record's correlation and trace ids from ctx when the
// caller has not already chosen them.
func fillAuditIDs(ctx context.Context, correlationID, traceID *string) {
	if *correlationID == "" {
		*correlationID = telemetry.CorrelationFrom(ctx)
	}
	if *traceID == "" && ctx != nil {
		if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
			*traceID = sc.TraceID().String()
		}
	}
}
