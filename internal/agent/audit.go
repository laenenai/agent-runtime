package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// auditState is what a run accumulates for its audit record. It holds names,
// counts and outcomes only: there is no field here for text, arguments,
// results or paths, so no code path can accidentally add content.
type auditState struct {
	models           []string
	skills           []audit.SkillUse
	tools            []audit.ToolUse
	sandbox          *audit.SandboxUse
	sandboxImage     string
	promptTokens     int
	completionTokens int
}

// recordModel counts one completed model call.
func (d *durableRun) recordModel(c llm.Completion) {
	if !containsString(d.audit.models, d.model) {
		d.audit.models = append(d.audit.models, d.model)
	}
	d.audit.promptTokens += c.Usage.PromptTokens
	d.audit.completionTokens += c.Usage.CompletionTokens
}

// recordSkill notes one activated skill and its content hash. Activating the
// same skill twice records it once.
func (d *durableRun) recordSkill(skill skills.Skill) {
	use := audit.SkillUse{Name: skill.Name, ContentHash: skillContentHash(skill)}
	for _, seen := range d.audit.skills {
		if seen.Name == use.Name {
			return
		}
	}
	d.audit.skills = append(d.audit.skills, use)
}

// recordToolUse notes one attempted tool call. kind is empty for a name the
// registry does not know; the model still tried it. level is the approval level
// the call required and doubleAck records that its phrase was confirmed.
func (d *durableRun) recordToolUse(name, kind string, isError bool, approval, level string, doubleAck bool) {
	d.audit.tools = append(d.audit.tools, audit.ToolUse{
		Name:      name,
		Kind:      kind,
		IsError:   isError,
		Approval:  approval,
		Level:     level,
		DoubleAck: doubleAck,
	})
}

// noteSandbox records the sandbox's identity. The node is known only after the
// first operation has ensured the session, so this is called again once the
// tool returns.
func (d *durableRun) noteSandbox(sb tools.Sandbox) {
	if d.audit.sandbox == nil {
		d.audit.sandbox = &audit.SandboxUse{SandboxID: d.sandboxID}
	}
	if d.image != "" {
		d.audit.sandboxImage = d.image
	}
	if assigned, ok := sb.(interface{ NodeID() string }); ok {
		d.audit.sandbox.Node = assigned.NodeID()
	}
}

// auditRecord is the run's content-free record for one outcome.
func (d *durableRun) auditRecord(outcome string, finishedAt time.Time) audit.RunRecord {
	rec := audit.RunRecord{
		Schema:           audit.Schema,
		TenantKey:        d.tenantKey,
		User:             d.user,
		Thread:           d.threadID,
		Run:              d.runID,
		StartedAt:        d.startedAt,
		FinishedAt:       finishedAt,
		Outcome:          outcome,
		Models:           append([]string(nil), d.audit.models...),
		Skills:           append([]audit.SkillUse(nil), d.audit.skills...),
		Tools:            append([]audit.ToolUse(nil), d.audit.tools...),
		Label:            d.label,
		Space:            d.space,
		Roles:            append([]string(nil), d.roles...),
		SkillsVerified:   d.skillsVerified,
		PromptTokens:     d.audit.promptTokens,
		CompletionTokens: d.audit.completionTokens,
		OutputsEncrypted: d.outputGrant != nil && d.outputs != nil && d.outputs.Encrypts(*d.outputGrant, d.tenant),
		Image:            d.audit.sandboxImage,
		MaxSteps:         d.maxSteps,
		EventID:          "run/" + d.runID,
		CorrelationID:    d.correlationID(),
		CausationID:      d.lastEventID,
		TraceID:          traceIDFromContext(d.ctx),
	}
	if d.audit.sandbox != nil {
		sandbox := *d.audit.sandbox
		rec.Sandbox = &sandbox
	}
	return rec
}

// publishAudit writes the record once, inside a Restate step. A replayed run
// returns the journaled step instead of publishing again; the message ID makes
// a publish that was sent but not journaled a no-op as well.
func (w *RunWorkflow) publishAudit(ctx restate.Context, rec audit.RunRecord) error {
	if w.Audit == nil {
		return restate.ToTerminalError(errors.New("agent: no audit stream configured"))
	}
	return restate.RunVoid(ctx, func(rc restate.RunContext) error {
		if err := audit.Publish(rc, w.Audit, rec); err != nil {
			return fmt.Errorf("agent: publish audit: %w", err)
		}
		return nil
	})
}

// skillContentHash hashes the canonical parsed skill: its name, description,
// metadata, allowed tools and body. It identifies the version the run used
// without putting any of that content in the record.
func skillContentHash(skill skills.Skill) string {
	raw, err := json.Marshal(skill)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
