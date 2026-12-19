package appfake

import (
	"fmt"
	"strings"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
)

// commandLife is the contract's longest command lifetime (README §9, §10).
const commandLife = 300

// ControlSpec names one control command for Control. Only the decision's own
// members are named here; the envelope (iss, aud, jti, iat, exp) is the fake's.
type ControlSpec struct {
	Tenant string
	Action string
	Target appauth.ControlTarget
	Reason string
	// DurationSeconds is a timed stop's length; zero means until resumed.
	DurationSeconds int64
	// Decided is when the app made the decision; zero means now.
	Decided time.Time
	// Seq, when non-zero, is used as is: the app's outbox re-signs one decision
	// with the same seq and decided time. Zero takes the next seq of the
	// command's scope.
	Seq uint64
}

// ApprovalSpec names one approval command for Approval (README §9).
type ApprovalSpec struct {
	Tenant, Thread, MJTI, Run, Approval, ActionHash, Approver string
	// Decision is approve or reject; empty means approve.
	Decision string
	// Confirmation is a destructive tool's typed phrase; empty otherwise.
	Confirmation string
}

// Control signs a control command with the next seq of its scope and returns
// it with the seq it carries. The scope is the contract's: one counter per
// (issuer, tenant, target) for stop, resume and the other target actions, so a
// resume follows its stop; for cancel_run one counter per (issuer, tenant,
// thread, mjti), never shared with that thread's stop and resume (§10a).
func (k *App) Control(c ControlSpec) (string, uint64) {
	now := k.now()
	decided := c.Decided
	if decided.IsZero() {
		decided = now
	}

	k.mu.Lock()
	if k.seqs == nil {
		k.seqs = make(map[string]uint64)
	}
	scope := k.seqScope(c)
	seq := c.Seq
	if seq == 0 {
		seq = k.seqs[scope] + 1
	}
	k.seqs[scope] = max(k.seqs[scope], seq)
	k.cmds++
	jti := fmt.Sprintf("ctl_%d_%d", now.UnixNano(), k.cmds)
	k.mu.Unlock()

	raw := k.SignControl(map[string]any{
		"tenant":           c.Tenant,
		"action":           c.Action,
		"target":           targetClaims(c.Target),
		"reason":           c.Reason,
		"seq":              seq,
		"decided":          decided.Unix(),
		"duration_seconds": c.DurationSeconds,
		"jti":              jti,
		"iat":              now.Unix(),
		"exp":              now.Unix() + commandLife,
	})
	return raw, seq
}

// Approval signs an approval command with a fresh jti and a 300 s life, as the
// app's outbox signs (and re-signs) one decision.
func (k *App) Approval(a ApprovalSpec) string {
	now := k.now()
	decision := a.Decision
	if decision == "" {
		decision = "approve"
	}
	k.mu.Lock()
	k.cmds++
	jti := fmt.Sprintf("apv_%d_%d", now.UnixNano(), k.cmds)
	k.mu.Unlock()
	return k.SignApproval(map[string]any{
		"tenant":       a.Tenant,
		"thread":       a.Thread,
		"mjti":         a.MJTI,
		"run":          a.Run,
		"approval":     a.Approval,
		"action_hash":  a.ActionHash,
		"approver":     a.Approver,
		"decision":     decision,
		"confirmation": a.Confirmation,
		"jti":          jti,
		"iat":          now.Unix(),
		"exp":          now.Unix() + commandLife,
	})
}

// seqScope is the key of c's seq counter. The caller holds k.mu.
func (k *App) seqScope(c ControlSpec) string {
	t := c.Target
	if c.Action == "cancel_run" {
		return strings.Join([]string{"cancel", k.opts.Iss, c.Tenant, t.ID, t.MJTI}, "\x00")
	}
	return strings.Join([]string{"target", k.opts.Iss, c.Tenant, t.Kind, t.ID, t.Name, t.Hash, t.Space, t.Person, t.ConnectionID}, "\x00")
}

// targetClaims is the wire form of t: kind and every member that is set, so a
// target carries only the members its shape allows.
func targetClaims(t appauth.ControlTarget) map[string]any {
	out := map[string]any{"kind": t.Kind}
	for name, value := range map[string]string{
		"id": t.ID, "name": t.Name, "hash": t.Hash, "space": t.Space,
		"mjti": t.MJTI, "person": t.Person, "connection_id": t.ConnectionID,
	} {
		if value != "" {
			out[name] = value
		}
	}
	return out
}
