package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// The continuation's refusals (README §9a, §18). Each is a FailedPrecondition
// with a fixed message whose prefix is the contract's code.
var (
	ErrContinuationExpired = errors.New("continuation_expired: the held run can no longer be continued")
	ErrApprovalMismatch    = errors.New("approval_mismatch: the approval does not match the held action")
	ErrLabelAboveCeiling   = errors.New("label_above_ceiling: the held run's label is above the thread's ceiling")
	ErrToolNotAllowed      = errors.New("tool_not_allowed: the held action's tool is no longer allowed")
)

// continuationStepID names the held action's tool step in the continuation's
// event stream; the loop's own steps are m<n> and t<n>-<j>.
const continuationStepID = "h1"

// heldSiblingResult answers a tool call of the held assistant turn that never
// ran because the run was held before it (the model may ask again).
const heldSiblingResult = "not run: the run was held awaiting approval before this call; ask again if it is still needed"

// afterContinuationClaimForTest is invoked inside the continuation's claim
// step after Claim succeeded. It exists only for the test binary.
var afterContinuationClaimForTest func() error

// Continuation is what a run continuing a held run carries (§9a). The gateway
// fills it after verifying the message token and the approval command and
// after RunSignals/Transition moved the held approval to decided.
type Continuation struct {
	PrevRunID  string `json:"prev_run_id"`
	ApprovalID string `json:"approval_id"`
	ActionHash string `json:"action_hash"`
	// Decision is "approve" or "reject". Approver is the app's opaque keyed id
	// as signed; it is never logged or used as a label.
	Decision   string `json:"decision"`
	Approver   string `json:"approver,omitempty"`
	CommandJTI string `json:"command_jti,omitempty"`
}

// validate checks every value that reaches a key or the held-state store.
func (c *Continuation) validate() error {
	switch {
	case !natsx.ValidID(c.PrevRunID), !natsx.ValidID(c.ApprovalID):
		return natsx.ErrInvalidID
	case c.Decision != "approve" && c.Decision != "reject":
		return errors.New("agent: continuation decision is not approve or reject")
	case c.ActionHash == "":
		return errors.New("agent: continuation has no action hash")
	}
	return nil
}

// ResumeChecker re-checks a held action before a continuation may run it.
// R3: the app's stops for the held tool and its (Skill, SkillHash).
// R4: GetRunContext resume mode (allowed_tools, context_revoked); R2: GetStatus.
type ResumeChecker interface {
	CheckResume(ctx context.Context, st heldstate.State, sc appcontrols.RunScope) error
}

// AppResumeChecker is the R3 ResumeChecker: the authoritative app-control
// records for the held tool and the skill it came from. A stop of either
// answers ErrToolNotAllowed; a read failure is returned as is (fail closed).
// Run-scoped stops (tenant, thread, space) are left to the run's start check.
type AppResumeChecker struct {
	Controls *appcontrols.Store
}

// CheckResume implements ResumeChecker.
func (c AppResumeChecker) CheckResume(ctx context.Context, st heldstate.State, sc appcontrols.RunScope) error {
	if c.Controls == nil {
		return nil
	}
	sc.Tools = []string{st.Tool}
	sc.Skills = heldSkills(st)
	stop, stopped, err := c.Controls.CheckRun(ctx, sc, time.Now().UTC())
	if err != nil {
		return err
	}
	if stopped && (stop.Kind == "tool" || stop.Kind == "skill") {
		return ErrToolNotAllowed
	}
	return nil
}

// heldSkills is the skill the held action came from, if any.
func heldSkills(st heldstate.State) []appcontrols.SkillRef {
	if st.Skill == "" {
		return nil
	}
	return []appcontrols.SkillRef{{Name: st.Skill, Hash: st.SkillHash}}
}

// claimDecision is the journaled answer of the claim step. Expired is a value,
// so losing the claim ends the run instead of retrying the step forever.
type claimDecision struct {
	State   heldstate.State `json:"state"`
	Expired bool            `json:"expired,omitempty"`
}

// continueHeld runs the continuation's start (§9a, R2-4, R3-4): claim the held
// state with this run's id, re-check stops, the ceiling and the cancel record
// right before the held action, run (or reject) the held action, release the
// state and end the previous run's record. It returns the history the loop
// carries on from. A failed re-check gives the claim back and stops the run;
// losing the claim fails the run with continuation_expired.
func (d *durableRun) continueHeld(c *Continuation) ([]llm.Message, error) {
	if d.w.JS == nil || d.w.Keys == nil {
		return nil, restate.TerminalErrorf("agent: held state store is not configured")
	}
	claimed, err := restate.Run(d.ctx, func(rc restate.RunContext) (claimDecision, error) {
		cctx, cancel := context.WithTimeout(rc, heldStoreTimeout)
		defer cancel()
		store, err := openHeldStore(cctx, d.w.JS, d.w.Keys, d.tenantKey)
		if err != nil {
			return claimDecision{}, err
		}
		st, err := store.Claim(cctx, d.threadID, c.PrevRunID, d.runID, time.Now())
		if errors.Is(err, heldstate.ErrExpired) {
			return claimDecision{Expired: true}, nil
		}
		if err != nil {
			return claimDecision{}, err
		}
		if afterContinuationClaimForTest != nil {
			if err := afterContinuationClaimForTest(); err != nil {
				return claimDecision{}, err
			}
		}
		return claimDecision{State: st}, nil
	})
	if err != nil {
		return nil, fmt.Errorf("agent: claim held state: %w", err)
	}
	if claimed.Expired {
		return nil, restate.ToTerminalError(ErrContinuationExpired)
	}
	st := claimed.State
	actionHash, hashErr := appauth.ActionHash(st.Tool, st.Arguments)
	if st.PrevRunID != c.PrevRunID || st.ApprovalID != c.ApprovalID ||
		st.ActionHash != c.ActionHash || hashErr != nil || actionHash != st.ActionHash {
		// The gateway checked these against Peek; a state that changed in
		// between is not this approval's. Give the claim back.
		if err := d.unclaimHeld(c.PrevRunID); err != nil {
			return nil, err
		}
		return nil, restate.ToTerminalError(ErrApprovalMismatch)
	}
	call, siblings, ok := heldCall(st)
	if !ok {
		if err := d.unclaimHeld(c.PrevRunID); err != nil {
			return nil, err
		}
		return nil, restate.ToTerminalError(ErrContinuationExpired)
	}

	// The held run's label is the continuation's starting label, and its
	// approvals count across the chain (§9a.7, §9a.8).
	d.runLabel = st.Label
	d.label = st.Label.Level
	d.approvals = st.Approvals
	d.transcript = append([]llm.Message(nil), st.Messages...)

	if err := d.recheckHeld(c.PrevRunID, st); err != nil {
		return nil, err
	}

	d.heldDecision = &heldDecision{callID: call.ID, approved: c.Decision == "approve"}
	if _, err := d.Tool(continuationStepID, call); err != nil {
		return nil, err
	}
	for _, sib := range siblings {
		d.appendToolMessage(sib, tools.Result{IsError: true, Content: heldSiblingResult})
	}
	if _, err := restate.Run(d.ctx, func(rc restate.RunContext) (struct{}, error) {
		cctx, cancel := context.WithTimeout(rc, heldStoreTimeout)
		defer cancel()
		store, err := openHeldStore(cctx, d.w.JS, d.w.Keys, d.tenantKey)
		if err != nil {
			return struct{}{}, err
		}
		return struct{}{}, store.Release(cctx, d.threadID, c.PrevRunID, d.runID)
	}); err != nil {
		return nil, fmt.Errorf("agent: release held state: %w", err)
	}
	if d.w.Records != nil {
		// The held run continued once and is over: GetRunStatus answers ended
		// and the hold sweeper no longer lists it.
		if _, err := restate.Run(d.ctx, func(rc restate.RunContext) (bool, error) {
			return d.w.Records.SetState(rc, d.tenantKey, c.PrevRunID, runrecord.StateHeld, runrecord.StateFinished)
		}); err != nil {
			return nil, fmt.Errorf("agent: end held run record: %w", err)
		}
	}
	return append([]llm.Message(nil), d.transcript...), nil
}

// recheckHeld is the re-check immediately before the held action (R3-4): an
// operator or app stop of the held tool or its skill, the held label against
// the thread's current ceiling, and the cancel record of this run's mjti (or
// its thread's end_thread tombstone). Any failure gives the claim back, so the
// held action stays claimable, and ends the run stopped or cancelled.
func (d *durableRun) recheckHeld(prevRun string, st heldstate.State) error {
	fail := func(stop error) error {
		if err := d.unclaimHeld(prevRun); err != nil {
			return err
		}
		return stop
	}
	if sw, stopped, err := d.stopped(controls.KindTool, st.Tool); err != nil {
		return err
	} else if stopped {
		d.operatorStopped = true
		return fail(restate.TerminalErrorf("tool stopped: %s", sw.Reason))
	}
	if st.Skill != "" {
		if sw, stopped, err := d.stopped(controls.KindSkill, st.Skill); err != nil {
			return err
		} else if stopped {
			d.operatorStopped = true
			return fail(restate.TerminalErrorf("skill stopped: %s", sw.Reason))
		}
	}
	if d.appThread {
		decision, err := d.checkAppControls(d.appRunScope([]string{st.Tool}, heldSkills(st)))
		if err != nil {
			return err
		}
		if decision.Unavailable {
			return fail(&appStop{reason: stopControlsUnavailable})
		}
		if decision.Stopped {
			return fail(&appStop{reason: stopAppStopped})
		}
		effective, err := d.effectiveSettings()
		if err != nil {
			return err
		}
		if !effective.Ceiling.Covers(st.Label) {
			return fail(&appStop{reason: stopPolicy})
		}
	}
	cancelled, err := d.checkCancelled()
	if err != nil {
		if _, stopped := stopReasonOf(err); stopped {
			return fail(err)
		}
		return err
	}
	if cancelled {
		return fail(errCancelled)
	}
	if _, ok := d.w.Registry.Lookup(st.Tool); !ok {
		return fail(&appStop{reason: stopPolicy})
	}
	return nil
}

// unclaimHeld gives this run's claim on the held state back in a journaled
// step.
func (d *durableRun) unclaimHeld(prevRun string) error {
	if _, err := restate.Run(d.ctx, func(rc restate.RunContext) (struct{}, error) {
		cctx, cancel := context.WithTimeout(rc, heldStoreTimeout)
		defer cancel()
		store, err := openHeldStore(cctx, d.w.JS, d.w.Keys, d.tenantKey)
		if err != nil {
			return struct{}{}, err
		}
		return struct{}{}, store.Unclaim(cctx, d.threadID, prevRun, d.runID)
	}); err != nil {
		return fmt.Errorf("agent: unclaim held state: %w", err)
	}
	return nil
}

// heldCall finds the held tool call in the held transcript: the last
// assistant turn's call whose action hash is the held one and that has no
// result yet. The call runs with the stored arguments, exactly as hashed.
// siblings are that turn's other calls still without a result.
func heldCall(st heldstate.State) (llm.ToolCall, []llm.ToolCall, bool) {
	answered := make(map[string]bool)
	for i := len(st.Messages) - 1; i >= 0; i-- {
		msg := st.Messages[i]
		if msg.Role == "tool" {
			answered[msg.ToolCallID] = true
			continue
		}
		if msg.Role != "assistant" || len(msg.ToolCalls) == 0 {
			continue
		}
		var (
			found    llm.ToolCall
			ok       bool
			siblings []llm.ToolCall
		)
		for _, call := range msg.ToolCalls {
			if answered[call.ID] {
				continue
			}
			if !ok && call.Name == st.Tool {
				args := call.Arguments
				if len(args) == 0 || !json.Valid(args) {
					args = json.RawMessage(`{}`)
				}
				if hash, err := appauth.ActionHash(call.Name, args); err == nil && hash == st.ActionHash {
					found = llm.ToolCall{ID: call.ID, Name: st.Tool, Arguments: append(json.RawMessage(nil), st.Arguments...)}
					ok = true
					continue
				}
			}
			siblings = append(siblings, call)
		}
		return found, siblings, ok
	}
	return llm.ToolCall{}, nil, false
}

// heldDecision is the continuation's decision on the held call: Tool applies
// it instead of asking for approval again.
type heldDecision struct {
	callID   string
	approved bool
}

// takeHeldDecision returns and clears the continuation's decision when call is
// the held call.
func (d *durableRun) takeHeldDecision(call llm.ToolCall) *heldDecision {
	if d.heldDecision == nil || d.heldDecision.callID != call.ID {
		return nil
	}
	held := d.heldDecision
	d.heldDecision = nil
	return held
}
