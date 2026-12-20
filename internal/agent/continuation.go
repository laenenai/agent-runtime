package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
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

// beforeContinuationClaimForTest is invoked inside the claim step before
// Claim; beforeHeldActionForTest after the re-check, before the held tool
// step. Both exist only for the test binary.
var (
	beforeContinuationClaimForTest func()
	beforeHeldActionForTest        func()
)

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
// state with this run's id, re-check the issuer, stops, the ceiling and the
// cancel record right before the held action, run (or reject) the held action,
// release the state and end the previous run's record. It returns the history
// the loop carries on from and the tool messages that answer the held
// assistant turn (the held call's result, then a "not run" result for each
// sibling call), which lead the run's new messages.
//
// Every exit that ends the run after the claim goes through one cleanup: if
// the held action was never attempted the claim is given back (the action
// stays claimable by a later continuation); once it was attempted the held
// state is released (consumed, never reusable) and the previous run's record
// ends. Losing the claim fails the run with continuation_expired.
func (d *durableRun) continueHeld(c *Continuation) ([]llm.Message, []llm.Message, error) {
	if d.w.JS == nil || d.w.Keys == nil {
		return nil, nil, restate.TerminalErrorf("agent: held state store is not configured")
	}
	// The continuation's decision is a claim, not a fact, even though
	// Thread/Send now takes only a signed apigw caller (Task 16d): the
	// approval record (written only by RunSignals) must say the same before
	// anything runs (Task 16b, K1, kept as defence in depth). The
	// check comes before the claim, so a forged continuation never touches
	// the held state and cannot make a genuine one fail continuation_expired;
	// a mismatch has nothing to give back.
	if err := d.checkHeldRecord(c); err != nil {
		return nil, nil, err
	}
	claimed, err := restate.Run(d.ctx, func(rc restate.RunContext) (claimDecision, error) {
		cctx, cancel := context.WithTimeout(rc, heldStoreTimeout)
		defer cancel()
		store, err := openHeldStore(cctx, d.w.JS, d.w.Keys, d.tenantKey)
		if err != nil {
			return claimDecision{}, err
		}
		if beforeContinuationClaimForTest != nil {
			beforeContinuationClaimForTest()
		}
		st, err := store.Claim(cctx, d.threadID, c.PrevRunID, d.runID, time.Now())
		if errors.Is(err, heldstate.ErrExpired) {
			// Claim deleted its own marker again: nothing to clean up.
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
		return nil, nil, fmt.Errorf("agent: claim held state: %w", err)
	}
	if claimed.Expired {
		return nil, nil, restate.ToTerminalError(ErrContinuationExpired)
	}
	history, held, runErr := d.runHeld(c, claimed.State)
	if runErr != nil && endsRun(runErr) {
		if cerr := d.cleanupHeld(c.PrevRunID); cerr != nil {
			return nil, nil, cerr
		}
	}
	return history, held, runErr
}

// endsRun reports an error that ends the run (terminal, or a stop reason),
// as opposed to a transient fault Restate retries from the journal.
func endsRun(err error) bool {
	if restate.IsTerminalError(err) {
		return true
	}
	_, stopped := stopReasonOf(err)
	return stopped
}

// cleanupHeld is the one exit path of a continuation that ends after its
// claim: before the held action was attempted it gives the claim back; once it
// was attempted it consumes the held state and ends the previous run.
func (d *durableRun) cleanupHeld(prevRun string) error {
	if !d.heldAttempted {
		return d.unclaimHeld(prevRun)
	}
	return d.consumeHeld(prevRun)
}

// runHeld is continueHeld after the claim: the checks, the held action and
// the release.
func (d *durableRun) runHeld(c *Continuation, st heldstate.State) ([]llm.Message, []llm.Message, error) {
	actionHash, hashErr := appauth.ActionHash(st.Tool, st.Arguments)
	if st.PrevRunID != c.PrevRunID || st.ApprovalID != c.ApprovalID ||
		st.ActionHash != c.ActionHash || hashErr != nil || actionHash != st.ActionHash {
		// The gateway checked these against Peek; a state that changed in
		// between is not this approval's.
		return nil, nil, restate.ToTerminalError(ErrApprovalMismatch)
	}
	call, siblings, ok := heldCall(st)
	if !ok {
		return nil, nil, restate.ToTerminalError(ErrContinuationExpired)
	}

	// The held run's label is the continuation's starting label, and its
	// approvals count across the chain (§9a.7, §9a.8).
	d.runLabel = st.Label
	d.label = st.Label.Level
	d.approvals = st.Approvals
	d.transcript = append([]llm.Message(nil), st.Messages...)

	if err := d.recheckHeld(st); err != nil {
		return nil, nil, err
	}

	if beforeHeldActionForTest != nil {
		beforeHeldActionForTest()
	}
	d.heldDecision = &heldDecision{
		callID:     call.ID,
		tool:       st.Tool,
		actionHash: st.ActionHash,
		approved:   c.Decision == "approve",
	}
	_, err := d.Tool(continuationStepID, call)
	// The decision applies to the held step only, whatever happened in it.
	d.heldDecision = nil
	var stopped *heldCallStopped
	if errors.As(err, &stopped) {
		// A stop the held step itself saw is a failed re-check.
		if stopped.operator {
			d.operatorStopped = true
			return nil, nil, restate.TerminalErrorf("tool stopped by an operator")
		}
		return nil, nil, &appStop{reason: stopAppStopped}
	}
	if err != nil {
		return nil, nil, err
	}
	for _, sib := range siblings {
		d.appendToolMessage(sib, tools.Result{IsError: true, Content: heldSiblingResult})
	}
	held := append([]llm.Message(nil), d.transcript[len(st.Messages):]...)
	if err := d.consumeHeld(c.PrevRunID); err != nil {
		return nil, nil, err
	}
	return append([]llm.Message(nil), d.transcript...), held, nil
}

// consumeHeld releases the held state (it can never be continued again) and
// moves the previous run's record held -> finished, each in a journaled step.
// Both are no-ops when the hold sweeper got there first.
func (d *durableRun) consumeHeld(prevRun string) error {
	if _, err := restate.Run(d.ctx, func(rc restate.RunContext) (struct{}, error) {
		cctx, cancel := context.WithTimeout(rc, heldStoreTimeout)
		defer cancel()
		store, err := openHeldStore(cctx, d.w.JS, d.w.Keys, d.tenantKey)
		if err != nil {
			return struct{}{}, err
		}
		return struct{}{}, terminalIfLost(store.Release(cctx, d.threadID, prevRun, d.runID))
	}); err != nil {
		return fmt.Errorf("agent: release held state: %w", err)
	}
	if d.w.Records != nil {
		// The held run continued once and is over: GetRunStatus answers ended
		// and the hold sweeper no longer lists it.
		if _, err := restate.Run(d.ctx, func(rc restate.RunContext) (bool, error) {
			return d.w.Records.SetState(rc, d.tenantKey, prevRun, runrecord.StateHeld, runrecord.StateFinished)
		}); err != nil {
			return fmt.Errorf("agent: end held run record: %w", err)
		}
	}
	return nil
}

// terminalIfLost makes a Release or Unclaim that found another claimant's
// marker terminal: retrying the step cannot change who holds it. A marker or
// object already gone is not an error (heldstate answers nil for it).
func terminalIfLost(err error) error {
	if errors.Is(err, heldstate.ErrExpired) {
		return restate.ToTerminalError(errors.New("agent: the held state is claimed by another continuation"))
	}
	return err
}

// operatorStopContent reports whether a checkToolCall refusal came from an
// operator's switch rather than an app stop.
func operatorStopContent(content string) bool {
	return strings.HasPrefix(content, "tool stopped by an operator") ||
		strings.HasPrefix(content, "skill stopped by an operator")
}

// heldCallStopped is the held tool step refusing the held call because a stop
// landed after the re-check. operator marks an operator's switch.
type heldCallStopped struct{ operator bool }

func (e *heldCallStopped) Error() string { return "agent: the held call was stopped" }

// recheckHeld is the re-check immediately before the held action (R3-4): the
// issuer registry (an issuer removed after the gateway's checks stops the run,
// §12.2), an operator or app stop of the held tool or its skill, the held
// label against the thread's current ceiling, the cancel record of this run's
// mjti (or its thread's end_thread tombstone) and the tool still being
// registered. A failure ends the run stopped or cancelled; continueHeld gives
// the claim back.
func (d *durableRun) recheckHeld(st heldstate.State) error {
	if reason, err := d.checkIssuerRegistry(); err != nil {
		return err
	} else if reason != "" {
		return &appStop{reason: reason}
	}
	if sw, stopped, err := d.stopped(controls.KindTool, st.Tool); err != nil {
		return err
	} else if stopped {
		d.operatorStopped = true
		return restate.TerminalErrorf("tool stopped: %s", sw.Reason)
	}
	if st.Skill != "" {
		if sw, stopped, err := d.stopped(controls.KindSkill, st.Skill); err != nil {
			return err
		} else if stopped {
			d.operatorStopped = true
			return restate.TerminalErrorf("skill stopped: %s", sw.Reason)
		}
	}
	if d.appThread {
		decision, err := d.checkAppControls(d.appRunScope([]string{st.Tool}, heldSkills(st)))
		if err != nil {
			return err
		}
		if decision.Unavailable {
			return &appStop{reason: stopControlsUnavailable}
		}
		if decision.Stopped {
			return &appStop{reason: stopAppStopped}
		}
		effective, err := d.effectiveSettings()
		if err != nil {
			return err
		}
		if !effective.Ceiling.Covers(st.Label) {
			return &appStop{reason: stopPolicy}
		}
	}
	cancelled, err := d.checkCancelled()
	if err != nil {
		return err
	}
	if cancelled {
		return errCancelled
	}
	if _, ok := d.w.Registry.Lookup(st.Tool); !ok {
		return &appStop{reason: stopPolicy}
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
		return struct{}{}, terminalIfLost(store.Unclaim(cctx, d.threadID, prevRun, d.runID))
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
	callID     string
	tool       string
	actionHash string
	approved   bool
}

// matches reports whether call is the held call: the same call id, tool name
// and action hash over its arguments.
func (h *heldDecision) matches(call llm.ToolCall) bool {
	if h == nil || h.callID != call.ID || h.tool != call.Name {
		return false
	}
	args := call.Arguments
	if len(args) == 0 || !json.Valid(args) {
		args = json.RawMessage(`{}`)
	}
	hash, err := appauth.ActionHash(call.Name, args)
	return err == nil && hash == h.actionHash
}

// takeHeldDecision returns and clears the continuation's decision when call is
// the held call.
func (d *durableRun) takeHeldDecision(call llm.ToolCall) *heldDecision {
	if !d.heldDecision.matches(call) {
		return nil
	}
	held := d.heldDecision
	d.heldDecision = nil
	return held
}

// heldRecordRead is the journaled result of the continuation's record read.
type heldRecordRead struct {
	Record approvalstate.Record `json:"record"`
	Absent bool                 `json:"absent,omitempty"`
}

// checkHeldRecord reads the held run's approval record in a journaled step and
// requires it decided with exactly the continuation's decision, action hash
// and approver. Anything else (no store, no record, still held, another
// decision, hash or approver) is a terminal approval_mismatch. A store that
// cannot be read retries the step.
func (d *durableRun) checkHeldRecord(c *Continuation) error {
	if d.w.Approvals == nil {
		return restate.ToTerminalError(ErrApprovalMismatch)
	}
	key, err := approvalstate.Key(d.tenantKey, c.PrevRunID, c.ApprovalID)
	if err != nil {
		return restate.ToTerminalError(ErrApprovalMismatch)
	}
	read, err := restate.Run(d.ctx, func(rc restate.RunContext) (heldRecordRead, error) {
		rec, err := d.w.Approvals.Get(rc, key)
		if errors.Is(err, approvalstate.ErrNotFound) {
			return heldRecordRead{Absent: true}, nil
		}
		if err != nil {
			return heldRecordRead{}, fmt.Errorf("agent: read the held approval record: %w", err)
		}
		return heldRecordRead{Record: rec}, nil
	}, restate.WithName("continuation.approval_record"))
	if err != nil {
		return err
	}
	if read.Absent || !heldRecordMatches(read.Record, c) {
		return restate.ToTerminalError(ErrApprovalMismatch)
	}
	return nil
}

// heldRecordMatches reports whether rec is a decision that authorises the
// continuation c.
func heldRecordMatches(rec approvalstate.Record, c *Continuation) bool {
	return rec.State == approvalstate.StateDecided &&
		rec.Decision == c.Decision &&
		rec.ActionHash != "" && rec.ActionHash == c.ActionHash &&
		rec.Approver == c.Approver
}
