package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/runkeys"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/tools"
)

const (
	// MaxHeldStateBytes is the largest plaintext held state the runtime will
	// seal. It equals heldstate's compact-record ceiling (seal's default 1 MiB
	// plaintext limit): a state above it cannot be sealed at all. Checking the
	// size before Put makes the refusal deterministic (hold_state_too_large)
	// instead of failing inside encryption, and the state is never truncated.
	MaxHeldStateBytes = 1 << 20

	// heldStoreTimeout bounds one held-state store open or write step.
	heldStoreTimeout = 10 * time.Second
	// landerTimeout bounds one LandAwaitingApproval call.
	landerTimeout = 10 * time.Second
	// capabilityExpiryTimeout bounds one ExpireOnCapabilityRemoval call, and
	// capabilityTransitionTimeout bounds one transition inside it.
	capabilityExpiryTimeout     = 30 * time.Second
	capabilityTransitionTimeout = 10 * time.Second

	// capabilityOffAuthor is the author stored on an approval transition driven
	// by a capability removal (§9a, §12.3).
	capabilityOffAuthor = "capability_off"
)

// errHeldStateTooLarge marks a held state refused before sealing.
var errHeldStateTooLarge = errors.New("agent: held state is too large")

// timeoutHoldSeconds reads the live settings and capabilities at the timeout
// decision and returns the approval_hold_seconds to use. Tightening applies
// mid-wait (erratum §2.8), and a live thread that lost signals or landing
// treats the hold as 0 (design §9a).
func (d *durableRun) timeoutHoldSeconds() (uint32, error) {
	if !d.appThread {
		return 0, nil
	}
	if d.w.Issuers != nil {
		reason, err := d.checkIssuerRegistry()
		if err != nil {
			return 0, err
		}
		if reason != "" {
			return 0, &appStop{reason: reason}
		}
	}
	effective, err := d.effectiveSettings()
	if err != nil {
		return 0, err
	}
	d.effectiveCapabilities = appauth.EffectiveCapabilities(d.capabilities, appauth.Issuer{Capabilities: d.issuerCapabilities})
	if !appauth.CapabilitiesAllowHold(d.effectiveCapabilities) {
		effective.ApprovalHoldSeconds = 0
	}
	d.effective = effective
	return effective.ApprovalHoldSeconds, nil
}

// pendingSkill returns the active skill that owns the pending tool, if any, so
// a continuation can re-check the skill stop for the held action.
func (d *durableRun) pendingSkill(tool string) (string, string) {
	if d.skills == nil || len(d.active) == 0 {
		return "", ""
	}
	for name := range d.active {
		skill, ok := d.skills.Get(name)
		if !ok || !containsString(skill.AllowedTools, tool) {
			continue
		}
		hash := ""
		for _, ref := range d.skillRefs {
			if ref.Name == name {
				hash = ref.Hash
				break
			}
		}
		return name, hash
	}
	return "", ""
}

// heldStateFor builds the state a held run seals under its run key (§9a).
func (d *durableRun) heldStateFor(approvalID, tool, actionHash string, args json.RawMessage, heldUntil int64) heldstate.State {
	skill, skillHash := d.pendingSkill(tool)
	return heldstate.State{
		PrevRunID:  d.runID,
		MJTI:       d.mjti,
		ApprovalID: approvalID,
		Tool:       tool,
		ActionHash: actionHash,
		Arguments:  append(json.RawMessage(nil), args...),
		Label:      d.runLabel,
		Messages:   append([]llm.Message(nil), d.transcript...),
		Approvals:  d.approvals,
		HeldUntil:  heldUntil,
		Skill:      skill,
		SkillHash:  skillHash,
	}
}

// putHeldState checks the sealed plaintext size before sealing (never truncating)
// and writes the state to the tenant's held object store in a journaled step.
func (d *durableRun) putHeldState(at string, st heldstate.State) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("agent: encode held state: %w", err)
	}
	defer clear(raw)
	if len(raw) > MaxHeldStateBytes {
		return errHeldStateTooLarge
	}
	if d.w.JS == nil || d.w.Keys == nil {
		return restate.TerminalErrorf("agent: held state store is not configured")
	}
	if _, err := restate.Run(d.ctx, func(rc restate.RunContext) (struct{}, error) {
		cctx, cancel := context.WithTimeout(rc, heldStoreTimeout)
		defer cancel()
		store, err := openHeldStore(cctx, d.w.JS, d.w.Keys, d.tenantKey)
		if err != nil {
			return struct{}{}, err
		}
		return struct{}{}, store.Put(cctx, at, d.runID, st)
	}); err != nil {
		return fmt.Errorf("agent: put held state: %w", err)
	}
	return nil
}

// discardHeldState removes a held state written before a losing timeout race.
func (d *durableRun) discardHeldState(at string) error {
	if d.w.JS == nil || d.w.Keys == nil {
		return nil
	}
	if _, err := restate.Run(d.ctx, func(rc restate.RunContext) (struct{}, error) {
		cctx, cancel := context.WithTimeout(rc, heldStoreTimeout)
		defer cancel()
		store, err := openHeldStore(cctx, d.w.JS, d.w.Keys, d.tenantKey)
		if err != nil {
			return struct{}{}, err
		}
		return struct{}{}, store.Discard(cctx, at, d.runID)
	}); err != nil {
		return fmt.Errorf("agent: discard held state: %w", err)
	}
	return nil
}

// openHeldStore opens the tenant's sealed held-state store from the run's key
// manager and JetStream handle.
func openHeldStore(ctx context.Context, js jetstream.JetStream, km keyring.KeyManager, tk tenancy.Key) (*heldstate.Store, error) {
	keys, err := runkeys.Open(ctx, js, km, tk)
	if err != nil {
		return nil, err
	}
	return heldstate.Open(ctx, js, keys, tk)
}

// holdAfterTimeout runs the hold path once the timeout has won: the held state
// is checked for size and sealed before the approval record moves pending ->
// held, then the held event is published, the run record moves to held and the
// app is told through Lander. A losing race discards the sealed state and
// follows the winner.
func (d *durableRun) holdAfterTimeout(stepID, approvalID string, call llm.ToolCall, actionHash string, arguments json.RawMessage, wait time.Duration, holdSecs uint32, level tools.ApprovalLevel, phrase string) (string, string, error) {
	runAuthor := "run:" + d.runID
	landingAt, err := journaledNow(d.ctx)
	if err != nil {
		return "", "", err
	}
	heldUntil := landingAt.Unix() + int64(holdSecs)
	st := d.heldStateFor(approvalID, call.Name, actionHash, arguments, heldUntil)
	if err := d.putHeldState(d.threadID, st); err != nil {
		if errors.Is(err, errHeldStateTooLarge) {
			return d.refuseOversizeHold(stepID, approvalID, level, phrase)
		}
		return "", "", err
	}
	res, err := d.transitionApproval(approvalID, approvalstate.StatePending, approvalstate.StateHeld, runAuthor, "", "", "", "")
	if err != nil {
		return "", "", err
	}
	if !res.Won {
		if err := d.discardHeldState(d.threadID); err != nil {
			return "", "", err
		}
		if res.Current.State == approvalstate.StateDecided {
			return d.finishApprovalDecision(stepID, approvalID, level, phrase, decisionFromRecord(res.Current), time.Time{})
		}
		reason := "timeout"
		if res.Current.State == approvalstate.StateCancelled {
			reason = "cancelled"
		}
		if err := d.publishApprovalResolved(stepID, approvalID, false, reason, ""); err != nil {
			return "", "", err
		}
		if res.Current.State == approvalstate.StateCancelled {
			return "", "", errCancelled
		}
		return approvalOutcomeTimeout, approvalTimeoutContent(wait), nil
	}
	if err := d.setRunRecordState(runrecord.StateRunning, runrecord.StateHeld); err != nil {
		return "", "", err
	}
	if err := d.publishApprovalResolvedHeld(stepID, approvalID, heldUntil); err != nil {
		return "", "", err
	}
	pending := Pending{
		ApprovalID: approvalID,
		Tool:       call.Name,
		ActionHash: actionHash,
		Label:      d.runLabel,
		HeldUntil:  heldUntil,
	}
	if err := d.landAwaitingApproval(pending); err != nil {
		return "", "", err
	}
	return "", "", &appStop{reason: stopAwaitingApproval}
}

// refuseOversizeHold refuses a hold whose state would exceed the limit: the
// approval expires through RunSignals/Transition (no approval_resolved expired
// is faked), the tool is refused with hold_state_too_large, and the run ends
// with that outcome.
func (d *durableRun) refuseOversizeHold(stepID, approvalID string, level tools.ApprovalLevel, phrase string) (string, string, error) {
	decision, decided, winnerState, err := d.resolveApprovalTimeout(approvalID, "run:"+d.runID, approvalstate.StateExpired)
	if err != nil {
		return "", "", err
	}
	if decided {
		return d.finishApprovalDecision(stepID, approvalID, level, phrase, decision, time.Time{})
	}
	if winnerState == approvalstate.StateCancelled {
		if err := d.publishApprovalResolved(stepID, approvalID, false, "cancelled", ""); err != nil {
			return "", "", err
		}
		return "", "", errCancelled
	}
	if err := d.publishApprovalResolved(stepID, approvalID, false, stopHoldStateTooLarge, ""); err != nil {
		return "", "", err
	}
	return "", "", &appStop{reason: stopHoldStateTooLarge}
}

// publishApprovalResolvedHeld journals the held event in the same timeout path
// that decided the timeout.
func (d *durableRun) publishApprovalResolvedHeld(stepID, approvalID string, heldUntil int64) error {
	_, err := d.publishStep(stepID, "", events.Custom, approvalResolved{
		Name:       approvalResolvedName,
		ApprovalID: approvalID,
		Approved:   false,
		Reason:     "held",
		HeldUntil:  heldUntil,
	})
	return err
}

// landAwaitingApproval tells the app a held run awaits approval, inside a
// journaled step with a bounded context. R3 uses noopLander; R4 supplies
// LandRun.
func (d *durableRun) landAwaitingApproval(p Pending) error {
	lander := d.w.Lander
	if lander == nil {
		lander = noopLander{}
	}
	if _, err := restate.Run(d.ctx, func(rc restate.RunContext) (struct{}, error) {
		cctx, cancel := context.WithTimeout(rc, landerTimeout)
		defer cancel()
		return struct{}{}, lander.LandAwaitingApproval(cctx, d.runID, p)
	}); err != nil {
		return fmt.Errorf("agent: land held run: %w", err)
	}
	return nil
}

// ExpireOnCapabilityRemoval moves every held approval of issuer to expired
// through RunSignals/Transition (author capability_off). It is driven by
// Registry.Subscribe: a capability removal is destructive, while a changed
// endpoint or audience only suspends and leaves held runs waiting until their
// held_until. A run whose held approval expired is ended.
func (w *RunWorkflow) ExpireOnCapabilityRemoval(ctx context.Context, issuer string) error {
	if w.Records == nil {
		return nil
	}
	if issuer == "" {
		return errors.New("agent: expire held approvals: issuer is required")
	}
	if w.Ingress == nil {
		return errors.New("agent: expire held approvals: ingress is not configured")
	}
	opCtx, opCancel := context.WithTimeout(ctx, capabilityExpiryTimeout)
	defer opCancel()
	issuerKey := tenancy.IssuerKeyFor(issuer)
	entries, err := w.Records.List(opCtx)
	if err != nil {
		return fmt.Errorf("agent: list held runs: %w", err)
	}
	for _, entry := range entries {
		rec := entry.Record
		if rec.IssuerKey != issuerKey || rec.State != runrecord.StateHeld || rec.PendingApproval == "" {
			continue
		}
		if !natsx.ValidID(entry.Run) || !natsx.ValidID(rec.PendingApproval) {
			return fmt.Errorf("agent: expire held approval: %w", natsx.ErrInvalidID)
		}
		approvalKey, err := approvalstate.Key(rec.TenantKey, entry.Run, rec.PendingApproval)
		if err != nil {
			return fmt.Errorf("agent: expire held approval: %w", err)
		}
		objKey, err := runsignals.ObjectKey(rec.TenantKey, entry.Run)
		if err != nil {
			return fmt.Errorf("agent: expire held approval: %w", err)
		}
		callCtx, cancel := context.WithTimeout(opCtx, capabilityTransitionTimeout)
		var result runsignals.TransitionResult
		err = w.Ingress.Call(callCtx, "RunSignals", objKey, "Transition", runsignals.TransitionInput{
			ApprovalKey: approvalKey,
			From:        approvalstate.StateHeld,
			To:          approvalstate.StateExpired,
			Author:      capabilityOffAuthor,
		}, &result)
		cancel()
		if err != nil {
			return fmt.Errorf("agent: expire held approval: %w", err)
		}
		if result.Won || result.Current.State == approvalstate.StateExpired {
			stateCtx, stateCancel := context.WithTimeout(opCtx, capabilityTransitionTimeout)
			_, stateErr := w.Records.SetState(stateCtx, rec.TenantKey, entry.Run, runrecord.StateHeld, runrecord.StateFinished)
			stateCancel()
			if stateErr != nil {
				return fmt.Errorf("agent: end expired held run: %w", stateErr)
			}
		}
	}
	return nil
}

// WatchIssuerCapabilityRemovals subscribes to Registry changes and expires held
// approvals when an entry loses the signals or landing capability (or the entry
// itself disappears). A suspension changes only an endpoint or audience and
// leaves held approvals untouched until their own held_until.
func WatchIssuerCapabilityRemovals(ctx context.Context, reg *appauth.Registry, w *RunWorkflow) {
	if reg == nil || w == nil {
		return
	}
	changes, stop := reg.Subscribe()
	defer stop()
	for {
		select {
		case <-ctx.Done():
			return
		case change, ok := <-changes:
			if !ok {
				return
			}
			if !issuerLostHoldCapabilities(reg, change) {
				continue
			}
			callCtx, cancel := context.WithTimeout(ctx, capabilityExpiryTimeout)
			err := w.ExpireOnCapabilityRemoval(callCtx, change.Issuer)
			cancel()
			if err != nil {
				slog.Warn("agent: expire held approvals after capability removal", "error", err)
			}
		}
	}
}

// issuerLostHoldCapabilities reports whether one registry change removed the
// signals or landing capability (or the issuer entry) rather than suspending it
// with a changed endpoint or audience.
func issuerLostHoldCapabilities(reg *appauth.Registry, change appauth.IssuerChange) bool {
	if change.Removed {
		return true
	}
	iss, ok := reg.Lookup(change.Issuer)
	if !ok {
		return true
	}
	return !iss.Has(appauth.CapSignals) || !iss.Has(appauth.CapLanding)
}
