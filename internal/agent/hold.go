package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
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
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runkeys"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/seal"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/tools"
)

const (
	// MaxHeldStateBytes is the largest plaintext held state the runtime will
	// seal. It equals seal.DefaultMaxPlaintext (heldstate's compact-record
	// ceiling): a state above it cannot be sealed at all. Checking the size
	// before Put makes the refusal deterministic (hold_state_too_large) instead
	// of failing inside encryption, and the state is never truncated.
	MaxHeldStateBytes = int(seal.DefaultMaxPlaintext)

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

	// capabilityRunMaxAttempts bounds how many times one held run is attempted
	// in a sweep when its failure is transient. After that the watcher reruns
	// the full lost-capability sweep (with backoff) instead of blocking the
	// change loop forever on one run.
	capabilityRunMaxAttempts = 5
)

// errHeldStateTooLarge marks a held state refused before sealing.
var errHeldStateTooLarge = errors.New("agent: held state is too large")

// errCapabilitySweepIncomplete marks a sweep where a transient per-run failure
// exhausted its retry budget and the watcher must rerun the full sweep.
var errCapabilitySweepIncomplete = errors.New("agent: capability expiry sweep incomplete")

// beforeHoldRecordCASForTest is invoked after the approval pending -> held CAS
// has won and before the run record moves running -> held. It exists only in
// the test binary so a test can cancel the run between the two CASes
// deterministically.
var beforeHoldRecordCASForTest func(approvalID string) error

// beforeCapabilityExpiryForTest is invoked before one held run is expired for a
// capability removal. It exists only in the test binary so a test can fail one
// run without stopping the rest of the sweep.
var beforeCapabilityExpiryForTest func(run string) error

// capabilityRetryInitial and capabilityRetryMax bound the exponential backoff
// between failed capability-expiry sweeps. capabilityRetryWait sleeps between
// attempts; tests replace it to observe the schedule without waiting.
// capabilityRetryMu guards them so a test restoring the values cannot race a
// watcher goroutine shutting down.
var (
	capabilityRetryMu      sync.RWMutex
	capabilityRetryInitial = 500 * time.Millisecond
	capabilityRetryMax     = 30 * time.Second
	capabilityRetryWait    = func(ctx context.Context, d time.Duration) error {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
)

type capabilityRetrySettings struct {
	initial, max time.Duration
	wait         func(context.Context, time.Duration) error
}

func loadCapabilityRetrySettings() capabilityRetrySettings {
	capabilityRetryMu.RLock()
	defer capabilityRetryMu.RUnlock()
	return capabilityRetrySettings{
		initial: capabilityRetryInitial,
		max:     capabilityRetryMax,
		wait:    capabilityRetryWait,
	}
}

// timeoutHoldSeconds reads the live settings and capabilities at the timeout
// decision and returns the approval_hold_seconds to use. Tightening applies
// mid-wait (erratum §2.8), and a live thread that lost signals or landing
// treats the hold as 0 (design §9a).
func (d *durableRun) timeoutHoldSeconds() (uint32, error) {
	if !d.appThread {
		return 0, nil
	}
	reason, err := d.checkIssuerRegistry()
	if err != nil {
		return 0, err
	}
	if reason != "" {
		return 0, &appStop{reason: reason}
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
	if beforeHoldRecordCASForTest != nil {
		if err := beforeHoldRecordCASForTest(approvalID); err != nil {
			return "", "", err
		}
	}
	heldWon, err := d.setRunHeld(heldUntil)
	if err != nil {
		return "", "", err
	}
	// A cancel that landed during or after the hold CAS is authoritative even
	// after the approval moved to held. Check it before announcing the hold.
	cancelled, err := d.checkCancelled()
	if err != nil {
		return "", "", err
	}
	if cancelled {
		// The reason is decided first and sent with the run's own
		// held -> cancelled Transition (approval_resolved{cancelled}, then
		// run_stopped), which stores it on the approval when it wins. When a
		// canceller's Transition got there first, its stored reason is the
		// one emitted, and the run record must name it.
		reason, err := d.cancelledStopReason()
		if err != nil {
			return "", "", err
		}
		res, err := d.cancelApprovalStopping(approvalID, approvalstate.StateHeld, reason)
		if err != nil {
			return "", "", err
		}
		if afterHoldCancelTransitionForTest != nil {
			if err := afterHoldCancelTransitionForTest(approvalID); err != nil {
				return "", "", err
			}
		}
		if res.Current.State == approvalstate.StateCancelled && res.Current.StopReason != "" {
			d.cancelReason = res.Current.StopReason
			reason = res.Current.StopReason
		}
		if _, err := d.setRunCancelled(runrecord.StateHeld, reason); err != nil {
			return "", "", err
		}
		if err := d.discardHeldState(d.threadID); err != nil {
			return "", "", err
		}
		if err := d.publishApprovalResolved(stepID, approvalID, false, "cancelled", ""); err != nil {
			return "", "", err
		}
		return "", "", errCancelled
	}
	if !heldWon {
		// The approval CAS already won and the run is not cancelled, yet the
		// run record is no longer running: retrying the invocation cannot
		// produce a held run, so end it with this fixed terminal reason. The
		// app already got approval_resolved{held}; withdraw the held approval
		// (held -> cancelled, with its signal) before the run's run_stopped,
		// so the app is not left holding it. The Transition carries the
		// run_stopped this run then emits (failed, or policy for an operator's
		// kill switch) and stores its reason.
		stopReason := runsignals.ReasonFailed
		if d.operatorStopped {
			stopReason = runsignals.ReasonPolicy
		}
		if _, err := d.cancelApprovalStopping(approvalID, approvalstate.StateHeld, stopReason); err != nil {
			return "", "", err
		}
		if err := d.discardHeldState(d.threadID); err != nil {
			return "", "", err
		}
		return "", "", restate.TerminalErrorf("agent: hold run record did not move to held")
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
// is faked), the tool is refused with hold_state_too_large, the refusal is
// counted on agentruntime.app.refusals and the run ends with that outcome.
func (d *durableRun) refuseOversizeHold(stepID, approvalID string, level tools.ApprovalLevel, phrase string) (string, string, error) {
	return d.refuseHoldAtTimeout(stepID, approvalID, level, phrase, stopHoldStateTooLarge, true)
}

// refuseHoldAtTimeout ends a hold decision the timeout path resolved to a stop
// reason (an oversize hold or an issuer refusal): the pending approval is first
// expired and its pending field cleared, then approval.resolved carries the stop
// reason and the run stops with it. countRefusal counts the refusal once in a
// journaled step.
func (d *durableRun) refuseHoldAtTimeout(stepID, approvalID string, level tools.ApprovalLevel, phrase, reason string, countRefusal bool) (string, string, error) {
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
	if countRefusal {
		if _, err := restate.Run(d.ctx, func(rc restate.RunContext) (struct{}, error) {
			telemetry.Metrics().AppRefusals.Add(rc, d.appName, telemetry.AppTyp("run"), telemetry.RefusalHoldStateTooLarge)
			return struct{}{}, nil
		}); err != nil {
			return "", "", err
		}
	}
	if err := d.publishApprovalResolved(stepID, approvalID, false, reason, ""); err != nil {
		return "", "", err
	}
	return "", "", &appStop{reason: reason}
}

// setRunHeld moves the run record running -> held with its held_until in one
// journaled CAS, so the signal cutoff and GetRunStatus read both together.
func (d *durableRun) setRunHeld(heldUntil int64) (bool, error) {
	if d.w.Records == nil || !d.appThread {
		return true, nil
	}
	won, err := restate.Run(d.ctx, func(rc restate.RunContext) (bool, error) {
		return d.w.Records.SetHeld(rc, d.tenantKey, d.runID, heldUntil)
	})
	if err != nil {
		return false, fmt.Errorf("agent: update run record: %w", err)
	}
	return won, nil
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
// through RunSignals/Transition (author capability_off), discards its sealed
// state, publishes approval.resolved{reason: capability_off} and ends the run
// record. It is driven by Registry.Subscribe: a capability removal is
// destructive, while a changed endpoint or audience only suspends and leaves
// held runs waiting until their held_until. One run's failure never stops the
// rest of the sweep; permanent per-run failures are skipped and counted, while
// transient per-run errors are returned aggregated for a retry.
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
	issuerKey := tenancy.IssuerKeyFor(issuer)
	entries, err := w.listHeldMatching(ctx, func(rec runrecord.Record) bool {
		return rec.IssuerKey == issuerKey
	})
	if err != nil {
		return err
	}
	return w.expireEntriesOnce(ctx, entries, nil)
}

// sweepLostCapabilityHolds expires held runs whose issuer no longer has both
// signals and landing, or whose entry disappeared while the process was down.
// It retries transient per-run failures in place with backoff and returns an
// error when a run's retries exhaust so the caller can rerun the full sweep.
func (w *RunWorkflow) sweepLostCapabilityHolds(ctx context.Context, reg *appauth.Registry, logMsg string) error {
	if w.Records == nil || reg == nil {
		return nil
	}
	if w.Ingress == nil {
		return errors.New("agent: expire held approvals: ingress is not configured")
	}
	return w.sweepMatchingWithRetry(ctx, lostCapabilityMatch(reg), capabilityAppNames(reg), logMsg)
}

// lostCapabilityMatch reports the held runs the startup/rebuild sweep must
// expire: their issuer is gone or no longer has both signals and landing.
func lostCapabilityMatch(reg *appauth.Registry) func(runrecord.Record) bool {
	live := make(map[tenancy.IssuerKey]bool)
	for _, iss := range reg.Issuers() {
		live[tenancy.IssuerKeyFor(iss.Iss)] = appauth.CapabilitiesAllowHold(iss.Capabilities)
	}
	return func(rec runrecord.Record) bool {
		allow, ok := live[rec.IssuerKey]
		return !ok || !allow
	}
}

// listHeldMatching reads the held run records matching match. The bucket scan is
// bounded by capabilityExpiryTimeout.
func (w *RunWorkflow) listHeldMatching(ctx context.Context, match func(runrecord.Record) bool) ([]runrecord.Entry, error) {
	if w.Records == nil {
		return nil, nil
	}
	opCtx, opCancel := context.WithTimeout(ctx, capabilityExpiryTimeout)
	defer opCancel()
	entries, err := w.Records.List(opCtx)
	if err != nil {
		return nil, fmt.Errorf("agent: list held runs: %w", err)
	}
	out := make([]runrecord.Entry, 0, len(entries))
	for _, entry := range entries {
		rec := entry.Record
		if rec.State != runrecord.StateHeld || rec.PendingApproval == "" || !match(rec) {
			continue
		}
		out = append(out, entry)
	}
	return out, nil
}

// expireEntryOnce attempts one held run's expiry, running the test hook first.
func (w *RunWorkflow) expireEntryOnce(ctx context.Context, entry runrecord.Entry) error {
	if beforeCapabilityExpiryForTest != nil {
		if err := beforeCapabilityExpiryForTest(entry.Run); err != nil {
			return fmt.Errorf("agent: expire held approval: %w", err)
		}
	}
	return w.expireOneHeld(ctx, entry, capabilityOffAuthor, capabilityOffAuthor)
}

// expireEntriesOnce attempts each entry once. A permanent per-run failure is
// skipped and counted; transient failures are collected and returned joined.
func (w *RunWorkflow) expireEntriesOnce(ctx context.Context, entries []runrecord.Entry, appNames map[tenancy.IssuerKey]telemetry.AppName) error {
	var errs []error
	for _, entry := range entries {
		err := w.expireEntryOnce(ctx, entry)
		if err == nil {
			continue
		}
		if isPermanentCapabilityExpiryError(err) {
			countCapabilitySkip(ctx, appNameForRecord(appNames, entry.Record))
			slog.Warn(capabilityExpiryPermanentLog)
			continue
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// sweepMatchingWithRetry lists the matching held runs and retries each
// transient failure in place with backoff. Permanent failures are skipped and
// counted. It returns an error when a sweep-level list failure occurs or a
// run's retry budget is exhausted.
func (w *RunWorkflow) sweepMatchingWithRetry(ctx context.Context, match func(runrecord.Record) bool, appNames map[tenancy.IssuerKey]telemetry.AppName, logMsg string) error {
	if w.Ingress == nil {
		slog.Warn(logMsg)
		return errors.New("agent: expire held approvals: ingress is not configured")
	}
	entries, err := w.listHeldMatching(ctx, match)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn(logMsg)
		}
		return err
	}
	exhausted := false
	for _, entry := range entries {
		if w.expireEntryWithRetry(ctx, entry, appNameForRecord(appNames, entry.Record), logMsg) {
			exhausted = true
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if exhausted {
		return errCapabilitySweepIncomplete
	}
	return nil
}

// expireEntryWithRetry attempts one held run, retrying transient failures with
// exponential backoff up to capabilityRunMaxAttempts. It reports whether the
// retry budget was exhausted (the caller then reruns the full sweep).
func (w *RunWorkflow) expireEntryWithRetry(ctx context.Context, entry runrecord.Entry, app telemetry.AppName, logMsg string) bool {
	settings := loadCapabilityRetrySettings()
	delay := settings.initial
	if delay <= 0 {
		delay = time.Millisecond
	}
	for attempt := 1; ; attempt++ {
		if ctx.Err() != nil {
			return false
		}
		err := w.expireEntryOnce(ctx, entry)
		if err == nil {
			return false
		}
		if ctx.Err() != nil {
			return false
		}
		if isPermanentCapabilityExpiryError(err) {
			countCapabilitySkip(ctx, app)
			slog.Warn(capabilityExpiryPermanentLog)
			return false
		}
		slog.Warn(logMsg)
		if attempt >= capabilityRunMaxAttempts {
			return true
		}
		if err := settings.wait(ctx, delay); err != nil {
			return false
		}
		delay *= 2
		if delay > settings.max {
			delay = settings.max
		}
	}
}

// isPermanentCapabilityExpiryError classifies one run's expiry failure. Only an
// invalid key/id, a terminal Restate error, or the 409 conflict that
// RunSignals emits for a missing approval is permanent. Every other ingress
// error, including a 404 while a service is not registered yet during startup
// or redeploy, is transient and must be retried.
func isPermanentCapabilityExpiryError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, natsx.ErrInvalidID) || errors.Is(err, tenancy.ErrInvalidKey) {
		return true
	}
	if restate.AsTerminalError(err) != nil {
		return true
	}
	var httpErr *restatex.HTTPError
	return errors.As(err, &httpErr) && httpErr.Status == http.StatusConflict
}

// countCapabilitySkip records a permanently failing held run that the
// capability sweep skipped. The app label is the issuer's registry name when
// known, otherwise the reserved unknown label.
func countCapabilitySkip(ctx context.Context, app telemetry.AppName) {
	if app.IsZero() {
		app = telemetry.UnknownAppName()
	}
	telemetry.Metrics().AppRefusals.Add(ctx, app, telemetry.AppTyp("run"), telemetry.RefusalCapabilityOff)
}

// capabilityAppNames maps issuer keys to their registry app label for metric
// attribution during a sweep.
func capabilityAppNames(reg *appauth.Registry) map[tenancy.IssuerKey]telemetry.AppName {
	if reg == nil {
		return nil
	}
	out := make(map[tenancy.IssuerKey]telemetry.AppName)
	for _, iss := range reg.Issuers() {
		out[tenancy.IssuerKeyFor(iss.Iss)] = iss.AppName()
	}
	return out
}

func appNameForRecord(names map[tenancy.IssuerKey]telemetry.AppName, rec runrecord.Record) telemetry.AppName {
	if app, ok := names[rec.IssuerKey]; ok && !app.IsZero() {
		return app
	}
	return telemetry.UnknownAppName()
}

// expireOneHeld expires one held approval with author, discards its sealed
// state, publishes approval.resolved{reason} and ends its run record. The
// transition enqueues approval_resolved{expired} in the same handler. Every
// step is idempotent so a retry after a partial failure can finish it.
func (w *RunWorkflow) expireOneHeld(ctx context.Context, entry runrecord.Entry, author, reason string) error {
	rec := entry.Record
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
	callCtx, callCancel := context.WithTimeout(ctx, capabilityTransitionTimeout)
	var result runsignals.TransitionResult
	expired, err := runsignals.ApprovalResolved(entry.Run, rec.PendingApproval, runsignals.OutcomeExpired)
	if err != nil {
		callCancel()
		return fmt.Errorf("agent: expire held approval: %w", err)
	}
	err = runsignals.CallTransition(callCtx, w.Ingress, objKey, runsignals.TransitionInput{
		ApprovalKey: approvalKey,
		From:        approvalstate.StateHeld,
		To:          approvalstate.StateExpired,
		Author:      author,
		Signals:     []runsignals.Signal{expired},
	}, &result)
	callCancel()
	if err != nil {
		return fmt.Errorf("agent: expire held approval: %w", err)
	}
	if !result.Won && result.Current.State == approvalstate.StateDecided {
		// A continuation decided the approval but may never have run it (its
		// start failed and was not retried, or its re-check gave the claim
		// back). Without this the run record stays held forever.
		return w.endDecidedHeld(ctx, entry)
	}
	if !result.Won && result.Current.State == approvalstate.StateCancelled {
		// A canceller's Transition won but it never finished (Run/Cancel or
		// AppControl stopped between the Transition and the record CAS).
		return w.endCancelledHeld(ctx, entry, result.Current.StopReason)
	}
	if !result.Won && result.Current.State != approvalstate.StateExpired {
		return nil
	}
	if err := w.discardHeldForCapability(ctx, rec, entry.Run); err != nil {
		return err
	}
	if err := w.publishHeldExpired(ctx, entry.Run, rec, reason); err != nil {
		return err
	}
	stateCtx, stateCancel := context.WithTimeout(ctx, capabilityTransitionTimeout)
	_, stateErr := w.Records.SetState(stateCtx, rec.TenantKey, entry.Run, runrecord.StateHeld, runrecord.StateFinished)
	stateCancel()
	if stateErr != nil {
		return fmt.Errorf("agent: end expired held run: %w", stateErr)
	}
	return nil
}

// endCancelledHeld finishes a held run whose approval a canceller already
// moved to cancelled but whose run record is still held: the canceller stopped
// between its held -> cancelled Transition and its record CAS (a killed or
// paused Run/Cancel, an AppControl cancel or end_thread out of retries). The
// record moves held -> cancelled with the approval's stored stop reason, the
// reason of the run_stopped that Transition sent (RunSignals stores the reason
// only with its run_stopped in the same Transition, so nothing is sent again
// and the record names the run_stopped emitted), and the held state is
// discarded. An approval without a stored reason (cancelled while pending)
// sent no run_stopped; its reason is never guessed and the record is left.
func (w *RunWorkflow) endCancelledHeld(ctx context.Context, entry runrecord.Entry, stopReason string) error {
	if stopReason == "" {
		return nil
	}
	rec := entry.Record
	stateCtx, stateCancel := context.WithTimeout(ctx, capabilityTransitionTimeout)
	_, err := w.Records.SetCancelled(stateCtx, rec.TenantKey, entry.Run, runrecord.StateHeld, stopReason)
	stateCancel()
	if err != nil {
		return fmt.Errorf("agent: cancel held run record: %w", err)
	}
	return w.discardHeldForCapability(ctx, rec, entry.Run)
}

// sweeperRetireOwner is the claim-marker value the hold sweeper writes while
// it retires a decided held run, so no continuation can claim it meanwhile.
const sweeperRetireOwner = "hold_sweeper"

// endDecidedHeld ends a held run whose approval a continuation already
// decided but whose held state no live continuation holds (its start failed
// and was never retried, its claim landed after held_until, or its run ended
// without consuming the state). heldstate.Retire takes the claim marker before
// it removes the sealed state, so a continuation racing the sweeper either
// holds the claim first (and the run is left to it) or finds the marker taken
// and gets continuation_expired: the held action runs at most once on every
// path, including the capability-off path, which runs before held_until. A
// claim whose claimant's run record exists and is no longer running is
// orphaned and removed anyway. The record then moves held -> finished. No
// approval_resolved{expired} is published or queued: the app already got
// approval_resolved{decided}. A continuation that later reaches its Release or
// record CAS finds both already done; they are no-ops.
func (w *RunWorkflow) endDecidedHeld(ctx context.Context, entry runrecord.Entry) error {
	rec := entry.Record
	if w.JS == nil || w.Keys == nil {
		return errors.New("agent: end decided held run: held state store is not configured")
	}
	cctx, cancel := context.WithTimeout(ctx, capabilityTransitionTimeout)
	defer cancel()
	store, err := openHeldStore(cctx, w.JS, w.Keys, rec.TenantKey)
	if err != nil {
		return fmt.Errorf("agent: open held state: %w", err)
	}
	holder, err := store.Retire(cctx, rec.AT, entry.Run, sweeperRetireOwner)
	if err != nil {
		return fmt.Errorf("agent: retire held state: %w", err)
	}
	if holder != "" {
		claimant, err := w.Records.Get(cctx, rec.TenantKey, holder)
		switch {
		case errors.Is(err, runrecord.ErrNotFound):
			// The claimant has no record (yet): leave the run to it.
			return nil
		case err != nil:
			return fmt.Errorf("agent: read the claimant's run record: %w", err)
		case claimant.State == runrecord.StateRunning:
			return nil
		}
		// The claimant ended without consuming the state: its claim is orphaned.
		if err := store.Discard(cctx, rec.AT, entry.Run); err != nil {
			return fmt.Errorf("agent: discard held state: %w", err)
		}
	}
	if _, err := w.Records.SetState(cctx, rec.TenantKey, entry.Run, runrecord.StateHeld, runrecord.StateFinished); err != nil {
		return fmt.Errorf("agent: end decided held run: %w", err)
	}
	return nil
}

// SweepHeldStates runs heldstate.Sweep over every tenant's held-state store:
// objects past held_until + 1 h and claim markers whose object is gone are
// removed. It returns how many objects and markers it removed; one store's
// failure does not stop the rest.
func (w *RunWorkflow) SweepHeldStates(ctx context.Context, now time.Time) (int, error) {
	if w.JS == nil || w.Keys == nil {
		return 0, nil
	}
	lister := w.JS.ObjectStoreNames(ctx)
	var names []string
	for name := range lister.Name() {
		if strings.HasPrefix(name, heldStoreBucketPrefix) {
			names = append(names, name)
		}
	}
	if err := lister.Error(); err != nil {
		return 0, fmt.Errorf("agent: list held-state stores: %w", err)
	}
	removed := 0
	var errs []error
	for _, name := range names {
		tk, err := tenancy.ParseKey(strings.TrimPrefix(name, heldStoreBucketPrefix))
		if err != nil {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, capabilityExpiryTimeout)
		store, err := openHeldStore(cctx, w.JS, w.Keys, tk)
		if err == nil {
			var n int
			n, err = store.Sweep(cctx, now)
			removed += n
		}
		cancel()
		if err != nil {
			errs = append(errs, err)
		}
	}
	return removed, errors.Join(errs...)
}

// heldStoreBucketPrefix is heldstate's object-store bucket prefix.
const heldStoreBucketPrefix = "held-"

// discardHeldForCapability removes the sealed state of an expired held run with
// the owner-free Discard.
func (w *RunWorkflow) discardHeldForCapability(ctx context.Context, rec runrecord.Record, run string) error {
	if w.JS == nil || w.Keys == nil {
		return errors.New("agent: expire held approval: held state store is not configured")
	}
	cctx, cancel := context.WithTimeout(ctx, capabilityTransitionTimeout)
	defer cancel()
	store, err := openHeldStore(cctx, w.JS, w.Keys, rec.TenantKey)
	if err != nil {
		return fmt.Errorf("agent: open held state: %w", err)
	}
	if err := store.Discard(cctx, rec.AT, run); err != nil {
		return fmt.Errorf("agent: discard held state: %w", err)
	}
	return nil
}

// publishHeldExpired emits approval.resolved{reason} (capability_off or
// expired) on the run's event stream. The run is no longer executing, so the
// event id is derived outside a Restate handler.
func (w *RunWorkflow) publishHeldExpired(ctx context.Context, run string, rec runrecord.Record, reason string) error {
	if w.Pub == nil {
		return errors.New("agent: publish approval.resolved: publisher is not configured")
	}
	raw, err := encodePayload(approvalResolved{
		Name:       approvalResolvedName,
		ApprovalID: rec.PendingApproval,
		Approved:   false,
		Reason:     reason,
	})
	if err != nil {
		return fmt.Errorf("agent: encode approval.resolved: %w", err)
	}
	eventID := capabilityOffEventID(rec.PendingApproval)
	if reason != capabilityOffAuthor {
		eventID = heldExpiryEventID(reason, rec.PendingApproval)
	}
	cctx, cancel := context.WithTimeout(ctx, capabilityTransitionTimeout)
	defer cancel()
	if err := w.Pub.Publish(cctx, events.Event{
		TenantKey:     rec.TenantKey,
		RunID:         run,
		EventID:       eventID,
		MsgID:         eventID,
		CorrelationID: rec.MJTI,
		Type:          events.Custom,
		Payload:       raw,
	}); err != nil {
		return fmt.Errorf("agent: publish approval.resolved: %w", err)
	}
	return nil
}

// capabilityOffEventID returns the deterministic event id of one approval's
// capability_off transition. Another replica or a retry that observes the
// approval already expired derives the same id, so both consumers and the
// stream's Nats-Msg-Id deduplication can collapse the duplicate.
func capabilityOffEventID(approvalID string) string {
	sum := sha256.Sum256([]byte("approval.resolved|capability_off|" + approvalID))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// heldExpiryEventID is the deterministic event id of one approval's expiry at
// held_until, so a retry or another replica derives the same id.
func heldExpiryEventID(reason, approvalID string) string {
	sum := sha256.Sum256([]byte("approval.resolved|" + reason + "|" + approvalID))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// heldExpiredReason is approval.resolved's reason for a hold that reached its
// held_until.
const heldExpiredReason = "expired"

// heldSweepLog is the fixed log line of a failed held-expiry pass; it never
// carries the ingress error, whose path contains the tenant key and run id.
const heldSweepLog = "agent: expire held approvals at held_until failed"

// heldStateSweepLog is the fixed log line of a failed held-state sweep
// (objects past held_until + 1 h, orphaned claim markers); it never carries
// the store error, whose text may name the tenant key.
const heldStateSweepLog = "agent: sweep held states failed"

// ExpireHeldPastUntil is the hold sweeper's expiry pass (§9a, §17): every held
// run whose held_until has passed moves held -> expired through
// RunSignals/Transition with author sweeper:<held_until>, which enqueues
// approval_resolved{expired}; its sealed state is discarded, approval.resolved
// {expired} is published and its record ends. It returns how many runs it
// expired; one run's failure does not stop the rest.
func (w *RunWorkflow) ExpireHeldPastUntil(ctx context.Context, now time.Time) (int, error) {
	if w.Records == nil || w.Ingress == nil {
		return 0, nil
	}
	entries, err := w.listHeldMatching(ctx, func(rec runrecord.Record) bool {
		return rec.HeldUntil > 0 && now.Unix() >= rec.HeldUntil
	})
	if err != nil {
		return 0, err
	}
	expired := 0
	var errs []error
	for _, entry := range entries {
		author := fmt.Sprintf("sweeper:%d", entry.Record.HeldUntil)
		if err := w.expireOneHeld(ctx, entry, author, heldExpiredReason); err != nil {
			errs = append(errs, err)
			continue
		}
		expired++
	}
	return expired, errors.Join(errs...)
}

// SweepHeldExpiries runs ExpireHeldPastUntil, then SweepHeldStates, every
// interval until ctx ends.
func SweepHeldExpiries(ctx context.Context, w *RunWorkflow, interval time.Duration) {
	if w == nil || interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := w.ExpireHeldPastUntil(ctx, time.Now()); err != nil && ctx.Err() == nil {
				slog.Warn(heldSweepLog)
			}
			if _, err := w.SweepHeldStates(ctx, time.Now()); err != nil && ctx.Err() == nil {
				slog.Warn(heldStateSweepLog)
			}
			if _, err := w.AbandonStuckRuns(ctx, time.Now()); err != nil && ctx.Err() == nil {
				slog.Warn(abandonSweepFailedLog)
			}
		}
	}
}

// The fixed watcher log messages. They never carry the ingress error, whose
// path contains the tenant key and run id.
const (
	capabilityExpiryRemovalLog   = "agent: expire held approvals after capability removal failed"
	capabilityExpiryStartupLog   = "agent: expire held approvals at startup failed"
	capabilityExpiryPermanentLog = "agent: expire held approvals skipped a permanently failing held run"
)

// capabilityResweepLoop runs full lost-capability sweeps off the change loop.
// A sweep that reports an exhausted per-run retry or list failure is retried
// with exponential backoff; each start wakes on a trigger carrying its fixed
// log message.
func capabilityResweepLoop(ctx context.Context, reg *appauth.Registry, w *RunWorkflow, triggers <-chan string, completed chan<- struct{}) {
	settings := loadCapabilityRetrySettings()
	delay := settings.initial
	if delay <= 0 {
		delay = time.Millisecond
	}
	resetDelay := func() {
		delay = settings.initial
		if delay <= 0 {
			delay = time.Millisecond
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case logMsg := <-triggers:
			for {
				if ctx.Err() != nil {
					return
				}
				err := w.sweepLostCapabilityHolds(ctx, reg, logMsg)
				if err == nil {
					select {
					case completed <- struct{}{}:
					default:
					}
					resetDelay()
					break
				}
				if ctx.Err() != nil {
					return
				}
				if err := settings.wait(ctx, delay); err != nil {
					return
				}
				delay *= 2
				if delay > settings.max {
					delay = settings.max
				}
			}
		}
	}
}

// WatchIssuerCapabilityRemovals subscribes to Registry changes and expiring
// held approvals when an entry loses the signals or landing capability (or the
// entry itself disappears). A suspension changes only an endpoint or audience
// and leaves held approvals untouched until their own held_until.
//
// The startup sweep and full resweeps run in a separate worker so the change
// loop starts regardless of a slow or failing sweep. A dropped registry change
// (subscription overflow) and an exhausted per-run retry both trigger a full
// lost-capability sweep.
func WatchIssuerCapabilityRemovals(ctx context.Context, reg *appauth.Registry, w *RunWorkflow) {
	if reg == nil || w == nil {
		return
	}
	changes, stop := reg.Subscribe()
	defer stop()
	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()

	resweeps := make(chan string, 1)
	signalResweep := func(logMsg string) {
		select {
		case resweeps <- logMsg:
		default:
		}
	}
	completed := make(chan struct{}, 1)
	resweepDone := make(chan struct{})
	go func() {
		defer close(resweepDone)
		capabilityResweepLoop(watchCtx, reg, w, resweeps, completed)
	}()
	defer func() {
		stopWatch()
		<-resweepDone
	}()

	signalResweep(capabilityExpiryStartupLog)
	for {
		select {
		case <-watchCtx.Done():
			return
		case <-reg.Overflow():
			signalResweep(capabilityExpiryRemovalLog)
		case change, ok := <-changes:
			if !ok {
				// A file registry has no change stream: wait for its startup
				// sweep to complete, as a synchronous caller expects. A closed
				// KV subscription has nothing more to deliver.
				if reg.Overflow() == nil {
					select {
					case <-completed:
					case <-watchCtx.Done():
					}
				}
				return
			}
			if !issuerLostHoldCapabilities(reg, change) {
				continue
			}
			issuerKey := tenancy.IssuerKeyFor(change.Issuer)
			err := w.sweepMatchingWithRetry(watchCtx, func(rec runrecord.Record) bool {
				return rec.IssuerKey == issuerKey
			}, capabilityAppNames(reg), capabilityExpiryRemovalLog)
			if err != nil {
				signalResweep(capabilityExpiryRemovalLog)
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
