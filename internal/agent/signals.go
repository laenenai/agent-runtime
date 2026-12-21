package agent

import (
	"context"
	"errors"
	"fmt"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// beforeRunStoppedEnqueueForTest is invoked after the run's final event is
// published and before run_stopped is enqueued. It exists only in the test
// binary so a test can crash the run between the two (W3-3).
var beforeRunStoppedEnqueueForTest func() error

// signalBinding is the run's binding for its signals (§17): the call token's
// run binding, the internal thread id, the thread's snapshot of the signals
// capability and the run's maximum end. A legacy run has none.
func (d *durableRun) signalBinding() *runsignals.Binding {
	if !d.appThread {
		return nil
	}
	return &runsignals.Binding{
		Iss:     d.startedSettings.Iss,
		AppName: d.appName.String(),
		Sub:     d.user,
		Tenant:  d.tenant,
		Thread:  d.startedSettings.Thread,
		Space:   d.space,
		MJTI:    d.mjti,
		Agent:   d.agent,
		Grant:   d.grant,
		AT:      d.internalThreadID(),
		Signals: d.capabilities[appauth.CapSignals],
		MaxEnd:  d.maxRunEnd(),
	}
}

// internalThreadID is the run's at_ thread id, the address of its keys.
func (d *durableRun) internalThreadID() string {
	at := d.threadID
	if d.startedSettings.Thread != "" && at == d.startedSettings.Thread {
		at = appauth.InternalThreadID(d.startedSettings.Iss, at)
	}
	return at
}

// maxRunEnd is the run's maximum end in Unix seconds from the settings it
// started with (§2.9); zero for a legacy run.
func (d *durableRun) maxRunEnd() int64 {
	if !d.appThread || d.messageIAT <= 0 {
		return 0
	}
	return appauth.MaxRunEnd(d.messageIAT, d.startedSettings, d.startedSettings).Unix()
}

// approvalSignals lists the signals of one of the run's own approval
// transitions: approval_requested for the creation (built by requestApproval)
// and approval_resolved with the target state otherwise.
func (d *durableRun) approvalSignals(approvalID, from, to string) ([]runsignals.Signal, error) {
	if !d.appThread {
		return nil, nil
	}
	if from == "" || from == runsignals.StateNone {
		if d.pendingRequest == nil || d.pendingRequest.ID != runsignals.SignalID(d.runID, runsignals.KindApprovalRequested+"/"+approvalID) {
			return nil, nil
		}
		return []runsignals.Signal{*d.pendingRequest}, nil
	}
	outcome, ok := runsignals.OutcomeForTransition(to)
	if !ok {
		return nil, nil
	}
	sig, err := runsignals.ApprovalResolved(d.runID, approvalID, outcome)
	if err != nil {
		return nil, fmt.Errorf("agent: approval signal: %w", err)
	}
	// The run seals every signal it emits itself, in a journaled step that
	// retries without a time limit: a key-store outage delays the run but
	// never fails it or loses the signal. The object's bounded seal is only
	// for callers that retry on Unavailable.
	sealed, ok, err := d.sealSignal(sig)
	if err != nil || !ok {
		return nil, err
	}
	return []runsignals.Signal{sealed}, nil
}

// runStopReason maps a run's stop to run_stopped's closed reason list (§17).
// A normal finish and a hold emit no signal. A stop with no contract
// equivalent (registry_unavailable, model_key_unavailable,
// hold_state_too_large) is reported as failed.
func runStopReason(stopReason string) (string, bool) {
	switch stopReason {
	case "", "final", stopAwaitingApproval:
		return "", false
	case stopLimitSteps:
		return runsignals.ReasonLimitSteps, true
	case stopLimitTime:
		return runsignals.ReasonLimitTime, true
	case stopPolicy, stopRegistryPolicy:
		return runsignals.ReasonPolicy, true
	case stopControlsUnavailable:
		return runsignals.ReasonControlsUnavailable, true
	case stopDecisionDeliveryFailed:
		return runsignals.ReasonDecisionDeliveryFailed, true
	case stopAppStopped:
		// An app control stop is the app's kill switch, not a cancel: policy,
		// outcome stopped, and the run lands (Change P-3). stopped_by_app is
		// the app's cancel_run only (cancelStopReason).
		return runsignals.ReasonPolicy, true
	default:
		return runsignals.ReasonFailed, true
	}
}

// cancelDecision is the journaled answer to why a cancelled run stopped.
type cancelDecision struct {
	Reason string `json:"reason"`
}

// cancelReasonRetryDuration bounds the retries of cancelStopReason's reads. It
// is a variable so a test can exhaust it quickly.
var cancelReasonRetryDuration = 30 * time.Second

// errCancelReasonRead marks a failed read; the step is retried.
var errCancelReasonRead = errors.New("agent: read why the run was cancelled")

// cancelStopReason reads, in one journaled step, why a cancelled run stopped
// (decideCancelReason). A run off an app thread has no app records: an
// operator's cancel of this one run (stopped_by_operator).
func (d *durableRun) cancelStopReason() (string, error) {
	if !d.appThread {
		return runsignals.ReasonStoppedByOperator, nil
	}
	return d.w.decideCancelReason(d.ctx, cancelReasonScope{
		TK:        d.tenantKey,
		IssuerKey: tenancy.IssuerKeyFor(d.startedSettings.Iss),
		HasIssuer: d.startedSettings.Iss != "",
		AT:        d.internalThreadID(),
		MJTI:      d.mjti,
		Model:     d.model,
	})
}

// cancelReasonScope names what a cancelled run's stop reason is read from.
// An empty MJTI skips the cancel_run record, HasIssuer false the end_thread
// tombstone, and an empty Model the model kill switch.
type cancelReasonScope struct {
	TK        tenancy.Key
	IssuerKey tenancy.IssuerKey
	HasIssuer bool
	AT        string
	MJTI      string
	Model     string
}

// decideCancelReason reads, in one journaled step on ctx, why a cancelled run
// stopped: the app's cancel_run of the run's mjti (stopped_by_app), the app's
// end_thread of its thread (thread_ended), an operator's runs or model kill
// switch (policy: such a run is stopped, not cancelled), or otherwise an
// operator's cancel of this one run (stopped_by_operator). The run and
// Run/Cancel (for a held run) both decide with it. A failed read is never
// taken as "nothing found": the step is retried for up to
// cancelReasonRetryDuration, and if the stores stay unreadable the reason is
// controls_unavailable, the closed list's reason for exactly that.
func (w *RunWorkflow) decideCancelReason(ctx restate.Context, sc cancelReasonScope) (string, error) {
	dec, err := restate.Run(ctx, func(rc restate.RunContext) (cancelDecision, error) {
		if w.AppControls != nil {
			cctx, cancel := context.WithTimeout(rc, appControlCheckTimeout)
			defer cancel()
			if sc.MJTI != "" {
				cancelled, err := w.AppControls.Cancelled(cctx, sc.TK, sc.AT, sc.MJTI, time.Now().UTC())
				if err != nil {
					return cancelDecision{}, errCancelReasonRead
				}
				if cancelled {
					return cancelDecision{Reason: runsignals.ReasonStoppedByApp}, nil
				}
			}
			if sc.HasIssuer {
				ended, err := w.AppControls.Ended(cctx, sc.IssuerKey, sc.AT)
				if err != nil {
					return cancelDecision{}, errCancelReasonRead
				}
				if ended {
					return cancelDecision{Reason: runsignals.ReasonThreadEnded}, nil
				}
			}
		}
		if w.Controls != nil {
			snapshot := w.Controls.Snapshot()
			now := time.Now().UTC()
			if _, ok := snapshot.Stopped(controls.KindRuns, "", sc.TK, now); ok {
				return cancelDecision{Reason: runsignals.ReasonPolicy}, nil
			}
			if sc.Model != "" {
				if _, ok := snapshot.Stopped(controls.KindModel, sc.Model, sc.TK, now); ok {
					return cancelDecision{Reason: runsignals.ReasonPolicy}, nil
				}
			}
		}
		return cancelDecision{Reason: runsignals.ReasonStoppedByOperator}, nil
	}, restate.WithMaxRetryDuration(cancelReasonRetryDuration),
		restate.WithInitialRetryInterval(100*time.Millisecond),
		restate.WithMaxRetryInterval(2*time.Second))
	if err != nil {
		if restate.IsTerminalError(err) {
			return runsignals.ReasonControlsUnavailable, nil
		}
		return "", err
	}
	return dec.Reason, nil
}

// resolveOpenApproval resolves the run's last approval before run_stopped is
// enqueued, so approval_resolved always precedes run_stopped (W4-1). A run
// that stops withdraws its pending approval: pending -> cancelled, the
// transition the cancel and undeliverable-decision paths make. A record
// already resolved by someone else is left alone, and the same signal id makes
// a second enqueue a no-op.
func (d *durableRun) resolveOpenApproval() error {
	if !d.approvalsEnabled() || d.lastApprovalID == "" {
		return nil
	}
	to := approvalstate.StateCancelled
	// A call to the object returns only terminal errors (Restate retries
	// transient ones). A store that refuses the change leaves the record for
	// the sweeper; it must not fail a run that is already ending, as the
	// undeliverable-decision path does.
	_, _ = d.transitionApproval(d.lastApprovalID, approvalstate.StatePending, to, "run:"+d.runID, "", "", "", "")
	return nil
}

// emitRunStopped enqueues run_stopped as a journaled call to the run's outbox,
// right after the step that published the run's final event (W3-3): a replay
// re-sends it and the deterministic signal id makes it idempotent.
func (d *durableRun) emitRunStopped(reason string) error {
	if !d.approvalsEnabled() {
		return nil
	}
	plain, err := runsignals.RunStopped(d.runID, reason)
	if err != nil {
		return fmt.Errorf("agent: run_stopped: %w", err)
	}
	// Sealed by the run, without a time limit (see approvalSignals).
	sig, ok, err := d.sealSignal(plain)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	objKey, err := runsignals.ObjectKey(d.tenantKey, d.runID)
	if err != nil {
		return fmt.Errorf("agent: run signals key: %w", err)
	}
	if beforeRunStoppedEnqueueForTest != nil {
		if err := beforeRunStoppedEnqueueForTest(); err != nil {
			return err
		}
	}
	if _, err := restate.Object[restate.Void](d.ctx, "RunSignals", objKey, "Enqueue").Request(runsignals.EnqueueInput{
		Binding: d.signalBinding(),
		Signals: []runsignals.Signal{sig},
	}); err != nil {
		return fmt.Errorf("agent: enqueue run_stopped: %w", err)
	}
	return nil
}

// sealTimeout bounds the run's seal step.
const signalSealTimeout = 10 * time.Second

// sealSignal seals a signal's body with the run's keys in a journaled step, so
// the body's plaintext (approval_requested's arguments) never becomes the
// Restate input of the outbox's Transition (§17), and the object never seals
// for the run. The step keeps Restate's default retry policy, with no time
// limit: a key-store outage only delays the run. It reports false when the
// run has no key store, in which case the signal is not sent at all.
func (d *durableRun) sealSignal(sig runsignals.Signal) (runsignals.Signal, bool, error) {
	sealer := &runsignals.Sealer{JS: d.w.JS, Keys: d.w.Keys}
	if !sealer.Configured() || !d.appThread {
		return runsignals.Signal{}, false, nil
	}
	at := d.internalThreadID()
	sealed, err := restate.Run(d.ctx, func(rc restate.RunContext) (runsignals.Signal, error) {
		cctx, cancel := context.WithTimeout(rc, signalSealTimeout)
		defer cancel()
		out, err := sealer.SealSignal(cctx, d.tenantKey, at, d.runID, sig)
		if err != nil {
			return runsignals.Signal{}, errors.New("agent: seal the approval signal")
		}
		return out, nil
	})
	if err != nil {
		return runsignals.Signal{}, false, err
	}
	return sealed, true, nil
}
