package agent

import (
	"context"
	"fmt"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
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
	return []runsignals.Signal{sig}, nil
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
		return runsignals.ReasonStoppedByApp, true
	default:
		return runsignals.ReasonFailed, true
	}
}

// cancelDecision is the journaled answer to why a cancelled run stopped.
type cancelDecision struct {
	Reason string `json:"reason"`
}

// cancelStopReason reads, in one journaled step, why a cancelled run stopped:
// the app's cancel_run of this run's mjti (stopped_by_app), the app's
// end_thread of its thread (thread_ended), or otherwise an operator kill
// (stopped_by_operator). A record that cannot be read is not evidence of the
// app's cancel, so the operator reason remains.
func (d *durableRun) cancelStopReason() (string, error) {
	if d.w.AppControls == nil || !d.appThread {
		return runsignals.ReasonStoppedByOperator, nil
	}
	at := d.internalThreadID()
	issuerKey := tenancy.IssuerKeyFor(d.startedSettings.Iss)
	dec, err := restate.Run(d.ctx, func(rc restate.RunContext) (cancelDecision, error) {
		cctx, cancel := context.WithTimeout(rc, appControlCheckTimeout)
		defer cancel()
		if d.mjti != "" {
			if cancelled, err := d.w.AppControls.Cancelled(cctx, d.tenantKey, at, d.mjti, time.Now().UTC()); err == nil && cancelled {
				return cancelDecision{Reason: runsignals.ReasonStoppedByApp}, nil
			}
		}
		if d.startedSettings.Iss != "" {
			if ended, err := d.w.AppControls.Ended(cctx, issuerKey, at); err == nil && ended {
				return cancelDecision{Reason: runsignals.ReasonThreadEnded}, nil
			}
		}
		return cancelDecision{Reason: runsignals.ReasonStoppedByOperator}, nil
	})
	if err != nil {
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
	sig, err := runsignals.RunStopped(d.runID, reason)
	if err != nil {
		return fmt.Errorf("agent: run_stopped: %w", err)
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
