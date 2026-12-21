package agent

import (
	"context"
	"time"

	"github.com/laenenai/agent-runtime/internal/approvalstate"
)

// SetModelMaxAttemptsForTest overrides the model-step retry budget and returns
// a function that restores the previous value. It exists only in the test
// binary so an integration test can exhaust the budget without waiting for the
// production default.
func SetModelMaxAttemptsForTest(n uint) (restore func()) {
	previous := modelMaxAttempts
	modelMaxAttempts = n
	return func() { modelMaxAttempts = previous }
}

// SetApprovalTimeoutForTest overrides the approval wait and returns a function
// that restores the previous value. It exists only in the test binary so an
// integration test can observe a timeout without waiting ten minutes.
func SetApprovalTimeoutForTest(d time.Duration) (restore func()) {
	previous := approvalTimeout
	approvalTimeout = d
	return func() { approvalTimeout = previous }
}

// SetApprovalPollForTest overrides the delivery-backstop poll schedule and the
// consecutive-failure bound, and returns a function that restores them.
func SetApprovalPollForTest(initial, ceiling time.Duration, failCap int) (restore func()) {
	prevInitial, prevMax, prevCap := approvalPollInitial, approvalPollMax, approvalPollFailCap
	approvalPollInitial, approvalPollMax, approvalPollFailCap = initial, ceiling, failCap
	return func() {
		approvalPollInitial, approvalPollMax, approvalPollFailCap = prevInitial, prevMax, prevCap
	}
}

// SetApprovalDeliveryRetryForTest overrides ApprovalDelivery's retry budget
// and intervals, and returns a function that restores them. It exists only in
// the test binary so an integration test can exhaust delivery quickly.
func SetApprovalDeliveryRetryForTest(attempts uint, initial, ceiling time.Duration) (restore func()) {
	prevAttempts, prevInitial, prevMax := approvalDeliveryAttempts, approvalDeliveryInitialInterval, approvalDeliveryMaxInterval
	approvalDeliveryAttempts, approvalDeliveryInitialInterval, approvalDeliveryMaxInterval = attempts, initial, ceiling
	return func() {
		approvalDeliveryAttempts, approvalDeliveryInitialInterval, approvalDeliveryMaxInterval = prevAttempts, prevInitial, prevMax
	}
}

// SetBeforeHoldRecordCASForTest installs a hook invoked after the hold's
// approval pending -> held CAS has won and before the run record moves
// running -> held. It exists only in the test binary so a test can cancel the
// run in between the two CASes deterministically.
func SetBeforeHoldRecordCASForTest(fn func(approvalID string) error) (restore func()) {
	prev := beforeHoldRecordCASForTest
	beforeHoldRecordCASForTest = fn
	return func() { beforeHoldRecordCASForTest = prev }
}

// SetBeforeCapabilityExpiryForTest installs a hook invoked before one held run
// is expired for a capability removal. It exists only in the test binary so a
// test can fail one run without stopping the rest of the sweep.
func SetBeforeCapabilityExpiryForTest(fn func(run string) error) (restore func()) {
	prev := beforeCapabilityExpiryForTest
	beforeCapabilityExpiryForTest = fn
	return func() { beforeCapabilityExpiryForTest = prev }
}

// SetCapabilityRetryForTest overrides the capability-expiry retry backoff and
// the wait function, and returns a function that restores them. It exists only
// in the test binary so a test can observe retries without waiting out the
// production backoff.
func SetCapabilityRetryForTest(initial, ceiling time.Duration, wait func(context.Context, time.Duration) error) (restore func()) {
	capabilityRetryMu.Lock()
	prevInitial, prevCeiling, prevWait := capabilityRetryInitial, capabilityRetryMax, capabilityRetryWait
	capabilityRetryInitial, capabilityRetryMax = initial, ceiling
	if wait != nil {
		capabilityRetryWait = wait
	}
	capabilityRetryMu.Unlock()
	return func() {
		capabilityRetryMu.Lock()
		capabilityRetryInitial, capabilityRetryMax, capabilityRetryWait = prevInitial, prevCeiling, prevWait
		capabilityRetryMu.Unlock()
	}
}

// SetBeforeApprovalTimeoutTransitionForTest installs a hook invoked just
// before the timeout path's pending -> expired|held CAS.
func SetBeforeApprovalTimeoutTransitionForTest(fn func(approvalID string)) (restore func()) {
	prev := beforeApprovalTimeoutTransition
	beforeApprovalTimeoutTransition = fn
	return func() { beforeApprovalTimeoutTransition = prev }
}

// SetAfterApprovalDecidedForTest installs the afterApprovalDecidedForTest
// hook: called once the record wait returned an answer the run acts on (a
// decided record, an app stop or an operator's tool switch), after the wait's
// cancel checks and before the run acts on it.
func SetAfterApprovalDecidedForTest(fn func(approvalID string)) (restore func()) {
	prev := afterApprovalDecidedForTest
	afterApprovalDecidedForTest = fn
	return func() { afterApprovalDecidedForTest = prev }
}

// SetAfterCancelApplyForTest installs a hook invoked after the AppControl/Cancel
// handler durably writes the cancel record and before it changes any approval
// record or resolves an awakeable. Returning a non-nil error fails the attempt
// so Restate retries it, exercising crash recovery.
func SetAfterCancelApplyForTest(fn func() error) (restore func()) {
	prev := afterCancelApplyForTest
	afterCancelApplyForTest = fn
	return func() { afterCancelApplyForTest = prev }
}

// SetBeforeCancelApplyForTest installs a hook invoked after the cancel
// handler's step-1 lookup and before its step-2 CAS. Returning a non-nil error
// fails the attempt so Restate retries it. It exists only in the test binary
// so a test can make the run move to a new pending approval between the two
// steps.
func SetBeforeCancelApplyForTest(fn func() error) (restore func()) {
	prev := beforeCancelApplyForTest
	beforeCancelApplyForTest = fn
	return func() { beforeCancelApplyForTest = prev }
}

// SetBeforeCancelApprovalCancelForTest installs a hook invoked just before the
// running-run branch changes a pending approval to cancelled. It exists only in
// the test binary so a test can make a racing hold or approval win the CAS
// deterministically instead of relying on timing.
func SetBeforeCancelApprovalCancelForTest(fn func(approvalID string) error) (restore func()) {
	prev := beforeCancelApprovalCancelForTest
	beforeCancelApprovalCancelForTest = fn
	return func() { beforeCancelApprovalCancelForTest = prev }
}

// SetAfterEndThreadListForTest installs a hook invoked after EndThread's first
// run listing. It exists only in the test binary so a test can start a run
// between that listing and the tombstone in the old order and prove the second
// listing cancels it.
func SetAfterEndThreadListForTest(fn func()) (restore func()) {
	prev := afterEndThreadListForTest
	afterEndThreadListForTest = fn
	return func() { afterEndThreadListForTest = prev }
}

// SetBeforeEndThreadHeldCancelForTest installs a hook invoked just before
// EndThread moves a held run with no pending approval to cancelled. It exists
// only in the test binary so a test can make that transition lose.
func SetBeforeEndThreadHeldCancelForTest(fn func(run string) error) (restore func()) {
	prev := beforeEndThreadHeldCancelForTest
	beforeEndThreadHeldCancelForTest = fn
	return func() { beforeEndThreadHeldCancelForTest = prev }
}

// SetThreadStateTTLForTest overrides how long an idle thread keeps its
// coordination state, and returns a function that restores the previous value.
// It exists only in the test binary so an integration test can watch the state
// expire without waiting a day.
func SetThreadStateTTLForTest(d time.Duration) (restore func()) {
	previous := threadStateTTL
	threadStateTTL = d
	return func() { threadStateTTL = previous }
}

// ResetInflightForTest empties the process-wide in-flight registry, so one
// integration test cannot stop another test's calls. It exists only in the
// test binary.
func ResetInflightForTest() {
	processInflight.mu.Lock()
	processInflight.entries = make(map[*entry]struct{})
	processInflight.mu.Unlock()
}

// SetBeforeRunStoppedEnqueueForTest installs a hook invoked after the run's
// final event is published and before run_stopped is enqueued.
func SetBeforeRunStoppedEnqueueForTest(fn func() error) (restore func()) {
	prev := beforeRunStoppedEnqueueForTest
	beforeRunStoppedEnqueueForTest = fn
	return func() { beforeRunStoppedEnqueueForTest = prev }
}

// RunStopReasonForTest exposes the run's mapping onto run_stopped's reasons.
func RunStopReasonForTest(stop string) (string, bool) { return runStopReason(stop) }

// SetCancelReasonRetryForTest overrides how long cancelStopReason retries its
// reads.
func SetCancelReasonRetryForTest(d time.Duration) (restore func()) {
	prev := cancelReasonRetryDuration
	cancelReasonRetryDuration = d
	return func() { cancelReasonRetryDuration = prev }
}

// SetTransitionRetriesForTest overrides how many times the cancel and
// end_thread handlers try a Transition or Enqueue the outbox refused as
// Unavailable before they give up.
func SetTransitionRetriesForTest(n int) (restore func()) {
	prev := transitionRetries
	transitionRetries = n
	return func() { transitionRetries = prev }
}

// SetBeforeCancelHeldRecordCASForTest installs a hook invoked just before
// AppControl's held branch moves the run record to cancelled, so a test can
// make another canceller win that CAS.
func SetBeforeCancelHeldRecordCASForTest(fn func(run string) error) (restore func()) {
	prev := beforeCancelHeldRecordCASForTest
	beforeCancelHeldRecordCASForTest = fn
	return func() { beforeCancelHeldRecordCASForTest = prev }
}

// SetAfterHoldCancelTransitionForTest installs a hook invoked after the run's
// own held -> cancelled Transition on its hold path, before its run-record CAS.
func SetAfterHoldCancelTransitionForTest(fn func(approvalID string) error) (restore func()) {
	prev := afterHoldCancelTransitionForTest
	afterHoldCancelTransitionForTest = fn
	return func() { afterHoldCancelTransitionForTest = prev }
}

// SetAfterContinuationClaimForTest installs a hook invoked inside the
// continuation's claim step, after Claim succeeded. An error fails the step,
// so Restate retries it with the same continuation run id (claimant).
func SetAfterContinuationClaimForTest(fn func() error) (restore func()) {
	prev := afterContinuationClaimForTest
	afterContinuationClaimForTest = fn
	return func() { afterContinuationClaimForTest = prev }
}

// SetBeforeContinuationClaimForTest installs a hook invoked inside the
// continuation's claim step, before Claim.
func SetBeforeContinuationClaimForTest(fn func()) (restore func()) {
	prev := beforeContinuationClaimForTest
	beforeContinuationClaimForTest = fn
	return func() { beforeContinuationClaimForTest = prev }
}

// SetBeforeHeldActionForTest installs a hook invoked after the continuation's
// re-check and before its held tool step.
func SetBeforeHeldActionForTest(fn func()) (restore func()) {
	prev := beforeHeldActionForTest
	beforeHeldActionForTest = fn
	return func() { beforeHeldActionForTest = prev }
}

// SetRunFailForTest installs a hook that can fail a run at a named step
// ("skills" or "exports").
func SetRunFailForTest(fn func(step string) error) (restore func()) {
	prev := runFailForTest
	runFailForTest = fn
	return func() { runFailForTest = prev }
}

// SetStuckRunGraceForTest overrides how long past its maximum end a running
// run waits before the stuck-run sweep abandons it.
func SetStuckRunGraceForTest(d time.Duration) (restore func()) {
	prev := stuckRunGrace
	stuckRunGrace = d
	return func() { stuckRunGrace = prev }
}

// SetAbandonSweepBoundsForTest overrides one stuck-run sweep's maximum count
// and time budget.
func SetAbandonSweepBoundsForTest(maxRuns int, budget time.Duration) (restore func()) {
	prevMax, prevBudget := abandonSweepMax, abandonSweepBudget
	abandonSweepMax, abandonSweepBudget = maxRuns, budget
	return func() { abandonSweepMax, abandonSweepBudget = prevMax, prevBudget }
}

// StopRunForTest runs the in-flight stopper's run cancel for run of the
// tenant key tenant through ing.
func StopRunForTest(ctx context.Context, tenant, run string, ing Ingress) {
	stopRun(ctx, entry{tenant: tenant, run: run}, ing)
}

// StopSandboxForTest runs the in-flight stopper's sandbox interrupt for
// sandboxID through ing.
func StopSandboxForTest(ctx context.Context, sandboxID string, ing Ingress) {
	stopSandbox(ctx, entry{sandboxID: sandboxID}, ing)
}

// HeldRecordMatchesForTest exposes heldRecordMatches for a unit test.
func HeldRecordMatchesForTest(rec approvalstate.Record, decision, actionHash, approver string) bool {
	return heldRecordMatches(rec, &Continuation{Decision: decision, ActionHash: actionHash, Approver: approver})
}

// ApprovalMaxRearmsForTest is the re-arm cap.
func ApprovalMaxRearmsForTest() int { return approvalMaxRearms }

// SetBeforeCancelHeldRunLookupForTest installs a hook invoked in Run/Cancel
// after the cancel promise is resolved and before the run record is read.
func SetBeforeCancelHeldRunLookupForTest(fn func(runID string)) (restore func()) {
	prev := beforeCancelHeldRunLookupForTest
	beforeCancelHeldRunLookupForTest = fn
	return func() { beforeCancelHeldRunLookupForTest = prev }
}
