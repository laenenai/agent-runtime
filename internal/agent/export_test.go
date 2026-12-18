package agent

import "time"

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
