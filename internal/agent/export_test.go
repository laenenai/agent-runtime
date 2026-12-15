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
