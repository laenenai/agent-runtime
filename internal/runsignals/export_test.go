package runsignals

// SetAfterTransitionCASForTest installs the hook run between a transition's
// record change and its enqueue, and returns a function restoring the old one.
func SetAfterTransitionCASForTest(f func(approvalKey string) error) func() {
	prev := afterTransitionCASForTest
	afterTransitionCASForTest = f
	return func() { afterTransitionCASForTest = prev }
}

// Backoff exposes the retry schedule.
func (o *Object) Backoff(attempt int) int64 { return int64(o.backoff(attempt)) }
