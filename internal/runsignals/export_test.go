package runsignals

import "time"

// SetAfterTransitionKVWriteForTest installs the hook run inside the CAS step
// after the store answered, and returns a function restoring the old one.
func SetAfterTransitionKVWriteForTest(f func(approvalKey string, won bool) error) func() {
	prev := afterTransitionKVWriteForTest
	afterTransitionKVWriteForTest = f
	return func() { afterTransitionKVWriteForTest = prev }
}

// SetOnAlreadyMineForTest installs the hook run when a retried CAS step finds
// the record already in its target state by its own author.
func SetOnAlreadyMineForTest(f func(approvalKey string)) func() {
	prev := onAlreadyMineForTest
	onAlreadyMineForTest = f
	return func() { onAlreadyMineForTest = prev }
}

// SetAfterAckForTest installs the hook run after an attempt's Ack returned.
func SetAfterAckForTest(f func(run string)) func() {
	prev := afterAckForTest
	afterAckForTest = f
	return func() { afterAckForTest = prev }
}

// SetSealRetryDurationForTest overrides the seal step's retry bound.
func SetSealRetryDurationForTest(d time.Duration) func() {
	prev := sealRetryDuration
	sealRetryDuration = d
	return func() { sealRetryDuration = prev }
}

// Backoff exposes the retry schedule.
func (o *Object) Backoff(attempt int) int64 { return int64(o.backoff(attempt)) }

// TransitionOfForTest exposes the transition a signal's body names.
func TransitionOfForTest(sig Signal) (string, error) { return transitionOf(sig) }

// SetAfterBacklogReadForTest installs the hook run inside BacklogStore.Note
// between its read and its guarded write.
func SetAfterBacklogReadForTest(f func()) func() {
	prev := afterBacklogReadForTest
	afterBacklogReadForTest = f
	return func() { afterBacklogReadForTest = prev }
}

// SetHeadFailForTest installs the hook that fails Head reads (nil clears it).
func SetHeadFailForTest(f func(key string) error) func() {
	prev := headFailForTest
	headFailForTest = f
	return func() { headFailForTest = prev }
}

// SetAfterGateVerifyForTest installs the hook run right after the gate's
// caller check (outside the journaled step).
func SetAfterGateVerifyForTest(f func() error) func() {
	prev := afterGateVerifyForTest
	afterGateVerifyForTest = f
	return func() { afterGateVerifyForTest = prev }
}
