package approvalstate

import (
	"context"
	"time"
)

// PutLiveForTest writes a pending live entry for key, as a first try that
// changed only the live set would have left it.
func (s *Store) PutLiveForTest(ctx context.Context, key string) error {
	s.syncLive(ctx, key, StatePending)
	return nil
}

// SetLiveWriteFailForTest makes live write attempts fail while f returns
// true, and returns a function restoring the previous hook.
func SetLiveWriteFailForTest(f func() bool) func() {
	prev := liveWriteFailForTest
	liveWriteFailForTest = f
	return func() { liveWriteFailForTest = prev }
}

// LiveWriteBoundForTest is the longest a live write can hold its caller:
// every attempt's deadline plus the delays between attempts.
func LiveWriteBoundForTest() time.Duration {
	return time.Duration(liveAttempts)*liveAttemptTimeout + time.Duration(liveAttempts-1)*liveRetryDelay
}
