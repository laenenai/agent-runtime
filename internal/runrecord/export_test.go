package runrecord

import (
	"context"

	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// PutLiveForTest writes a running live entry for the run from its current
// record, as a first try that changed only the live set would have left it.
func (s *Store) PutLiveForTest(ctx context.Context, tk tenancy.Key, run string) error {
	return s.PutLiveStateForTest(ctx, tk, run, StateRunning)
}

// PutLiveStateForTest writes a live entry for the run in state from its
// current record, as a delayed live write that lost a race would leave it.
func (s *Store) PutLiveStateForTest(ctx context.Context, tk tenancy.Key, run, state string) error {
	key, err := Key(tk, run)
	if err != nil {
		return err
	}
	rec, err := s.Get(ctx, tk, run)
	if err != nil {
		return err
	}
	rec.State = state
	s.syncLive(ctx, key, rec)
	return nil
}

// SetLiveWriteFailForTest makes live write attempts fail while f returns
// true, and returns a function restoring the previous hook.
func SetLiveWriteFailForTest(f func() bool) func() {
	prev := liveWriteFailForTest
	liveWriteFailForTest = f
	return func() { liveWriteFailForTest = prev }
}
