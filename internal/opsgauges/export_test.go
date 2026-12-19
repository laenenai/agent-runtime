package opsgauges

import (
	"context"
	"testing"
)

// CursorsForTest reads the walk cursors kept with the lease.
func (r *Repairer) CursorsForTest(ctx context.Context, t *testing.T) LeaseCursors {
	t.Helper()
	l, _, err := r.readLease(ctx)
	if err != nil {
		t.Fatalf("readLease: %v", err)
	}
	return l.Cursors
}
