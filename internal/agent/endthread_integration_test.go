package agent_test

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// TestEndThreadRaceStartBetweenListAndTombstone proves the end_thread race
// order: the tombstone is written first, then the thread's runs are cancelled,
// then a second listing cancels any run that started in between. The seam fires
// after the first listing; in the old order that is between the listing and the
// tombstone, so a run seeded there would survive an applied end_thread. In the
// current order the tombstone is already present at the seam and the second
// listing cancels the raced run.
func TestEndThreadRaceStartBetweenListAndTombstone(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})

	var mu sync.Mutex
	seamRan := false
	seamEnded := false
	var seamErr error
	restore := agent.SetAfterEndThreadListForTest(func() {
		mu.Lock()
		if seamRan {
			mu.Unlock()
			return
		}
		seamRan = true
		mu.Unlock()

		ended, err := w.store.Ended(w.ctx, tenancy.IssuerKeyFor(appTestIssuer), w.at)
		if err == nil {
			err = seedRacedRun(w)
		}
		mu.Lock()
		seamEnded = ended
		seamErr = err
		mu.Unlock()
	})
	t.Cleanup(restore)

	now := time.Now()
	raw := w.app.SignControl(map[string]any{
		"tenant":           "t1",
		"action":           "end_thread",
		"reason":           "",
		"seq":              1,
		"decided":          now.Unix(),
		"duration_seconds": 0,
		"jti":              fmt.Sprintf("end_%d", now.UnixNano()),
		"iat":              now.Unix(),
		"exp":              now.Unix() + 300,
		"target":           map[string]any{"kind": "thread", "id": "s1"},
	})
	res, err := w.controlA.ApplyAppControl(w.ctx, connect.NewRequest(&v1.ApplyAppControlRequest{Command: raw}))
	if err != nil {
		t.Fatalf("ApplyAppControl(end_thread): %v", err)
	}
	if got := res.Msg.GetResult(); got != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("end_thread result = %v, want applied", got)
	}

	mu.Lock()
	ran, endedAtList, hookErr := seamRan, seamEnded, seamErr
	mu.Unlock()
	if !ran {
		t.Fatal("the post-list seam never fired")
	}
	if hookErr != nil {
		t.Fatalf("seeding the raced run: %v", hookErr)
	}
	if !endedAtList {
		t.Errorf("tombstone was not present after the first listing; end_thread must write it first")
	}
	if ended, err := w.store.Ended(w.ctx, tenancy.IssuerKeyFor(appTestIssuer), w.at); err != nil || !ended {
		t.Fatalf("Ended after end_thread = %v, %v; want true", ended, err)
	}
	if rec := w.runRecord(t, "run_raced"); rec.State != runrecord.StateCancelled {
		t.Fatalf("raced run state = %q, want cancelled", rec.State)
	}
}

// seedRacedRun writes the durable record of a run that passed its start check
// before the tombstone and became visible after the first listing.
func seedRacedRun(w *cancelWorld) error {
	const (
		runID = "run_raced"
		mjti  = "mjti_raced"
	)
	if err := w.records.PutMJTIIndex(w.ctx, w.tk, w.at, mjti, runID); err != nil {
		return err
	}
	return w.records.Put(w.ctx, runID, runrecord.Record{
		TenantKey: w.tk,
		IssuerKey: tenancy.IssuerKeyFor(appTestIssuer),
		AT:        w.at,
		MJTI:      mjti,
		Space:     w.settings.Space,
		State:     runrecord.StateHeld,
	})
}
