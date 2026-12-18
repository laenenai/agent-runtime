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

// TestEndThreadWritesTombstoneAfterCancels proves end_thread cancels every
// running and held run of the thread before it writes the permanent tombstone.
// The hook fires just before each cancel and observes no tombstone yet; after
// the command returns the tombstone exists and both runs are cancelled.
func TestEndThreadWritesTombstoneAfterCancels(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
	w.seedRun(t, "run_held_a", "mjti_held_a", runrecord.StateHeld, "")
	w.seedRun(t, "run_held_b", "mjti_held_b", runrecord.StateHeld, "")

	var mu sync.Mutex
	var sawEnded []bool
	var sawErr []error
	restore := agent.SetBeforeEndThreadCancelForTest(func(string) {
		ended, err := w.store.Ended(w.ctx, tenancy.IssuerKeyFor(appTestIssuer), w.at)
		mu.Lock()
		sawEnded = append(sawEnded, ended)
		sawErr = append(sawErr, err)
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
	defer mu.Unlock()
	if len(sawEnded) != 2 {
		t.Errorf("cancel hook calls = %d, want 2 (both held runs)", len(sawEnded))
	}
	for i, ended := range sawEnded {
		if sawErr[i] != nil {
			t.Errorf("tombstone read before cancel %d: %v", i, sawErr[i])
		}
		if ended {
			t.Errorf("tombstone was written before cancel %d completed", i)
		}
	}
	if ended, err := w.store.Ended(w.ctx, tenancy.IssuerKeyFor(appTestIssuer), w.at); err != nil || !ended {
		t.Fatalf("Ended after end_thread = %v, %v; want true", ended, err)
	}
	for _, runID := range []string{"run_held_a", "run_held_b"} {
		if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled {
			t.Errorf("run %s state = %q, want cancelled", runID, rec.State)
		}
	}
}
