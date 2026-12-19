package agent_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// countingIngress answers every Abandon as won after delay and counts calls.
type countingIngress struct {
	calls atomic.Int32
	delay time.Duration
}

func (c *countingIngress) Call(_ context.Context, _, _, _ string, _, out any) error {
	c.calls.Add(1)
	time.Sleep(c.delay)
	if won, ok := out.(*bool); ok {
		*won = true
	}
	return nil
}

func (c *countingIngress) ResolveAwakeable(context.Context, string, any) error { return nil }

// TestAbandonSweepBounded (Kin review 4): one stuck-run sweep asks Abandon of
// at most its maximum count of runs and stops at its time budget; the rest
// wait for the next sweep. It logs fixed messages only, never a run id.
func TestAbandonSweepBounded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "t1")
	past := time.Now().Add(-3 * time.Hour).Unix()
	runs := []string{"stuckrun1", "stuckrun2", "stuckrun3", "stuckrun4", "stuckrun5"}
	for _, run := range runs {
		if err := records.Put(ctx, run, runrecord.Record{
			TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor("iss-a"), AT: "at_1", MJTI: "mjti_" + run,
			State: runrecord.StateRunning, MaxEnd: past,
		}); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	// The count bound.
	restore := agent.SetAbandonSweepBoundsForTest(2, time.Minute)
	ing := &countingIngress{}
	w := &agent.RunWorkflow{Records: records, Ingress: ing}
	if n, err := w.AbandonStuckRuns(ctx, time.Now()); err != nil || n != 2 || ing.calls.Load() != 2 {
		t.Fatalf("count-bounded sweep = %d, %v with %d calls; want 2 and 2", n, err, ing.calls.Load())
	}
	restore()

	// The time bound.
	defer agent.SetAbandonSweepBoundsForTest(100, 300*time.Millisecond)()
	slow := &countingIngress{delay: 200 * time.Millisecond}
	w = &agent.RunWorkflow{Records: records, Ingress: slow}
	if n, err := w.AbandonStuckRuns(ctx, time.Now()); err != nil || n != 2 || slow.calls.Load() != 2 {
		t.Fatalf("time-bounded sweep = %d, %v with %d calls; want 2 and 2", n, err, slow.calls.Load())
	}

	text := logs.String()
	if !strings.Contains(text, "reached its bound") {
		t.Errorf("logs lack the capped message: %s", text)
	}
	for _, run := range runs {
		if strings.Contains(text, run) {
			t.Errorf("logs carry run id %s: %s", run, text)
		}
	}
}
