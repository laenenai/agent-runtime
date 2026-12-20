package agent_test

import (
	"bytes"
	"context"
	"log/slog"
	"strconv"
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

// CallIdempotent forwards to Call; the key is not modelled.
func (c *countingIngress) CallIdempotent(ctx context.Context, service, key, handler, _ string, in, out any) error {
	return c.Call(ctx, service, key, handler, in, out)
}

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
	w := &agent.RunWorkflow{Records: records, Ingress: ing, AbandonKeys: testAbandonKeys{}}
	if n, err := w.AbandonStuckRuns(ctx, time.Now()); err != nil || n != 2 || ing.calls.Load() != 2 {
		t.Fatalf("count-bounded sweep = %d, %v with %d calls; want 2 and 2", n, err, ing.calls.Load())
	}
	restore()

	// The time bound.
	defer agent.SetAbandonSweepBoundsForTest(100, 300*time.Millisecond)()
	slow := &countingIngress{delay: 200 * time.Millisecond}
	w = &agent.RunWorkflow{Records: records, Ingress: slow, AbandonKeys: testAbandonKeys{}}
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

// TestAbandonSweepReadsLiveSet proves the stuck-run sweep reads the runs_live
// set, not the whole runs bucket: a stuck run missing from the live set is not
// asked (the repair pass re-adds it, and the next sweep then asks), and a
// finished run never is.
func TestAbandonSweepReadsLiveSet(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "t1")
	past := time.Now().Add(-3 * time.Hour).Unix()
	for _, run := range []string{"stuck-live", "stuck-missing", "done"} {
		if err := records.Put(ctx, run, runrecord.Record{
			TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor("iss-a"), AT: "at_1", MJTI: "mjti_" + run,
			State: runrecord.StateRunning, MaxEnd: past,
		}); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}
	if won, err := records.SetFinished(ctx, tk, "done", runrecord.StateRunning, ""); err != nil || !won {
		t.Fatalf("SetFinished: %v %v", won, err)
	}
	live, err := records.ScanLive(ctx)
	if err != nil {
		t.Fatalf("ScanLive: %v", err)
	}
	for _, l := range live {
		if l.Run == "stuck-missing" {
			if err := records.DeleteLive(ctx, tk, l.Run, l.Revision); err != nil {
				t.Fatalf("DeleteLive: %v", err)
			}
		}
	}
	ing := &countingIngress{}
	w := &agent.RunWorkflow{Records: records, Ingress: ing, AbandonKeys: testAbandonKeys{}}
	if n, err := w.AbandonStuckRuns(ctx, time.Now()); err != nil || n != 1 || ing.calls.Load() != 1 {
		t.Fatalf("sweep = %d, %v with %d calls; want only the live stuck run", n, err, ing.calls.Load())
	}
	if n, err := records.RepairLive(ctx, time.Now()); err != nil || n != 1 {
		t.Fatalf("RepairLive = %d, %v; want the missing stuck run re-added", n, err)
	}
	if n, err := w.AbandonStuckRuns(ctx, time.Now()); err != nil || n != 2 || ing.calls.Load() != 3 {
		t.Fatalf("sweep after repair = %d, %v with %d calls in all; want both stuck runs", n, err, ing.calls.Load())
	}
}

// TestAbandonSweepSkipsPhantoms proves the stuck-run sweep checks each
// candidate's record before it asks Abandon: a live entry whose record is
// finished or gone is removed without using the sweep's bound, so 60 such
// phantoms, older than a real stuck run, do not stop it from being abandoned
// in the same sweep (Kin review of 7b8c803).
func TestAbandonSweepSkipsPhantoms(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	liveKV, err := js.KeyValue(ctx, runrecord.BucketRunsLive)
	if err != nil {
		t.Fatalf("live bucket: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "t1")
	past := time.Now().Add(-3 * time.Hour).Unix()
	pastS := strconv.FormatInt(past, 10)
	phantom := []byte(`{"issuer_key":"` + tenancy.IssuerKeyFor("iss-a").String() + `","state":"running","since":` + pastS + `,"started":` + pastS + `,"max_end":` + pastS + `}`)
	for i := range 60 {
		run := "phantom" + strconv.Itoa(i)
		if i%2 == 0 {
			// The record is finished; only the live entry was left behind.
			if err := records.Put(ctx, run, runrecord.Record{
				TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor("iss-a"), AT: "at_1", MJTI: "mjti_" + run,
				State: runrecord.StateFinished, MaxEnd: past,
			}); err != nil {
				t.Fatalf("Put: %v", err)
			}
		}
		if _, err := liveKV.Put(ctx, tk.String()+"."+run, phantom); err != nil {
			t.Fatalf("live Put: %v", err)
		}
	}
	if err := records.Put(ctx, "realstuck", runrecord.Record{
		TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor("iss-a"), AT: "at_1", MJTI: "mjti_realstuck",
		State: runrecord.StateRunning, MaxEnd: past,
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	ing := &countingIngress{}
	w := &agent.RunWorkflow{Records: records, Ingress: ing, AbandonKeys: testAbandonKeys{}}
	if n, err := w.AbandonStuckRuns(ctx, time.Now()); err != nil || n != 1 || ing.calls.Load() != 1 {
		t.Fatalf("sweep = %d, %v with %d calls; want only the real stuck run asked", n, err, ing.calls.Load())
	}
	live, err := records.ScanLive(ctx)
	if err != nil {
		t.Fatalf("ScanLive: %v", err)
	}
	for _, l := range live {
		if l.Run != "realstuck" {
			t.Fatalf("phantom %s survived the sweep", l.Run)
		}
	}
}
