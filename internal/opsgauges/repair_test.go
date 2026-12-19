package opsgauges_test

import (
	"context"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/opsgauges"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// TestRepairRestoresLiveOnOneInstance proves a run and an approval whose live
// writes were lost are re-added by the repair pass and counted again, and
// that only the lease holder runs the pass (Kin review round 2, item 3c).
func TestRepairRestoresLiveOnOneInstance(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	tk := e.putRun(t, issA, "t1", "run-1", runrecord.StateRunning, e.now)
	key, _ := approvalstate.Key(tk, "run-1", "aw_1")
	if _, err := e.approvals.Create(ctx, key, "run:run-1", "sha256:x"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Both live writes are lost.
	runs, _ := e.records.ScanLive(ctx)
	if err := e.records.DeleteLive(ctx, tk, "run-1", runs[0].Revision); err != nil {
		t.Fatalf("DeleteLive: %v", err)
	}
	aps, _ := e.approvals.ScanLive(ctx)
	if err := e.approvals.DeleteLive(ctx, key, aps[0].Revision); err != nil {
		t.Fatalf("DeleteLive: %v", err)
	}
	snap := e.scan(t)
	if snap.RunsInProgress[appAge("app-a", telemetry.AgeLT1m)] != 0 {
		t.Fatal("the run is counted with its live entry lost")
	}

	leases, err := opsgauges.OpenLeases(ctx, e.js)
	if err != nil {
		t.Fatalf("OpenLeases: %v", err)
	}
	first := &opsgauges.Repairer{Runs: e.records, Approvals: e.approvals, Leases: leases}
	second := &opsgauges.Repairer{Runs: e.records, Approvals: e.approvals, Leases: leases}
	ran, n, err := first.RunOnce(ctx)
	if err != nil || !ran || n != 2 {
		t.Fatalf("first RunOnce = %v, %d, %v; want ran, 2 re-added", ran, n, err)
	}
	if ran, _, err := second.RunOnce(ctx); err != nil || ran {
		t.Fatalf("second instance ran the pass while the first holds the lease (%v, %v)", ran, err)
	}
	if ran, n, err := first.RunOnce(ctx); err != nil || !ran || n != 0 {
		t.Fatalf("holder's renewed pass = %v, %d, %v; want ran, nothing to re-add", ran, n, err)
	}
	snap = e.scan(t)
	if snap.RunsInProgress[appAge("app-a", telemetry.AgeLT1m)] != 1 || snap.ApprovalsPending[appAge("app-a", telemetry.AgeLT1m)] != 1 {
		t.Fatalf("after repair: in progress %v, pending %v; want the run and its approval back", snap.RunsInProgress, snap.ApprovalsPending)
	}
	if opsgauges.LeaseTTL < 2*opsgauges.RepairInterval || opsgauges.RepairTimeout >= opsgauges.RepairInterval {
		t.Fatalf("lease %s / interval %s / timeout %s: the lease must outlive a missed renewal and a pass end before the next", opsgauges.LeaseTTL, opsgauges.RepairInterval, opsgauges.RepairTimeout)
	}
}

// TestRepairReachesRecentRunsFirst proves a pass reaches a recent run whose
// live write failed even when older records would use up the pass's read
// limit (Kin review round 3, item 1), and that the older range is walked over
// later passes from the cursor kept with the lease, then starts over.
func TestRepairReachesRecentRunsFirst(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	for i := range 300 {
		e.putRun(t, issA, "t1", "run-old-"+itoa(int64(i)), runrecord.StateFinished, e.now)
	}
	time.Sleep(20 * time.Millisecond)
	mid := time.Now()
	time.Sleep(20 * time.Millisecond)
	tk := e.putRun(t, issA, "t1", "run-new", runrecord.StateRunning, time.Now())
	live, _ := e.records.ScanLive(ctx)
	for _, l := range live {
		if err := e.records.DeleteLive(ctx, tk, l.Run, l.Revision); err != nil {
			t.Fatalf("DeleteLive: %v", err)
		}
	}
	leases, err := opsgauges.OpenLeases(ctx, e.js)
	if err != nil {
		t.Fatalf("OpenLeases: %v", err)
	}
	r := &opsgauges.Repairer{
		Runs: e.records, Leases: leases, MaxPerPhase: 100,
		Now: func() time.Time { return mid.Add(opsgauges.RecentWindow) },
	}
	ran, n, err := r.RunOnce(ctx)
	if err != nil || !ran || n != 1 {
		t.Fatalf("RunOnce = %v, %d, %v; want the recent run re-added", ran, n, err)
	}
	if l, _ := e.records.ScanLive(ctx); len(l) != 1 || l[0].Run != "run-new" {
		t.Fatalf("live set after one pass = %+v, want run-new", l)
	}
	if c := r.CursorsForTest(ctx, t); c.Runs == 0 {
		t.Fatalf("no cursor kept after a limited pass: %+v", c)
	}
	// 301 current records at 100 per pass: the window is walked in at most
	// three more passes, and the cursor then starts over.
	reset := false
	for range 3 {
		if _, _, err := r.RunOnce(ctx); err != nil {
			t.Fatalf("RunOnce: %v", err)
		}
		if r.CursorsForTest(ctx, t).Runs == 0 {
			reset = true
			break
		}
	}
	if !reset {
		t.Fatalf("cursor after the window was walked = %+v, want reset", r.CursorsForTest(ctx, t))
	}
}

// TestLeaseReleasedOnShutdown proves a holder that stops gives the lease back
// at once, so another instance takes the next pass without waiting for the
// lease to age out (Kin review round 3, minor 4).
func TestLeaseReleasedOnShutdown(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	leases, err := opsgauges.OpenLeases(ctx, e.js)
	if err != nil {
		t.Fatalf("OpenLeases: %v", err)
	}
	first := &opsgauges.Repairer{Runs: e.records, Leases: leases}
	second := &opsgauges.Repairer{Runs: e.records, Leases: leases}
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { first.Run(runCtx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !first.Holding() {
		if time.Now().After(deadline) {
			t.Fatal("first instance never took the lease")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ran, _, _ := second.RunOnce(ctx); ran {
		t.Fatal("second instance ran while the first holds the lease")
	}
	stop()
	<-done
	if first.Holding() {
		t.Fatal("first instance still reports the lease after shutdown")
	}
	if ran, _, err := second.RunOnce(ctx); err != nil || !ran {
		t.Fatalf("second instance after the first's shutdown: ran %v, %v; want it to take the lease", ran, err)
	}
}
