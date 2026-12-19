package runrecord_test

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// liveStates returns the live set as run -> state.
func liveStates(t *testing.T, store *runrecord.Store) map[string]runrecord.LiveRun {
	t.Helper()
	live, err := store.ScanLive(testContext(t))
	if err != nil {
		t.Fatalf("ScanLive: %v", err)
	}
	out := map[string]runrecord.LiveRun{}
	for _, l := range live {
		out[l.Run] = l
	}
	return out
}

// TestLiveSetFollowsRunState proves the live set holds exactly the running and
// held runs: written at start, moved to held with the hold's start, and left
// by every terminal move (finished, cancelled from running, cancelled and
// finished from held). A losing CAS that finds the run already terminal also
// clears a leftover entry, and a record written terminal never enters it.
func TestLiveSetFollowsRunState(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	put := func(run, state string) {
		t.Helper()
		rec := runrecord.Record{
			TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor("iss-a"), AT: "at_1", MJTI: "m-" + run,
			State: state, Started: time.Now().Add(-time.Hour).Unix(), MaxEnd: time.Now().Add(time.Hour).Unix(),
		}
		if state == runrecord.StateCancelled {
			rec.StopReason = "failed"
		}
		if err := store.Put(ctx, run, rec); err != nil {
			t.Fatalf("Put %s: %v", run, err)
		}
	}
	for _, run := range []string{"r-fin", "r-can", "r-held-fin", "r-held-can"} {
		put(run, runrecord.StateRunning)
	}
	put("r-done", runrecord.StateFinished)

	live := liveStates(t, store)
	if len(live) != 4 {
		t.Fatalf("live set = %v, want the four running runs", live)
	}
	if l := live["r-fin"]; l.State != runrecord.StateRunning || time.Since(l.Since) < 59*time.Minute || l.IssuerKey != tenancy.IssuerKeyFor("iss-a") || l.TenantKey != tk {
		t.Fatalf("live entry = %+v, want running since the start an hour ago", l)
	}

	heldUntil := time.Now().Add(time.Hour).Unix()
	for _, run := range []string{"r-held-fin", "r-held-can"} {
		if won, err := store.SetHeld(ctx, tk, run, heldUntil); err != nil || !won {
			t.Fatalf("SetHeld %s: %v %v", run, won, err)
		}
	}
	live = liveStates(t, store)
	if l := live["r-held-fin"]; l.State != runrecord.StateHeld || time.Since(l.Since) > time.Minute || l.HeldUntil != heldUntil {
		t.Fatalf("held live entry = %+v, want held since now", l)
	}
	// A later write to the record does not move the hold's start.
	time.Sleep(1100 * time.Millisecond)
	if err := store.SetPendingApproval(ctx, tk, "r-held-fin", "aw_1"); err != nil {
		t.Fatalf("SetPendingApproval: %v", err)
	}
	rec, err := store.Get(ctx, tk, "r-held-fin")
	if err != nil || rec.HeldSince == 0 {
		t.Fatalf("held record = %+v, %v; want HeldSince", rec, err)
	}
	if l := liveStates(t, store)["r-held-fin"]; l.Since.Unix() != rec.HeldSince {
		t.Fatalf("held live since = %d, want HeldSince %d", l.Since.Unix(), rec.HeldSince)
	}

	if won, err := store.SetState(ctx, tk, "r-fin", runrecord.StateRunning, runrecord.StateFinished); err != nil || !won {
		t.Fatalf("SetState: %v %v", won, err)
	}
	if won, err := store.SetCancelled(ctx, tk, "r-can", runrecord.StateRunning, "stopped_by_app"); err != nil || !won {
		t.Fatalf("SetCancelled: %v %v", won, err)
	}
	if won, err := store.SetState(ctx, tk, "r-held-fin", runrecord.StateHeld, runrecord.StateFinished); err != nil || !won {
		t.Fatalf("SetState held: %v %v", won, err)
	}
	if won, err := store.SetCancelled(ctx, tk, "r-held-can", runrecord.StateHeld, "stopped_by_app"); err != nil || !won {
		t.Fatalf("SetCancelled held: %v %v", won, err)
	}
	if live := liveStates(t, store); len(live) != 0 {
		t.Fatalf("live set after every terminal move = %v, want empty", live)
	}

	// A step retried after its first try changed the record but not the live
	// set: the losing CAS sees the terminal state and clears the entry.
	put("r-retry", runrecord.StateRunning)
	if won, err := store.SetState(ctx, tk, "r-retry", runrecord.StateRunning, runrecord.StateFinished); err != nil || !won {
		t.Fatalf("SetState: %v %v", won, err)
	}
	if err := store.PutLiveForTest(ctx, tk, "r-retry"); err != nil {
		t.Fatalf("PutLiveForTest: %v", err)
	}
	if won, err := store.SetState(ctx, tk, "r-retry", runrecord.StateRunning, runrecord.StateFinished); err != nil || won {
		t.Fatalf("retried SetState: %v %v, want lost", won, err)
	}
	if live := liveStates(t, store); len(live) != 0 {
		t.Fatalf("live set after a retried terminal move = %v, want empty", live)
	}
}

func putRunning(t *testing.T, store *runrecord.Store, tk tenancy.Key, run string) {
	t.Helper()
	if err := store.Put(testContext(t), run, runrecord.Record{
		TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor("iss-a"), AT: "at_1", MJTI: "m-" + run,
		State: runrecord.StateRunning, Started: time.Now().Unix(), MaxEnd: time.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("Put %s: %v", run, err)
	}
}

// TestLiveWriteRetried proves a live write that fails transiently is retried
// within its bound (Kin review 3b): two failed attempts, then the entry lands.
func TestLiveWriteRetried(t *testing.T) {
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(testContext(t), js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	var fails atomic.Int32
	fails.Store(2)
	restore := runrecord.SetLiveWriteFailForTest(func() bool { return fails.Add(-1) >= 0 })
	defer restore()
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	putRunning(t, store, tk, "r-retry")
	if _, ok := liveStates(t, store)["r-retry"]; !ok {
		t.Fatal("the live entry is missing after two failed attempts and a good one")
	}
}

// TestRepairRestoresMissingLive proves the repair pass re-adds a running or
// held run whose start-time live write failed every attempt (Kin review 3c),
// and adds nothing for a terminal run or a run past its maximum life.
func TestRepairRestoresMissingLive(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	restore := runrecord.SetLiveWriteFailForTest(func() bool { return true })
	putRunning(t, store, tk, "r-lost")
	putRunning(t, store, tk, "r-held")
	if won, err := store.SetHeld(ctx, tk, "r-held", time.Now().Add(time.Hour).Unix()); err != nil || !won {
		t.Fatalf("SetHeld: %v %v", won, err)
	}
	putRunning(t, store, tk, "r-done")
	if won, err := store.SetState(ctx, tk, "r-done", runrecord.StateRunning, runrecord.StateFinished); err != nil || !won {
		t.Fatalf("SetState: %v %v", won, err)
	}
	if err := store.Put(ctx, "r-ancient", runrecord.Record{
		TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor("iss-a"), AT: "at_1", MJTI: "m-old",
		State: runrecord.StateRunning, Started: time.Now().Add(-9 * 24 * time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	restore()
	if live := liveStates(t, store); len(live) != 0 {
		t.Fatalf("live set with every write failed = %v, want empty", live)
	}
	n, err := store.RepairLive(ctx, time.Now())
	if err != nil || n != 2 {
		t.Fatalf("RepairLive = %d, %v; want 2", n, err)
	}
	live := liveStates(t, store)
	if len(live) != 2 || live["r-lost"].State != runrecord.StateRunning || live["r-held"].State != runrecord.StateHeld {
		t.Fatalf("live set after repair = %v, want r-lost running and r-held held", live)
	}
	if n, err := store.RepairLive(ctx, time.Now()); err != nil || n != 0 {
		t.Fatalf("second RepairLive = %d, %v; want 0", n, err)
	}
}

// TestDeleteLiveLosesToRewrite proves a reconcile delete at the revision it
// read loses to a write that landed after that read (Kin review minor 4).
func TestDeleteLiveLosesToRewrite(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	putRunning(t, store, tk, "r-1")
	read := liveStates(t, store)["r-1"]
	if won, err := store.SetHeld(ctx, tk, "r-1", time.Now().Add(time.Hour).Unix()); err != nil || !won {
		t.Fatalf("SetHeld: %v %v", won, err)
	}
	if err := store.DeleteLive(ctx, tk, "r-1", read.Revision); err != nil {
		t.Fatalf("DeleteLive: %v", err)
	}
	if l, ok := liveStates(t, store)["r-1"]; !ok || l.State != runrecord.StateHeld {
		t.Fatalf("live entry after a stale delete = %+v (%v), want the newer held entry", l, ok)
	}
}

// TestDeadUsesMaxLifeWithoutMaxEnd proves a running entry with no recorded
// maximum end is dead an hour past its start plus the maximum run life
// (Kin review minor 5).
func TestDeadUsesMaxLifeWithoutMaxEnd(t *testing.T) {
	started := time.Now().Add(-runrecord.MaxRunLife)
	if runrecord.Dead(runrecord.StateRunning, started, 0, 0, time.Now()) {
		t.Error("dead at exactly the maximum life, want an hour's grace")
	}
	if !runrecord.Dead(runrecord.StateRunning, started, 0, 0, time.Now().Add(2*time.Hour)) {
		t.Error("not dead two hours past the maximum life with no max end")
	}
}

// TestLiveSetFollowsFinishedAndAbandoned proves Task 9's terminal moves leave
// the live set: SetFinished with and without a stop reason, SetAbandoned, and
// each one's retried own write (which answers won without writing the record
// again) also clears an entry its first try left behind.
func TestLiveSetFollowsFinishedAndAbandoned(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	for _, run := range []string{"r-done", "r-stopped", "r-failed", "r-abandoned"} {
		putRunning(t, store, tk, run)
	}
	for run, reason := range map[string]string{"r-done": "", "r-stopped": "limit_steps", "r-failed": "failed"} {
		if won, err := store.SetFinished(ctx, tk, run, runrecord.StateRunning, reason); err != nil || !won {
			t.Fatalf("SetFinished %s: %v %v", run, won, err)
		}
	}
	if won, err := store.SetAbandoned(ctx, tk, "r-abandoned", time.Now().Add(3*time.Hour), time.Hour); err != nil || !won {
		t.Fatalf("SetAbandoned: %v %v", won, err)
	}
	if live := liveStates(t, store); len(live) != 0 {
		t.Fatalf("live set after SetFinished and SetAbandoned = %v, want empty", live)
	}

	// Retried own writes: the first try's live delete was lost.
	for _, run := range []string{"r-stopped", "r-abandoned"} {
		if err := store.PutLiveForTest(ctx, tk, run); err != nil {
			t.Fatalf("PutLiveForTest: %v", err)
		}
	}
	if won, err := store.SetFinished(ctx, tk, "r-stopped", runrecord.StateRunning, "limit_steps"); err != nil || !won {
		t.Fatalf("retried SetFinished: %v %v, want its own write won", won, err)
	}
	if won, err := store.SetAbandoned(ctx, tk, "r-abandoned", time.Now().Add(3*time.Hour), time.Hour); err != nil || !won {
		t.Fatalf("retried SetAbandoned: %v %v, want its own write won", won, err)
	}
	if live := liveStates(t, store); len(live) != 0 {
		t.Fatalf("live set after retried own writes = %v, want empty", live)
	}
}

// TestRepairKeepsStuckRunsForAbandon proves the repair pass re-adds a running
// run past its maximum end (it has a maximum end, so the abandon sweep, which
// reads the live set, can end it), but not a dead held run.
func TestRepairKeepsStuckRunsForAbandon(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	restore := runrecord.SetLiveWriteFailForTest(func() bool { return true })
	if err := store.Put(ctx, "r-stuck", runrecord.Record{
		TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor("iss-a"), AT: "at_1", MJTI: "m-stuck",
		State: runrecord.StateRunning, Started: time.Now().Add(-3 * time.Hour).Unix(), MaxEnd: time.Now().Add(-2 * time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	putRunning(t, store, tk, "r-held-dead")
	if won, err := store.SetHeld(ctx, tk, "r-held-dead", time.Now().Add(-4*time.Hour).Unix()); err != nil || !won {
		t.Fatalf("SetHeld: %v %v", won, err)
	}
	restore()
	if n, err := store.RepairLive(ctx, time.Now()); err != nil || n != 1 {
		t.Fatalf("RepairLive = %d, %v; want the stuck running run only", n, err)
	}
	if _, ok := liveStates(t, store)["r-stuck"]; !ok {
		t.Fatal("the stuck running run is not in the live set for the abandon sweep")
	}
}

// TestSetAbandonedClearsLiveWhenRecordGone proves SetAbandoned on a run whose
// record is gone removes its live entry, as ResyncLive does (Kin review of
// 7b8c803).
func TestSetAbandonedClearsLiveWhenRecordGone(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	putRunning(t, store, tk, "r-gone")
	runs, err := js.KeyValue(ctx, runrecord.BucketRuns)
	if err != nil {
		t.Fatalf("runs bucket: %v", err)
	}
	if err := runs.Purge(ctx, tk.String()+".r-gone"); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if won, err := store.SetAbandoned(ctx, tk, "r-gone", time.Now().Add(3*time.Hour), time.Hour); err != nil || won {
		t.Fatalf("SetAbandoned = %v, %v; want not won", won, err)
	}
	if _, ok := liveStates(t, store)["r-gone"]; ok {
		t.Fatal("the live entry of a run whose record is gone survived SetAbandoned")
	}
}

// TestSetAbandonedRefusesIneligible (R3 Task 16, C2): SetAbandoned checks the
// abandon condition inside its CAS. A running run with no maximum end, or one
// still within its maximum end plus the grace, is refused: the record (and its
// revision) and its live entry stay exactly as they were.
func TestSetAbandonedRefusesIneligible(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	putRunning(t, store, tk, "r-live") // max end in 1 h
	if err := store.Put(ctx, "r-no-max", runrecord.Record{
		TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor("iss-a"), AT: "at_1", MJTI: "m-r-no-max",
		State: runrecord.StateRunning, Started: time.Now().Unix(),
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	runs, err := js.KeyValue(ctx, runrecord.BucketRuns)
	if err != nil {
		t.Fatalf("runs bucket: %v", err)
	}
	for _, c := range []struct {
		run string
		now time.Time
	}{
		{"r-live", time.Now()},                       // before its maximum end
		{"r-live", time.Now().Add(90 * time.Minute)}, // past it, within the grace
		{"r-no-max", time.Now().Add(240 * time.Hour)},
	} {
		before, err := runs.Get(ctx, tk.String()+"."+c.run)
		if err != nil {
			t.Fatalf("Get %s: %v", c.run, err)
		}
		if won, err := store.SetAbandoned(ctx, tk, c.run, c.now, time.Hour); err != nil || won {
			t.Fatalf("SetAbandoned %s at %v = %v, %v; want refused", c.run, c.now, won, err)
		}
		after, err := runs.Get(ctx, tk.String()+"."+c.run)
		if err != nil || after.Revision() != before.Revision() {
			t.Fatalf("%s record revision %d -> %v (%v); want unchanged", c.run, before.Revision(), after, err)
		}
		if live := liveStates(t, store); live[c.run].State != runrecord.StateRunning {
			t.Fatalf("%s live entry = %+v after a refused SetAbandoned, want running", c.run, live[c.run])
		}
	}
	// Past the maximum end plus the grace it is abandoned.
	if won, err := store.SetAbandoned(ctx, tk, "r-live", time.Now().Add(2*time.Hour+time.Minute), time.Hour); err != nil || !won {
		t.Fatalf("SetAbandoned past the grace = %v, %v; want won", won, err)
	}
}
