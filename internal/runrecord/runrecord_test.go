package runrecord_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestRunRecordRoundTripAndStateCAS(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	rec := runrecord.Record{
		TenantKey:       tk,
		IssuerKey:       tenancy.IssuerKeyFor("iss-a"),
		AT:              "at_1",
		MJTI:            "mjti_1",
		Space:           "spc_1",
		State:           runrecord.StateRunning,
		PendingApproval: "",
	}
	if err := store.Put(ctx, "run-1", rec); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := store.Get(ctx, tk, "run-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.TenantKey != tk || got.IssuerKey != rec.IssuerKey || got.AT != "at_1" ||
		got.MJTI != "mjti_1" || got.Space != "spc_1" || got.State != runrecord.StateRunning {
		t.Errorf("Get = %+v, want %+v", got, rec)
	}

	won, err := store.SetState(ctx, tk, "run-1", runrecord.StateRunning, runrecord.StateFinished)
	if err != nil || !won {
		t.Fatalf("SetState running->finished = %v, %v; want true, nil", won, err)
	}
	won, err = store.SetCancelled(ctx, tk, "run-1", runrecord.StateRunning, "stopped_by_app")
	if err != nil || won {
		t.Fatalf("SetState after state changed = %v, %v; want false, nil", won, err)
	}
	got, err = store.Get(ctx, tk, "run-1")
	if err != nil {
		t.Fatalf("Get after SetState: %v", err)
	}
	if got.State != runrecord.StateFinished {
		t.Errorf("State = %q, want finished", got.State)
	}
}

func TestRunRecordNotFoundAndIsolation(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tkA := tenancy.KeyFor("iss-a", "tenant-1")
	_, err = store.Get(ctx, tkA, "run-missing")
	if !errors.Is(err, runrecord.ErrNotFound) {
		t.Fatalf("Get absent error = %v, want ErrNotFound", err)
	}
	if err := store.Put(ctx, "run-1", runrecord.Record{TenantKey: tkA, IssuerKey: tenancy.IssuerKeyFor("iss-a"), State: runrecord.StateRunning}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	tkB := tenancy.KeyFor("iss-b", "tenant-1")
	_, err = store.Get(ctx, tkB, "run-1")
	if !errors.Is(err, runrecord.ErrNotFound) {
		t.Fatalf("Get under other tenant key error = %v, want ErrNotFound", err)
	}
}

func TestMJTIIndex(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	_, err = store.RunForMJTI(ctx, tk, "at_1", "mjti_1")
	if !errors.Is(err, runrecord.ErrNotFound) {
		t.Fatalf("RunForMJTI absent error = %v, want ErrNotFound", err)
	}
	if err := store.PutMJTIIndex(ctx, tk, "at_1", "mjti_1", "run-1"); err != nil {
		t.Fatalf("PutMJTIIndex: %v", err)
	}
	run, err := store.RunForMJTI(ctx, tk, "at_1", "mjti_1")
	if err != nil || run != "run-1" {
		t.Fatalf("RunForMJTI = %q, %v; want run-1, nil", run, err)
	}
	other := tenancy.KeyFor("iss-b", "tenant-1")
	_, err = store.RunForMJTI(ctx, other, "at_1", "mjti_1")
	if !errors.Is(err, runrecord.ErrNotFound) {
		t.Fatalf("RunForMJTI other issuer error = %v, want ErrNotFound", err)
	}
}

func TestRunRecordRejectsInvalidIDs(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	if err := store.Put(ctx, "run-1", runrecord.Record{TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor("iss-a"), State: runrecord.StateRunning}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	bad := []string{"", "a.b", "run id", "a/b"}
	for _, run := range bad {
		if _, err := store.Get(ctx, tk, run); err == nil || errors.Is(err, runrecord.ErrNotFound) {
			t.Errorf("Get(%q) error = %v, want invalid-id error", run, err)
		}
	}
	if err := store.PutMJTIIndex(ctx, tk, "at_1", "bad mjti", "run-1"); err == nil {
		t.Error("PutMJTIIndex accepted an invalid mjti")
	}
}

// TestRunRecordMaxEndAndHeld proves the record keeps the run's maximum end
// and that SetHeld moves running -> held with held_until in one CAS (§17's
// signal cutoff and GetRunStatus read both).
func TestRunRecordMaxEndAndHeld(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	if err := store.Put(ctx, "run-1", runrecord.Record{
		TenantKey: tk,
		IssuerKey: tenancy.IssuerKeyFor("iss-a"),
		AT:        "at_1",
		MJTI:      "mjti_1",
		State:     runrecord.StateRunning,
		MaxEnd:    1_000_000,
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	won, err := store.SetHeld(ctx, tk, "run-1", 2_000_000)
	if err != nil || !won {
		t.Fatalf("SetHeld = %v, %v; want true, nil", won, err)
	}
	if won, err := store.SetHeld(ctx, tk, "run-1", 2_000_000); err != nil || !won {
		t.Fatalf("SetHeld replay = %v, %v; want true, nil", won, err)
	}
	got, err := store.Get(ctx, tk, "run-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != runrecord.StateHeld || got.HeldUntil != 2_000_000 || got.MaxEnd != 1_000_000 {
		t.Fatalf("record = %+v, want held until 2000000 with max end 1000000", got)
	}
	if _, err := store.SetState(ctx, tk, "run-1", runrecord.StateHeld, runrecord.StateFinished); err != nil {
		t.Fatalf("SetState: %v", err)
	}
	if won, err := store.SetHeld(ctx, tk, "run-1", 3_000_000); err != nil || won {
		t.Fatalf("SetHeld on a finished run = %v, %v; want false, nil", won, err)
	}
}

// TestRunRecordCancelRecordsReason: the CAS that moves a run to cancelled
// records the canceller's stop reason in the same write; no other path writes a
// cancelled record without one.
func TestRunRecordCancelRecordsReason(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	rec := runrecord.Record{
		TenantKey: tk,
		IssuerKey: tenancy.IssuerKeyFor("iss-a"),
		AT:        "at_1",
		MJTI:      "mjti_1",
		State:     runrecord.StateHeld,
	}
	if err := store.Put(ctx, "run-1", rec); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := store.SetState(ctx, tk, "run-1", runrecord.StateHeld, runrecord.StateCancelled); err == nil {
		t.Fatal("SetState to cancelled without a reason was accepted")
	}
	if _, err := store.SetCancelled(ctx, tk, "run-1", runrecord.StateHeld, ""); err == nil {
		t.Fatal("SetCancelled with an empty reason was accepted")
	}
	won, err := store.SetCancelled(ctx, tk, "run-1", runrecord.StateHeld, "stopped_by_app")
	if err != nil || !won {
		t.Fatalf("SetCancelled = %v, %v; want true", won, err)
	}
	got, err := store.Get(ctx, tk, "run-1")
	if err != nil || got.State != runrecord.StateCancelled || got.StopReason != "stopped_by_app" {
		t.Fatalf("Get = %+v, %v; want cancelled with stopped_by_app", got, err)
	}
	// A second canceller loses and never overwrites the recorded reason.
	won, err = store.SetCancelled(ctx, tk, "run-1", runrecord.StateHeld, "thread_ended")
	if err != nil || won {
		t.Fatalf("second SetCancelled = %v, %v; want false", won, err)
	}
	if got, _ := store.Get(ctx, tk, "run-1"); got.StopReason != "stopped_by_app" {
		t.Fatalf("reason = %q after a lost CAS, want stopped_by_app", got.StopReason)
	}
	// A cancelled run's reason is never rewritten: from=cancelled is refused.
	if won, err := store.SetCancelled(ctx, tk, "run-1", runrecord.StateCancelled, "stopped_by_operator"); err == nil || won {
		t.Fatalf("SetCancelled from cancelled = %v, %v; want refused", won, err)
	}
	if got, _ := store.Get(ctx, tk, "run-1"); got.StopReason != "stopped_by_app" {
		t.Fatalf("reason = %q after SetCancelled from cancelled, want stopped_by_app", got.StopReason)
	}
	rec.State = runrecord.StateCancelled
	if err := store.Put(ctx, "run-2", rec); err == nil {
		t.Fatal("Put of a cancelled record without a reason was accepted")
	}
}

// TestRunRecordLegacyCancelledDecodes: a cancelled record written before the
// stop reason was recorded decodes with an empty reason.
func TestRunRecordLegacyCancelledDecodes(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	key, err := runrecord.Key(tk, "run-old")
	if err != nil {
		t.Fatalf("Key: %v", err)
	}
	kv, err := js.KeyValue(ctx, runrecord.BucketRuns)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	raw := `{"tenant_key":"` + tk.String() + `","issuer_key":"` + tenancy.IssuerKeyFor("iss-a").String() +
		`","at":"at_1","mjti":"mjti_1","state":"cancelled"}`
	if _, err := kv.Put(ctx, key, []byte(raw)); err != nil {
		t.Fatalf("kv.Put: %v", err)
	}
	got, err := store.Get(ctx, tk, "run-old")
	if err != nil || got.State != runrecord.StateCancelled || got.StopReason != "" {
		t.Fatalf("Get legacy = %+v, %v; want cancelled with no reason", got, err)
	}
}

// TestRunRecordFinishedRecordsStopReason: a run that ends finished after a
// stop (run_stopped sent) records that reason in the same CAS that moves it to
// finished; a normal finish records none; an invalid reason is refused; a
// finished record's reason is never rewritten; a legacy finished record with no
// reason still decodes.
func TestRunRecordFinishedRecordsStopReason(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	running := runrecord.Record{
		TenantKey: tk,
		IssuerKey: tenancy.IssuerKeyFor("iss-a"),
		AT:        "at_1",
		MJTI:      "mjti_1",
		State:     runrecord.StateRunning,
	}
	for _, run := range []string{"run-stopped", "run-normal", "run-bad"} {
		if err := store.Put(ctx, run, running); err != nil {
			t.Fatalf("Put %s: %v", run, err)
		}
	}

	// Malformed reasons, and the cancel-class reasons: a run that ended with
	// one of those is cancelled (SetCancelled), never finished.
	for _, bad := range []string{"Stopped", "stopped by app", "x-y", "stopped_by_app", "thread_ended", "stopped_by_operator"} {
		if won, err := store.SetFinished(ctx, tk, "run-bad", runrecord.StateRunning, bad); err == nil || won {
			t.Errorf("SetFinished reason %q = %v, %v; want refused", bad, won, err)
		}
	}
	if got, _ := store.Get(ctx, tk, "run-bad"); got.State != runrecord.StateRunning {
		t.Errorf("record after refused SetFinished = %q, want running", got.State)
	}

	won, err := store.SetFinished(ctx, tk, "run-stopped", runrecord.StateRunning, "policy")
	if err != nil || !won {
		t.Fatalf("SetFinished = %v, %v; want true", won, err)
	}
	got, err := store.Get(ctx, tk, "run-stopped")
	if err != nil || got.State != runrecord.StateFinished || got.StopReason != "policy" {
		t.Fatalf("Get = %+v, %v; want finished with policy", got, err)
	}
	// A lost CAS never rewrites the recorded reason, and from=finished is
	// refused outright.
	if won, err := store.SetFinished(ctx, tk, "run-stopped", runrecord.StateRunning, "limit_steps"); err != nil || won {
		t.Fatalf("second SetFinished = %v, %v; want false", won, err)
	}
	if won, err := store.SetFinished(ctx, tk, "run-stopped", runrecord.StateFinished, "limit_steps"); err == nil || won {
		t.Fatalf("SetFinished from finished = %v, %v; want refused", won, err)
	}
	if got, _ := store.Get(ctx, tk, "run-stopped"); got.StopReason != "policy" {
		t.Fatalf("reason = %q after refused rewrites, want policy", got.StopReason)
	}

	if won, err := store.SetFinished(ctx, tk, "run-normal", runrecord.StateRunning, ""); err != nil || !won {
		t.Fatalf("SetFinished without a reason = %v, %v; want true", won, err)
	}
	if got, _ := store.Get(ctx, tk, "run-normal"); got.State != runrecord.StateFinished || got.StopReason != "" {
		t.Fatalf("normal finish = %+v, want finished with no reason", got)
	}

	// Put still refuses a cancelled record without a reason.
	cancelled := running
	cancelled.State = runrecord.StateCancelled
	if err := store.Put(ctx, "run-c", cancelled); err == nil {
		t.Fatal("Put of a cancelled record without a reason was accepted")
	}

	// A finished record written before reasons were recorded decodes.
	key, err := runrecord.Key(tk, "run-old")
	if err != nil {
		t.Fatalf("Key: %v", err)
	}
	kv, err := js.KeyValue(ctx, runrecord.BucketRuns)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	raw := `{"tenant_key":"` + tk.String() + `","issuer_key":"` + tenancy.IssuerKeyFor("iss-a").String() +
		`","at":"at_1","mjti":"mjti_1","state":"finished"}`
	if _, err := kv.Put(ctx, key, []byte(raw)); err != nil {
		t.Fatalf("kv.Put: %v", err)
	}
	if got, err := store.Get(ctx, tk, "run-old"); err != nil || got.State != runrecord.StateFinished || got.StopReason != "" {
		t.Fatalf("Get legacy = %+v, %v; want finished with no reason", got, err)
	}
}

// TestRunRecordSetAbandoned: the stuck-run sweep's CAS moves only a running
// record, to finished with failed and the abandoned mark, and never rewrites
// a record that ended otherwise.
func TestRunRecordSetAbandoned(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	rec := runrecord.Record{TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor("iss-a"), AT: "at_1", MJTI: "mjti_1", State: runrecord.StateRunning, MaxEnd: time.Now().Unix()}
	for _, run := range []string{"run-stuck", "run-done"} {
		if err := store.Put(ctx, run, rec); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}
	if won, err := store.SetFinished(ctx, tk, "run-done", runrecord.StateRunning, ""); err != nil || !won {
		t.Fatalf("SetFinished = %v, %v", won, err)
	}
	if won, err := store.SetAbandoned(ctx, tk, "run-stuck", time.Now().Add(3*time.Hour), time.Hour); err != nil || !won {
		t.Fatalf("SetAbandoned = %v, %v; want true", won, err)
	}
	got, err := store.Get(ctx, tk, "run-stuck")
	if err != nil || got.State != runrecord.StateFinished || got.StopReason != "failed" || !got.Abandoned {
		t.Fatalf("Get = %+v, %v; want finished, failed, abandoned", got, err)
	}
	if won, err := store.SetAbandoned(ctx, tk, "run-done", time.Now().Add(3*time.Hour), time.Hour); err != nil || won {
		t.Fatalf("SetAbandoned of a finished run = %v, %v; want false", won, err)
	}
	if got, _ := store.Get(ctx, tk, "run-done"); got.Abandoned || got.StopReason != "" {
		t.Fatalf("finished run = %+v after a lost SetAbandoned, want unchanged", got)
	}
	if won, err := store.SetAbandoned(ctx, tk, "run-absent", time.Now().Add(3*time.Hour), time.Hour); err != nil || won {
		t.Fatalf("SetAbandoned of an absent run = %v, %v; want false", won, err)
	}
}

// TestRunRecordOwnWriteRetried (Kin review 1): a re-run of a CAS that already
// applied counts as a win, so a retried step still emits; a different writer's
// result is still a loss.
func TestRunRecordOwnWriteRetried(t *testing.T) {
	ctx := testContext(t)
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	running := runrecord.Record{TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor("iss-a"), AT: "at_1", MJTI: "mjti_1", State: runrecord.StateRunning, MaxEnd: time.Now().Unix()}
	for _, run := range []string{"run-f", "run-c", "run-a", "run-x"} {
		if err := store.Put(ctx, run, running); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}
	twice := func(name string, f func() (bool, error)) {
		t.Helper()
		for i := 1; i <= 2; i++ {
			if won, err := f(); err != nil || !won {
				t.Errorf("%s attempt %d = %v, %v; want won", name, i, won, err)
			}
		}
	}
	twice("SetFinished", func() (bool, error) {
		return store.SetFinished(ctx, tk, "run-f", runrecord.StateRunning, "policy")
	})
	twice("SetCancelled", func() (bool, error) {
		return store.SetCancelled(ctx, tk, "run-c", runrecord.StateRunning, "stopped_by_app")
	})
	twice("SetAbandoned", func() (bool, error) {
		return store.SetAbandoned(ctx, tk, "run-a", time.Now().Add(3*time.Hour), time.Hour)
	})

	// Another writer's result is a loss: a different reason, an abandoned
	// record, or another state.
	if won, err := store.SetFinished(ctx, tk, "run-f", runrecord.StateRunning, "limit_steps"); err != nil || won {
		t.Errorf("SetFinished with another reason = %v, %v; want lost", won, err)
	}
	if won, err := store.SetFinished(ctx, tk, "run-a", runrecord.StateRunning, "failed"); err != nil || won {
		t.Errorf("SetFinished over an abandoned record = %v, %v; want lost", won, err)
	}
	if won, err := store.SetCancelled(ctx, tk, "run-c", runrecord.StateRunning, "thread_ended"); err != nil || won {
		t.Errorf("SetCancelled with another reason = %v, %v; want lost", won, err)
	}
	if won, err := store.SetAbandoned(ctx, tk, "run-f", time.Now().Add(3*time.Hour), time.Hour); err != nil || won {
		t.Errorf("SetAbandoned of a finished run = %v, %v; want lost", won, err)
	}
	if won, err := store.SetCancelled(ctx, tk, "run-f", runrecord.StateRunning, "policy"); err == nil && won {
		t.Errorf("SetCancelled over a finished record won")
	}
}
