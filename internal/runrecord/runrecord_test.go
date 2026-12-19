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
	won, err = store.SetState(ctx, tk, "run-1", runrecord.StateRunning, runrecord.StateCancelled)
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
