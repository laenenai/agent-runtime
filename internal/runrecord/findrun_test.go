package runrecord_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestFindRunByRunID (R3 Task 16i): FindRun reads a run's record from its run
// id alone, whatever tenant key it is stored under, as Run/Cancel needs once
// the run's workflow state is gone. The mjti index and other runs never match,
// an absent run is ErrNotFound, an id that is not a valid NATS token (a
// wildcard among them) is refused before any read, and a run id stored under
// two tenant keys is refused as invalid rather than guessed.
func TestFindRunByRunID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	tkA := tenancy.KeyFor("iss-a", "tenant-1")
	tkB := tenancy.KeyFor("iss-b", "tenant-2")
	held := runrecord.Record{
		TenantKey:       tkB,
		IssuerKey:       tenancy.IssuerKeyFor("iss-b"),
		AT:              "at_1",
		MJTI:            "mjti_1",
		State:           runrecord.StateHeld,
		PendingApproval: "appr_1",
	}
	if err := store.Put(ctx, "run_held", held); err != nil {
		t.Fatalf("Put run_held: %v", err)
	}
	other := held
	other.TenantKey = tkA
	other.IssuerKey = tenancy.IssuerKeyFor("iss-a")
	other.State = runrecord.StateRunning
	if err := store.Put(ctx, "run_other", other); err != nil {
		t.Fatalf("Put run_other: %v", err)
	}
	// An mjti index entry whose last token is the run id must not match.
	if err := store.PutMJTIIndex(ctx, tkA, "at_1", "run_held", "run_other"); err != nil {
		t.Fatalf("PutMJTIIndex: %v", err)
	}

	got, err := store.FindRun(ctx, "run_held")
	if err != nil {
		t.Fatalf("FindRun: %v", err)
	}
	if got.Run != "run_held" || got.Record.TenantKey != tkB || got.Record.State != runrecord.StateHeld ||
		got.Record.AT != "at_1" || got.Record.PendingApproval != "appr_1" {
		t.Fatalf("FindRun = %+v, want run_held under tenant B", got)
	}

	if _, err := store.FindRun(ctx, "run_absent"); !errors.Is(err, runrecord.ErrNotFound) {
		t.Errorf("FindRun absent = %v, want ErrNotFound", err)
	}
	for _, bad := range []string{"", "*", ">", "run.held", "run held"} {
		if _, err := store.FindRun(ctx, bad); !errors.Is(err, natsx.ErrInvalidID) {
			t.Errorf("FindRun(%q) = %v, want ErrInvalidID", bad, err)
		}
	}

	// The same run id under a second tenant key is refused, never guessed.
	dup := held
	dup.TenantKey = tkA
	dup.IssuerKey = tenancy.IssuerKeyFor("iss-a")
	if err := store.Put(ctx, "run_held", dup); err != nil {
		t.Fatalf("Put duplicate: %v", err)
	}
	if _, err := store.FindRun(ctx, "run_held"); !errors.Is(err, runrecord.ErrInvalidRecord) {
		t.Errorf("FindRun duplicate = %v, want ErrInvalidRecord", err)
	}
}
