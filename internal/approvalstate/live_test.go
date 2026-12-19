package approvalstate_test

import (
	"context"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestLiveSetFollowsApprovalState proves the approval live set holds exactly
// the pending approvals: written at creation and left by every move out of
// pending (decided, held, cancelled, expired), including a retried move whose
// first try changed only the record.
func TestLiveSetFollowsApprovalState(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	live := func() map[string]approvalstate.LiveApproval {
		t.Helper()
		got, err := store.ScanLive(ctx)
		if err != nil {
			t.Fatalf("ScanLive: %v", err)
		}
		out := map[string]approvalstate.LiveApproval{}
		for _, l := range got {
			out[l.Key] = l
		}
		return out
	}
	keys := map[string]string{}
	for _, to := range []string{approvalstate.StateDecided, approvalstate.StateHeld, approvalstate.StateCancelled, approvalstate.StateExpired} {
		key, err := approvalstate.Key(tk, "run-1", "aw_"+to)
		if err != nil {
			t.Fatalf("Key: %v", err)
		}
		keys[to] = key
		if _, err := store.Create(ctx, key, "run:run-1", "sha256:x"); err != nil {
			t.Fatalf("Create: %v", err)
		}
	}
	got := live()
	if len(got) != 4 {
		t.Fatalf("live set = %v, want four pending approvals", got)
	}
	if l := got[keys[approvalstate.StateDecided]]; l.Run != "run-1" || l.TenantKey != tk || time.Since(l.Since) > time.Minute {
		t.Fatalf("live entry = %+v", l)
	}
	for to, key := range keys {
		if won, _, err := store.Transition(ctx, key, approvalstate.Record{State: approvalstate.StatePending},
			approvalstate.Record{State: to, Author: "x:" + to}); err != nil || !won {
			t.Fatalf("Transition to %s: %v %v", to, won, err)
		}
	}
	if got := live(); len(got) != 0 {
		t.Fatalf("live set after every move out of pending = %v, want empty", got)
	}
	// Held -> decided leaves nothing behind either, and a retried transition
	// clears a leftover entry.
	if err := store.PutLiveForTest(ctx, keys[approvalstate.StateHeld]); err != nil {
		t.Fatalf("PutLiveForTest: %v", err)
	}
	if won, _, err := store.Transition(ctx, keys[approvalstate.StateHeld], approvalstate.Record{State: approvalstate.StateHeld},
		approvalstate.Record{State: approvalstate.StateDecided, Author: "x:held"}); err != nil || !won {
		t.Fatalf("held -> decided: %v %v", won, err)
	}
	if got := live(); len(got) != 0 {
		t.Fatalf("live set after held -> decided = %v, want empty", got)
	}
}

// TestApprovalLiveRepairAndStaleDelete proves the repair pass re-adds a
// pending approval whose live write failed every attempt, with its record's
// age, skips a decided one, and that a reconcile delete at a stale revision
// loses to a newer write (Kin review 3c, minor 4).
func TestApprovalLiveRepairAndStaleDelete(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	lost, _ := approvalstate.Key(tk, "run-1", "aw_lost")
	decided, _ := approvalstate.Key(tk, "run-1", "aw_decided")
	restore := approvalstate.SetLiveWriteFailForTest(func() bool { return true })
	for _, k := range []string{lost, decided} {
		if _, err := store.Create(ctx, k, "run:run-1", "sha256:x"); err != nil {
			t.Fatalf("Create: %v", err)
		}
	}
	if won, _, err := store.Transition(ctx, decided, approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{State: approvalstate.StateDecided, Author: "x"}); err != nil || !won {
		t.Fatalf("Transition: %v %v", won, err)
	}
	restore()
	if got, _ := store.ScanLive(ctx); len(got) != 0 {
		t.Fatalf("live set with every write failed = %v", got)
	}
	n, err := store.RepairLive(ctx)
	if err != nil || n != 1 {
		t.Fatalf("RepairLive = %d, %v; want 1", n, err)
	}
	got, _ := store.ScanLive(ctx)
	if len(got) != 1 || got[0].Key != lost {
		t.Fatalf("live set after repair = %+v, want only the pending approval", got)
	}

	// A stale delete loses: the entry is rewritten after the scan read it.
	read := got[0]
	if err := store.DeleteLive(ctx, lost, read.Revision); err != nil {
		t.Fatalf("DeleteLive: %v", err)
	}
	if got, _ := store.ScanLive(ctx); len(got) != 0 {
		t.Fatalf("delete at the current revision left %+v", got)
	}
	if err := store.PutLiveForTest(ctx, lost); err != nil {
		t.Fatalf("PutLiveForTest: %v", err)
	}
	if err := store.DeleteLive(ctx, lost, read.Revision); err != nil {
		t.Fatalf("stale DeleteLive: %v", err)
	}
	if got, _ := store.ScanLive(ctx); len(got) != 1 {
		t.Fatalf("a stale delete removed the newer entry: %+v", got)
	}
}

// TestApprovalLiveWriteWithinLockBudget proves the approval live write, which
// runs under the RunSignals object's lock, holds it at most two attempts of
// 150 ms plus the delay between them (Kin review round 3, minor 3).
func TestApprovalLiveWriteWithinLockBudget(t *testing.T) {
	if got, limit := approvalstate.LiveWriteBoundForTest(), 2*150*time.Millisecond+25*time.Millisecond; got > limit {
		t.Fatalf("approval live write can hold the lock %s, want at most %s", got, limit)
	}
}
