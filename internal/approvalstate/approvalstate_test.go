package approvalstate_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func TestCreateAndTransitionCAS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	key, err := approvalstate.Key(tk, "run-1", "aw_1")
	if err != nil {
		t.Fatalf("Key: %v", err)
	}
	const actionHash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	rec, err := store.Create(ctx, key, "run:run-1", actionHash)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if rec.State != approvalstate.StatePending || rec.Author != "run:run-1" ||
		rec.ActionHash != actionHash || rec.Version != 1 {
		t.Fatalf("Create = %+v, want pending author run:run-1 action hash version 1", rec)
	}
	won, cur, err := store.Transition(ctx, key,
		approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{State: approvalstate.StateDecided, Decision: "approve", Approver: "idn_1", Author: "approve:jti-1"})
	if err != nil || !won {
		t.Fatalf("Transition pending->decided = %v, %v; want true, nil", won, err)
	}
	if cur.State != approvalstate.StateDecided || cur.Decision != "approve" ||
		cur.Approver != "idn_1" || cur.Author != "approve:jti-1" ||
		cur.ActionHash != actionHash || cur.Version != 2 {
		t.Fatalf("Transition record = %+v, want decided with the creation hash", cur)
	}
	won, cur, err = store.Transition(ctx, key,
		approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{State: approvalstate.StateCancelled, Author: "cancel:1"})
	if err != nil || won {
		t.Fatalf("second Transition = %v, %v; want false, nil", won, err)
	}
	if cur.State != approvalstate.StateDecided {
		t.Errorf("Current state = %q, want decided", cur.State)
	}
}

func TestTransitionConcurrentOneWins(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	key, _ := approvalstate.Key(tk, "run-1", "aw_1")
	if _, err := store.Create(ctx, key, "run:run-1", "sha256:01"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	const n = 8
	var wg sync.WaitGroup
	wins := make(chan bool, n)
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			won, _, err := store.Transition(ctx, key,
				approvalstate.Record{State: approvalstate.StatePending},
				approvalstate.Record{State: approvalstate.StateDecided, Author: fmt.Sprintf("approve:%d", i)})
			if err != nil {
				t.Errorf("Transition: %v", err)
				return
			}
			wins <- won
		}(i)
	}
	wg.Wait()
	close(wins)
	count := 0
	for won := range wins {
		if won {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("winners = %d, want 1", count)
	}
}

func TestTransitionAbsent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	key, _ := approvalstate.Key(tenancy.KeyFor("iss-a", "tenant-1"), "run-1", "aw_1")
	_, _, err = store.Transition(ctx, key, approvalstate.Record{State: approvalstate.StatePending}, approvalstate.Record{State: approvalstate.StateDecided})
	if !errors.Is(err, approvalstate.ErrNotFound) {
		t.Fatalf("Transition absent error = %v, want ErrNotFound", err)
	}
}

func TestApprovalKeyRejectsInvalidParts(t *testing.T) {
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	for _, run := range []string{"", "a.b", "a b", "a/b"} {
		if _, err := approvalstate.Key(tk, run, "aw_1"); err == nil {
			t.Errorf("Key(run=%q) succeeded, want error", run)
		}
	}
	for _, aw := range []string{"", "a b", "a/b", "a.b"} {
		if _, err := approvalstate.Key(tk, "run-1", aw); err == nil {
			t.Errorf("Key(approval=%q) succeeded, want error", aw)
		}
	}
}

// TestStopReasonStoredAndLegacyDecodes: a transition's stop reason is stored
// with the record; a record written before the field existed decodes with
// none.
func TestStopReasonStoredAndLegacyDecodes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tk := tenancy.KeyFor("iss-a", "tenant-1")
	key, err := approvalstate.Key(tk, "run-1", "aw_1")
	if err != nil {
		t.Fatalf("Key: %v", err)
	}
	if _, err := store.Create(ctx, key, "run:run-1", "sha256:abc"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	won, cur, err := store.Transition(ctx, key,
		approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{State: approvalstate.StateCancelled, Author: "cancel:a", StopReason: "stopped_by_app"})
	if err != nil || !won || cur.StopReason != "stopped_by_app" {
		t.Fatalf("Transition = %v, %+v, %v", won, cur, err)
	}
	if got, err := store.Get(ctx, key); err != nil || got.StopReason != "stopped_by_app" {
		t.Fatalf("Get = %+v, %v; want stopped_by_app", got, err)
	}

	// SetStopReason never rewrites a stored reason, and needs the state.
	if got, err := store.SetStopReason(ctx, key, approvalstate.StateCancelled, "thread_ended"); err != nil || got.StopReason != "stopped_by_app" {
		t.Fatalf("SetStopReason over a stored reason = %+v, %v; want stopped_by_app kept", got, err)
	}
	plainKey, err := approvalstate.Key(tk, "run-1", "aw_plain")
	if err != nil {
		t.Fatalf("Key: %v", err)
	}
	if _, err := store.Create(ctx, plainKey, "run:run-1", "sha256:abc"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got, err := store.SetStopReason(ctx, plainKey, approvalstate.StateCancelled, "thread_ended"); err != nil || got.StopReason != "" {
		t.Fatalf("SetStopReason on a pending record = %+v, %v; want unchanged", got, err)
	}
	if _, _, err := store.Transition(ctx, plainKey,
		approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{State: approvalstate.StateCancelled, Author: "cancel:plain"}); err != nil {
		t.Fatalf("Transition: %v", err)
	}
	got, err := store.SetStopReason(ctx, plainKey, approvalstate.StateCancelled, "thread_ended")
	if err != nil || got.StopReason != "thread_ended" || got.Author != "cancel:plain" || got.Version != 2 {
		t.Fatalf("SetStopReason = %+v, %v; want thread_ended stored, author and version kept", got, err)
	}

	legacyKey, err := approvalstate.Key(tk, "run-1", "aw_old")
	if err != nil {
		t.Fatalf("Key: %v", err)
	}
	kv, err := js.KeyValue(ctx, approvalstate.BucketApprovals)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	if _, err := kv.Put(ctx, legacyKey, []byte(`{"state":"cancelled","author":"cancel:x","version":2}`)); err != nil {
		t.Fatalf("Put legacy: %v", err)
	}
	if got, err := store.Get(ctx, legacyKey); err != nil || got.State != approvalstate.StateCancelled || got.StopReason != "" {
		t.Fatalf("legacy Get = %+v, %v; want cancelled with no reason", got, err)
	}
}
