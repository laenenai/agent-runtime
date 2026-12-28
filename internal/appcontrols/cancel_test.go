package appcontrols

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

func cancelCmd(seq uint64, decided int64) appauth.ControlCommand {
	return appauth.ControlCommand{
		Iss:     testIssuer,
		Tenant:  testTenant,
		Action:  "cancel_run",
		JTI:     "cancel-jti-" + string(rune('a'+seq%26)),
		Target:  appauth.ControlTarget{Kind: "thread", ID: "s1", MJTI: "mjti_1"},
		Seq:     seq,
		Decided: decided,
	}
}

func readCancelRecord(ctx context.Context, t *testing.T, js jetstream.JetStream, tk tenancy.Key, at, mjti string) map[string]any {
	t.Helper()
	kv, err := js.KeyValue(ctx, natsx.KVAppCancels)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	entry, err := kv.Get(ctx, CancelKey(tk, at, mjti))
	if err != nil {
		t.Fatalf("Get cancel: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(entry.Value(), &raw); err != nil {
		t.Fatalf("decode cancel: %v", err)
	}
	return raw
}

func TestCancelWindowIsCeiling(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	for i, decided := range []int64{1_800_000_000, 1_800_000_060} {
		now := time.Unix(decided, 0).UTC()
		cmd := cancelCmd(uint64(i+1), decided)
		cmd.Target.MJTI = "mjti_" + string(rune('a'+i))
		if got, err := store.ApplyCancel(ctx, k, "at_1", cmd, now); err != nil || got != Applied {
			t.Fatalf("ApplyCancel = %v, %v; want applied", got, err)
		}
		raw := readCancelRecord(ctx, t, js, k, "at_1", cmd.Target.MJTI)
		wantUntil := float64(decided + 605760)
		if raw["until"] != wantUntil {
			t.Errorf("until = %v, want %v (decided + 605760, independent of thread settings)", raw["until"], wantUntil)
		}
		if raw["seq"] != float64(cmd.Seq) || raw["decided"] != float64(decided) || raw["state"] != StateCancelled {
			t.Errorf("record = %v, want seq %d decided %d state cancelled", raw, cmd.Seq, decided)
		}
		if CancelWindow != 605760*time.Second {
			t.Errorf("CancelWindow = %v, want 605760s", CancelWindow)
		}
	}
}

func TestCancelSeqSeparateFromThreadStop(t *testing.T) {
	store, _, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	target := appauth.ControlTarget{Kind: "thread", ID: "s1"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(7, target, decided, 0, "thread stop"), now); err != nil || got != Applied {
		t.Fatalf("thread stop seq 7 = %v, %v; want applied", got, err)
	}
	cmd := cancelCmd(1, decided)
	if got, err := store.ApplyCancel(ctx, k, "at_1", cmd, now); err != nil || got != Applied {
		t.Fatalf("cancel seq 1 after thread stop seq 7 = %v, %v; want applied", got, err)
	}

	// The other order: a newer cancel does not make an older thread resume stale.
	cmd = cancelCmd(9, decided)
	cmd.Target.MJTI = "mjti_2"
	if got, err := store.ApplyCancel(ctx, k, "at_1", cmd, now); err != nil || got != Applied {
		t.Fatalf("cancel seq 9 = %v, %v; want applied", got, err)
	}
	if got, _, err := store.ApplyStop(ctx, k, resumeCmd(8, target, decided), now); err != nil || got != Applied {
		t.Fatalf("thread resume seq 8 after cancel seq 9 = %v, %v; want applied", got, err)
	}
}

func TestCancelSeqPerMJTI(t *testing.T) {
	store, _, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	first := cancelCmd(5, decided)
	first.Target.MJTI = "mjti_a"
	if got, err := store.ApplyCancel(ctx, k, "at_1", first, now); err != nil || got != Applied {
		t.Fatalf("first mjti cancel seq 5 = %v, %v; want applied", got, err)
	}
	second := cancelCmd(1, decided)
	second.Target.MJTI = "mjti_b"
	if got, err := store.ApplyCancel(ctx, k, "at_1", second, now); err != nil || got != Applied {
		t.Fatalf("second mjti cancel seq 1 = %v, %v; want applied (separate seq space)", got, err)
	}
}

func TestCancelDuplicate(t *testing.T) {
	store, _, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	first := cancelCmd(3, decided)
	if got, err := store.ApplyCancel(ctx, k, "at_1", first, now); err != nil || got != Applied {
		t.Fatalf("first cancel = %v, %v; want applied", got, err)
	}
	dup := cancelCmd(3, decided)
	dup.JTI = "different-cancel-jti"
	if got, err := store.ApplyCancel(ctx, k, "at_1", dup, now); err != nil || got != Repeat {
		t.Fatalf("same-seq new-jti cancel = %v, %v; want repeat", got, err)
	}
}

// TestCancelRepeatVersusLower: an equal seq is a Repeat of the stored command
// (its caller redoes the remaining steps); a strictly lower seq is Stale. Neither
// changes the stored record.
func TestCancelRepeatVersusLower(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	if got, err := store.ApplyCancel(ctx, k, "at_1", cancelCmd(4, decided), now); err != nil || got != Applied {
		t.Fatalf("first cancel = %v, %v; want applied", got, err)
	}
	before := readCancelRecord(ctx, t, js, k, "at_1", "mjti_1")

	same := cancelCmd(4, decided-10)
	same.JTI = "repeat-jti"
	if got, err := store.ApplyCancel(ctx, k, "at_1", same, now); err != nil || got != Repeat {
		t.Fatalf("equal-seq cancel = %v, %v; want repeat", got, err)
	}
	lower := cancelCmd(3, decided)
	lower.JTI = "lower-jti"
	if got, err := store.ApplyCancel(ctx, k, "at_1", lower, now); err != nil || got != Stale {
		t.Fatalf("lower-seq cancel = %v, %v; want stale", got, err)
	}
	if got, err := store.PeekCancel(ctx, k, "at_1", same); err != nil || got != Repeat {
		t.Fatalf("PeekCancel equal seq = %v, %v; want repeat", got, err)
	}
	if got, err := store.PeekCancel(ctx, k, "at_1", lower); err != nil || got != Stale {
		t.Fatalf("PeekCancel lower seq = %v, %v; want stale", got, err)
	}
	other := cancelCmd(4, decided)
	other.Target.MJTI = "mjti_none"
	if got, err := store.PeekCancel(ctx, k, "at_1", other); err != nil || got != Stale {
		t.Fatalf("PeekCancel without a record = %v, %v; want stale", got, err)
	}
	after := readCancelRecord(ctx, t, js, k, "at_1", "mjti_1")
	if before["seq"] != after["seq"] || before["decided"] != after["decided"] || before["until"] != after["until"] {
		t.Fatalf("record changed: before %v, after %v", before, after)
	}
}

func TestCancelledWindowAndExpiry(t *testing.T) {
	store, _, k := openRecordsStore(t)
	ctx := recordsContext(t)
	const decided int64 = 1_800_000_000
	now := time.Unix(decided+60, 0).UTC()
	cmd := cancelCmd(1, decided)
	if got, err := store.ApplyCancel(ctx, k, "at_1", cmd, now); err != nil || got != Applied {
		t.Fatalf("ApplyCancel = %v, %v", got, err)
	}
	if cancelled, err := store.Cancelled(ctx, k, "at_1", cmd.Target.MJTI, now); err != nil || !cancelled {
		t.Fatalf("Cancelled inside window = %v, %v; want true", cancelled, err)
	}
	atEnd := time.Unix(decided+605760, 0).UTC()
	if cancelled, err := store.Cancelled(ctx, k, "at_1", cmd.Target.MJTI, atEnd); err != nil || cancelled {
		t.Fatalf("Cancelled at until = %v, %v; want false", cancelled, err)
	}
}

func TestSweepCancels(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	const decided int64 = 1_800_000_000
	cmd := cancelCmd(1, decided)
	if got, err := store.ApplyCancel(ctx, k, "at_1", cmd, time.Unix(decided, 0).UTC()); err != nil || got != Applied {
		t.Fatalf("ApplyCancel = %v, %v", got, err)
	}
	removed, err := store.SweepCancels(ctx, time.Unix(decided+605759, 0).UTC())
	if err != nil || removed != 0 {
		t.Fatalf("SweepCancels before until = %d, %v; want 0", removed, err)
	}
	removed, err = store.SweepCancels(ctx, time.Unix(decided+605760, 0).UTC())
	if err != nil || removed != 1 {
		t.Fatalf("SweepCancels at until = %d, %v; want 1", removed, err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVAppCancels)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	if _, err := kv.Get(ctx, CancelKey(k, "at_1", cmd.Target.MJTI)); !errors.Is(err, jetstream.ErrKeyNotFound) && !errors.Is(err, jetstream.ErrKeyDeleted) {
		t.Fatalf("expired cancel record still present: %v", err)
	}
}

func TestCancelKeyShapeAndEscaping(t *testing.T) {
	k := tenancy.KeyFor(testIssuer, testTenant)
	k1 := CancelKey(k, "at_1", "mjti_1")
	want := "appcancel." + k.String() + ".at_1.mjti_1"
	if k1 != want {
		t.Errorf("CancelKey(valid ids) = %q, want %q", k1, want)
	}
	if !ValidateCancelKeyShape(k1) {
		t.Errorf("ValidateCancelKeyShape(%q) = false, want true", k1)
	}
	k2 := CancelKey(k, "at.1", "mjti:2")
	if !ValidateCancelKeyShape(k2) {
		t.Errorf("ValidateCancelKeyShape(escaped %q) = false, want true", k2)
	}
	if !ValidStoredRecord(k2, []byte(`{"seq":1,"state":"cancelled","decided":1800000000,"until":1800605760}`)) {
		t.Errorf("ValidStoredRecord refused escaped cancel key %q", k2)
	}
}

// TestPurgeDoesNotResetSeq proves a manual KV purge of an app-control record
// cannot make an older command look fresh: with no history to order against, a
// write is refused rather than resetting the sequence.
func TestPurgeDoesNotResetSeq(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	target := appauth.ControlTarget{Kind: "skill", Name: "org/guarded"}
	if got, _, err := store.ApplyStop(ctx, k, stopCmd(5, target, decided, 0, "newer"), now); err != nil || got != Applied {
		t.Fatalf("stop seq 5 = %v, %v", got, err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	if err := kv.Purge(ctx, StopKey(k, "skill", "org/guarded", "", "")); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if _, _, err := store.ApplyStop(ctx, k, stopCmd(3, target, decided, 0, "older"), now); err == nil {
		t.Fatal("older stop after a manual purge was accepted")
	}
}

func TestCancelPurgeDoesNotResetSeq(t *testing.T) {
	store, js, k := openRecordsStore(t)
	ctx := recordsContext(t)
	now := time.Now().UTC()
	decided := now.Unix()
	cmd := cancelCmd(5, decided)
	if got, err := store.ApplyCancel(ctx, k, "at_1", cmd, now); err != nil || got != Applied {
		t.Fatalf("cancel seq 5 = %v, %v", got, err)
	}
	kv, err := js.KeyValue(ctx, natsx.KVAppCancels)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	if err := kv.Purge(ctx, CancelKey(k, "at_1", cmd.Target.MJTI)); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	older := cancelCmd(3, decided)
	if _, err := store.ApplyCancel(ctx, k, "at_1", older, now); err == nil {
		t.Fatal("older cancel after a manual purge was accepted")
	}
}
