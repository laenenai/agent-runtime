package heldstate_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

func streamContains(t *testing.T, f *fixture, bucket string, needle []byte) bool {
	t.Helper()
	stream, err := f.js.Stream(f.ctx, "OBJ_"+bucket)
	if err != nil {
		t.Fatalf("open object stream: %v", err)
	}
	info, err := stream.Info(f.ctx)
	if err != nil {
		t.Fatalf("stream info: %v", err)
	}
	for seq := uint64(1); seq <= info.State.LastSeq; seq++ {
		msg, err := stream.GetMsg(f.ctx, seq)
		if errors.Is(err, jetstream.ErrMsgNotFound) {
			continue
		}
		if err != nil {
			t.Fatalf("get stream message %d: %v", seq, err)
		}
		if bytes.Contains(msg.Data, needle) {
			return true
		}
	}
	return false
}

func TestHeldStateSweptAfterHeldUntil(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-swept"
	st := sampleState(now)

	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	raw := f.objectBytes(at, run)
	bucket := "held-" + f.tk.String()

	removed, err := f.store.Sweep(f.ctx, time.Unix(st.HeldUntil+3599, 0))
	if err != nil {
		t.Fatalf("Sweep before horizon: %v", err)
	}
	if removed != 0 {
		t.Fatalf("Sweep before horizon removed %d, want 0", removed)
	}
	if _, err := f.objectStore().GetInfo(f.ctx, at+"/"+run); err != nil {
		t.Fatalf("object removed before held_until + 3600: %v", err)
	}

	removed, err = f.store.Sweep(f.ctx, time.Unix(st.HeldUntil+3601, 0))
	if err != nil {
		t.Fatalf("Sweep after horizon: %v", err)
	}
	if removed != 1 {
		t.Fatalf("Sweep after horizon removed %d, want 1", removed)
	}
	if _, err := f.objectStore().GetInfo(f.ctx, at+"/"+run); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("object still present after Sweep: %v", err)
	}
	if streamContains(t, f, bucket, raw) {
		t.Fatal("sealed held-state bytes remain in the object stream after Sweep")
	}
}

func TestSweepUsesMetadataHeldUntil(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-sweep-metadata"
	st := sampleState(now)
	if err := f.store.Put(f.ctx, at, run, st); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := f.keys.DestroyThreadKey(f.ctx, at); err != nil {
		t.Fatalf("DestroyThreadKey: %v", err)
	}
	removed, err := f.store.Sweep(f.ctx, time.Unix(st.HeldUntil+3601, 0))
	if err != nil {
		t.Fatalf("Sweep without thread key: %v", err)
	}
	if removed != 1 {
		t.Fatalf("Sweep removed %d, want 1", removed)
	}
	if _, err := f.objectStore().GetInfo(f.ctx, at+"/"+run); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("object still present after Sweep: %v", err)
	}
}

func TestSweepRemovesExpiredClaimAndOrphanClaim(t *testing.T) {
	f := newFixture(t)
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")

	// A claimed held run past held_until + 3600 loses both object and claim.
	runClaimed := "run-claimed"
	st := sampleState(now)
	if err := f.store.Put(f.ctx, at, runClaimed, st); err != nil {
		t.Fatalf("Put claimed: %v", err)
	}
	if _, err := f.store.Claim(f.ctx, at, runClaimed, "cont-1", now); err != nil {
		t.Fatalf("Claim: %v", err)
	}
	removed, err := f.store.Sweep(f.ctx, time.Unix(st.HeldUntil+3601, 0))
	if err != nil {
		t.Fatalf("Sweep claimed run: %v", err)
	}
	if removed != 2 {
		t.Fatalf("Sweep removed %d, want 2 (object and claim)", removed)
	}
	if _, err := f.claimKV().Get(f.ctx, at+"."+runClaimed); !errors.Is(err, jetstream.ErrKeyNotFound) {
		t.Fatalf("claim remains after Sweep: %v", err)
	}

	// A claim whose object is already gone is removed by the next Sweep.
	runOrphan := "run-orphan"
	if err := f.store.Put(f.ctx, at, runOrphan, st); err != nil {
		t.Fatalf("Put orphan: %v", err)
	}
	if _, err := f.store.Claim(f.ctx, at, runOrphan, "cont-2", now); err != nil {
		t.Fatalf("Claim orphan: %v", err)
	}
	if err := f.objectStore().Delete(f.ctx, at+"/"+runOrphan); err != nil {
		t.Fatalf("delete orphan object: %v", err)
	}
	removed, err = f.store.Sweep(f.ctx, now)
	if err != nil {
		t.Fatalf("Sweep orphan: %v", err)
	}
	if removed != 1 {
		t.Fatalf("Sweep orphan removed %d, want 1", removed)
	}
	if _, err := f.claimKV().Get(f.ctx, at+"."+runOrphan); !errors.Is(err, jetstream.ErrKeyNotFound) {
		t.Fatalf("orphaned claim remains after Sweep: %v", err)
	}
}
