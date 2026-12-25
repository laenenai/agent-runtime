package session_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

type orphanReleaseFaultJS struct {
	jetstream.JetStream
	failRelease bool
}

type orphanReleaseFaultKV struct {
	jetstream.KeyValue
	owner *orphanReleaseFaultJS
}

func (j *orphanReleaseFaultJS) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	kv, err := j.JetStream.KeyValue(ctx, bucket)
	if err != nil {
		return nil, err
	}
	return &orphanReleaseFaultKV{KeyValue: kv, owner: j}, nil
}

func (k *orphanReleaseFaultKV) Update(ctx context.Context, key string, value []byte, revision uint64) (uint64, error) {
	if k.owner.failRelease && strings.HasPrefix(key, "usage.") {
		k.owner.failRelease = false
		return 0, errors.New("injected post-purge staging release failure")
	}
	return k.KeyValue.Update(ctx, key, value, revision)
}

func TestBackstopSweepRetriesPostPurgeRelease(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	const bucket = "stage-tenantA"
	const firstID = "orphanednuid12345678901"
	if _, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: bucket}); err != nil {
		t.Fatal(err)
	}
	if _, err := js.Publish(ctx, "$O."+bucket+".C."+firstID, []byte("orphan")); err != nil {
		t.Fatal(err)
	}
	limits := natsx.StagingLimits{MaxBytes: 1024, MaxObjects: 1, GracePeriod: time.Hour}
	if sessionName, over, err := natsx.RegisterStagingOrphan(ctx, js, bucket, firstID, 6, limits); err != nil || over || sessionName != "unscoped" {
		t.Fatalf("register first orphan: session=%q over=%v err=%v", sessionName, over, err)
	}
	faults := &orphanReleaseFaultJS{JetStream: js, failRelease: true}
	now := time.Now().Add(2 * time.Hour)
	sweeper := &session.BackstopSweeper{
		JS: faults, Leader: func() bool { return true }, StagingGracePeriod: time.Hour,
		Now: func() time.Time { return now },
	}
	if n, err := sweeper.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("post-purge release failure: deleted=%d err=%v, want 0, nil", n, err)
	}
	registry, err := js.KeyValue(ctx, natsx.KVWorkspaceStaging)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := registry.Keys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pending := 0
	for _, key := range keys {
		if strings.HasPrefix(key, "pending.") {
			pending++
		}
	}
	if pending != 1 {
		t.Fatalf("first sweep recorded %d pending releases, want 1 (keys %v)", pending, keys)
	}

	// A fresh sweeper has no in-memory retry state. It must find the durable
	// pending release even though the first sweep already removed the chunks.
	// The intent is aged past the settle window first, and an expired archive
	// consumes the ordinary deletion bound; recovery must not be starved
	// behind that unrelated work — nor consume any of it, because its chunk
	// subject is already empty.
	agePendingReleases(ctx, t, js)
	workspace, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "ws-tenantA"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := workspace.PutString(ctx, proto.BackstopArchiveKey("thr1", "claim1"), "old"); err != nil {
		t.Fatal(err)
	}
	retry := &session.BackstopSweeper{
		JS: faults, Leader: func() bool { return true }, StagingGracePeriod: time.Hour,
		MaxAge: time.Hour, MaxDeletes: 1, Now: func() time.Time { return now },
	}
	if n, err := retry.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("pending release sweep: deleted=%d err=%v, want archive only", n, err)
	}
	const secondID = "neworphannuid123456789012"
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, bucket, secondID, 6, limits); err != nil || over {
		t.Fatalf("post-purge release was not retried: over=%v err=%v", over, err)
	}
}

func TestBackstopSweepRecoversReleaseWhenCancelledAfterPurge(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	const bucket = "stage-tenantA"
	const firstID = "orphanednuid12345678901"
	if _, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: bucket}); err != nil {
		t.Fatal(err)
	}
	if _, err := js.Publish(ctx, "$O."+bucket+".C."+firstID, []byte("orphan")); err != nil {
		t.Fatal(err)
	}
	limits := natsx.StagingLimits{MaxBytes: 1024, MaxObjects: 1, GracePeriod: time.Hour}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, bucket, firstID, 6, limits); err != nil || over {
		t.Fatalf("register first orphan: over=%v err=%v", over, err)
	}
	sweepCtx, stopSweep := context.WithCancel(ctx)
	defer stopSweep()
	faults := &purgeFaultJS{JetStream: js, afterPurge: stopSweep}
	now := time.Now().Add(2 * time.Hour)
	sweeper := &session.BackstopSweeper{
		JS: faults, Leader: func() bool { return true }, StagingGracePeriod: time.Hour,
		Now: func() time.Time { return now },
	}
	if n, err := sweeper.Sweep(sweepCtx); err != nil || n != 0 {
		t.Fatalf("cancelled post-purge sweep: deleted=%d err=%v, want 0, nil", n, err)
	}
	registry, err := js.KeyValue(ctx, natsx.KVWorkspaceStaging)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := registry.Keys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pending := 0
	for _, key := range keys {
		if strings.HasPrefix(key, "pending.") {
			pending++
		}
	}
	if pending != 1 {
		t.Fatalf("cancelled sweep retained %d pending releases, want 1 (keys %v)", pending, keys)
	}

	agePendingReleases(ctx, t, js)
	retry := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, StagingGracePeriod: time.Hour,
		Now: func() time.Time { return now },
	}
	if n, err := retry.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("post-cancellation release sweep: deleted=%d err=%v, want 0, nil", n, err)
	}
	const secondID = "neworphannuid123456789012"
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, bucket, secondID, 6, limits); err != nil || over {
		t.Fatalf("post-purge cancellation lost release intent: over=%v err=%v", over, err)
	}
}
