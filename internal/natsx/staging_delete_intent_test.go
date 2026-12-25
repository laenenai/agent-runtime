package natsx_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// deadOnCrashKV fails every operation once the owning wrapper's process has
// "crashed", so whatever should have followed the destructive step never
// reaches the staging registry.
type deadOnCrashKV struct {
	jetstream.KeyValue
	crashed *bool
}

func (k *deadOnCrashKV) Get(ctx context.Context, key string) (jetstream.KeyValueEntry, error) {
	if *k.crashed {
		return nil, errors.New("injected staging release crash")
	}
	return k.KeyValue.Get(ctx, key)
}

func (k *deadOnCrashKV) Put(ctx context.Context, key string, value []byte) (uint64, error) {
	if *k.crashed {
		return 0, errors.New("injected staging release crash")
	}
	return k.KeyValue.Put(ctx, key, value)
}

func (k *deadOnCrashKV) Create(ctx context.Context, key string, value []byte, opts ...jetstream.KVCreateOpt) (uint64, error) {
	if *k.crashed {
		return 0, errors.New("injected staging release crash")
	}
	return k.KeyValue.Create(ctx, key, value, opts...)
}

func (k *deadOnCrashKV) Update(ctx context.Context, key string, value []byte, revision uint64) (uint64, error) {
	if *k.crashed {
		return 0, errors.New("injected staging release crash")
	}
	return k.KeyValue.Update(ctx, key, value, revision)
}

func (k *deadOnCrashKV) Delete(ctx context.Context, key string, opts ...jetstream.KVDeleteOpt) error {
	if *k.crashed {
		return errors.New("injected staging release crash")
	}
	return k.KeyValue.Delete(ctx, key, opts...)
}

// wsDeleteCrashJS simulates a process dying right after a destructive
// workspace delete: the wrapped store's Delete applies and then the process is
// gone, so the release that should follow it never runs and only a durable
// intent recorded before the delete can recover the quota.
type wsDeleteCrashJS struct {
	jetstream.JetStream
	crashed bool
	crashOn string
}

type wsDeleteCrashStore struct {
	jetstream.ObjectStore
	owner *wsDeleteCrashJS
}

func (j *wsDeleteCrashJS) CreateOrUpdateObjectStore(ctx context.Context, cfg jetstream.ObjectStoreConfig) (jetstream.ObjectStore, error) {
	store, err := j.JetStream.CreateOrUpdateObjectStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(cfg.Bucket, "ws-") {
		return &wsDeleteCrashStore{ObjectStore: store, owner: j}, nil
	}
	return store, nil
}

func (j *wsDeleteCrashJS) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	kv, err := j.JetStream.KeyValue(ctx, bucket)
	if err != nil {
		return nil, err
	}
	return &deadOnCrashKV{KeyValue: kv, crashed: &j.crashed}, nil
}

func (s *wsDeleteCrashStore) Delete(ctx context.Context, name string) error {
	err := s.ObjectStore.Delete(ctx, name)
	if err == nil && (s.owner.crashOn == "" || s.owner.crashOn == name) {
		s.owner.crashed = true
	}
	return err
}

// TestSweepReleasesCrashedWorkspaceDelete covers the staged-source delete's
// crash window: a process dying right after the ws object's delete must leave
// the sweep a durable intent, recorded before the delete, and the sweep must
// release the claim's quota from it exactly once.
func TestSweepReleasesCrashedWorkspaceDelete(t *testing.T) {
	t.Setenv("STAGING_MAX_BYTES", "1048576")
	t.Setenv("STAGING_MAX_OBJECTS", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &wsDeleteCrashJS{JetStream: js}
	core, node, key := retryWorkspaceJS(ctx, t, faults)
	bucket := "stage-" + key.String()
	first, err := node.Put(ctx, key, "th1", "outputs/first", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim1", first.Staged); err != nil {
		t.Fatal(err)
	}
	faults.crashOn = "outputs/first"
	if err := core.Delete(ctx, key, "th1", "outputs/first"); err == nil {
		t.Fatal("crash after the workspace delete was not reported")
	}
	ws, err := js.ObjectStore(ctx, "ws-"+key.String())
	if err != nil {
		t.Fatal(err)
	}
	info, err := ws.GetInfo(ctx, "outputs/first", jetstream.GetObjectInfoShowDeleted())
	if err != nil || !info.Deleted {
		t.Fatalf("the crashed delete did not tombstone the object: %v", err)
	}

	// The restarted process replays the durable intent recorded before the
	// delete, releasing the claim's quota exactly once.
	faults.crashed = false
	if count, err := natsx.RetryStagingReleases(ctx, js, bucket); err != nil || count != 1 {
		t.Fatalf("crashed-delete sweep = %d, %v; want 1 completed retirement", count, err)
	}
	assertNoPendingStagingReleases(ctx, t, js)
	second, err := node.Put(ctx, key, "th1", "outputs/second", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim1", second.Staged); err != nil {
		t.Fatalf("sweep did not release the crashed delete's claim quota: %v", err)
	}
	readRetryPayload(ctx, t, core, key, "outputs/second")

	// Replaying the sweep cannot release anything a second time.
	if count, err := natsx.RetryStagingReleases(ctx, js, bucket); err != nil || count != 0 {
		t.Fatalf("replayed crashed-delete sweep = %d, %v; want idempotent no-op", count, err)
	}
	assertNoPendingStagingReleases(ctx, t, js)
}

// TestSweepReleasesCrashedLinkedBodyDelete covers the legacy linked body's
// crash window: a process dying right after the body's delete must leave the
// sweep a durable intent, recorded before either delete, and the sweep must
// release the body's quota from it exactly once.
func TestSweepReleasesCrashedLinkedBodyDelete(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &wsDeleteCrashJS{JetStream: js}
	core, _, key := retryWorkspaceJS(ctx, t, faults)
	bucket := "ws-" + key.String()
	ws, err := js.ObjectStore(ctx, bucket)
	if err != nil {
		t.Fatal(err)
	}
	body, err := ws.PutString(ctx, "body1", "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ws.AddLink(ctx, "outputs/legacy", body); err != nil {
		t.Fatal(err)
	}
	limits := natsx.StagingLimits{MaxBytes: 1024, MaxObjects: 1, GracePeriod: time.Hour}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, bucket, body.NUID, 6, limits); err != nil || over {
		t.Fatalf("register body usage: over=%v err=%v", over, err)
	}
	faults.crashOn = "body1"
	if err := core.Delete(ctx, key, "th1", "outputs/legacy"); err == nil {
		t.Fatal("crash after the linked body delete was not reported")
	}

	// The restarted process replays the durable intent recorded before the
	// deletes, releasing the body's quota exactly once.
	faults.crashed = false
	if count, err := natsx.RetryStagingReleases(ctx, js, bucket); err != nil || count != 1 {
		t.Fatalf("crashed-body sweep = %d, %v; want 1 completed retirement", count, err)
	}
	assertNoPendingStagingReleases(ctx, t, js)
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, bucket, "neworphannuid123456789012", 6, limits); err != nil || over {
		t.Fatalf("sweep did not release the crashed body delete's quota: over=%v err=%v", over, err)
	}
	if count, err := natsx.RetryStagingReleases(ctx, js, bucket); err != nil || count != 0 {
		t.Fatalf("replayed crashed-body sweep = %d, %v; want idempotent no-op", count, err)
	}
	assertNoPendingStagingReleases(ctx, t, js)
}
