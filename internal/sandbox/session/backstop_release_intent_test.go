package session_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

const sweepBucket = "ws-tenantA"

// pendingReleaseKeys counts the durable staging release intents.
func pendingReleaseKeys(ctx context.Context, t *testing.T, js jetstream.JetStream) int {
	t.Helper()
	registry, err := js.KeyValue(ctx, natsx.KVWorkspaceStaging)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := registry.Keys(ctx)
	if errors.Is(err, jetstream.ErrNoKeysFound) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, key := range keys {
		if strings.HasPrefix(key, "pending.") {
			count++
		}
	}
	return count
}

// agePendingReleases rewrites every durable pending release intent's
// CreatedAt into the past, as if the settle window had passed, so a sweep's
// recovery replay may process intents its own pass just recorded.
func agePendingReleases(ctx context.Context, t *testing.T, js jetstream.JetStream) {
	t.Helper()
	registry, err := js.KeyValue(ctx, natsx.KVWorkspaceStaging)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := registry.Keys(ctx)
	if errors.Is(err, jetstream.ErrNoKeysFound) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if !strings.HasPrefix(key, "pending.") {
			continue
		}
		entry, err := registry.Get(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		var record map[string]any
		if err := json.Unmarshal(entry.Value(), &record); err != nil {
			t.Fatal(err)
		}
		record["created_at"] = 1
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := registry.Put(ctx, key, raw); err != nil {
			t.Fatal(err)
		}
	}
}

// tombstoneWorkspaceObject publishes a crash-window tombstone: the metadata
// record is replaced by a deleted marker whose chunks were never purged, the
// state a process dying between a delete's metadata rollup and its chunk
// purge leaves behind.
func tombstoneWorkspaceObject(ctx context.Context, t *testing.T, js jetstream.JetStream, bucket, name string) {
	t.Helper()
	store, err := js.ObjectStore(ctx, bucket)
	if err != nil {
		t.Fatal(err)
	}
	info, err := store.GetInfo(ctx, name, jetstream.GetObjectInfoShowDeleted())
	if err != nil {
		t.Fatal(err)
	}
	info.Deleted = true
	info.Size, info.Chunks, info.Digest = 0, 0, ""
	info.ModTime = time.Time{}
	raw, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	msg := nats.NewMsg("$O." + bucket + ".M." + base64.URLEncoding.EncodeToString([]byte(name)))
	msg.Header.Set(jetstream.MsgRollup, jetstream.MsgRollupSubject)
	msg.Data = raw
	if _, err := js.PublishMsg(ctx, msg); err != nil {
		t.Fatal(err)
	}
}

// deadKV fails every operation once the owning wrapper's process has
// "crashed", so whatever should have followed the destructive step never
// reaches the staging registry.
type deadKV struct {
	jetstream.KeyValue
	crashed *bool
}

func (k *deadKV) Get(ctx context.Context, key string) (jetstream.KeyValueEntry, error) {
	if *k.crashed {
		return nil, errors.New("injected staging release crash")
	}
	return k.KeyValue.Get(ctx, key)
}

func (k *deadKV) Put(ctx context.Context, key string, value []byte) (uint64, error) {
	if *k.crashed {
		return 0, errors.New("injected staging release crash")
	}
	return k.KeyValue.Put(ctx, key, value)
}

func (k *deadKV) Create(ctx context.Context, key string, value []byte, opts ...jetstream.KVCreateOpt) (uint64, error) {
	if *k.crashed {
		return 0, errors.New("injected staging release crash")
	}
	return k.KeyValue.Create(ctx, key, value, opts...)
}

func (k *deadKV) Update(ctx context.Context, key string, value []byte, revision uint64) (uint64, error) {
	if *k.crashed {
		return 0, errors.New("injected staging release crash")
	}
	return k.KeyValue.Update(ctx, key, value, revision)
}

func (k *deadKV) Delete(ctx context.Context, key string, opts ...jetstream.KVDeleteOpt) error {
	if *k.crashed {
		return errors.New("injected staging release crash")
	}
	return k.KeyValue.Delete(ctx, key, opts...)
}

// pendingBacklogJS makes every new staging release intent see a full backlog:
// the staging registry's pending-release listing reports more durable intents
// than the per-bucket bound, so recording a new intent is refused with
// ErrStagingReleaseBacklog exactly as a genuinely full backlog would be.
type pendingBacklogJS struct {
	jetstream.JetStream
	full bool
}

type pendingBacklogKV struct {
	jetstream.KeyValue
	owner *pendingBacklogJS
}

type fullPendingLister struct {
	keys chan string
}

func (l *fullPendingLister) Keys() <-chan string { return l.keys }
func (l *fullPendingLister) Stop() error         { return nil }

func (j *pendingBacklogJS) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	kv, err := j.JetStream.KeyValue(ctx, bucket)
	if err != nil {
		return nil, err
	}
	if bucket == natsx.KVWorkspaceStaging {
		return &pendingBacklogKV{KeyValue: kv, owner: j}, nil
	}
	return kv, nil
}

func (k *pendingBacklogKV) ListKeysFiltered(ctx context.Context, filters ...string) (jetstream.KeyLister, error) {
	if !k.owner.full {
		return k.KeyValue.ListKeysFiltered(ctx, filters...)
	}
	for _, filter := range filters {
		if strings.HasPrefix(filter, "pending.") {
			keys := make(chan string, 5000)
			for i := range 5000 {
				keys <- fmt.Sprintf("pending.backlog.filler.%d", i)
			}
			close(keys)
			return &fullPendingLister{keys: keys}, nil
		}
	}
	return k.KeyValue.ListKeysFiltered(ctx, filters...)
}

// deleteCrashJS simulates a process dying right after a destructive workspace
// delete: the wrapped store's Delete applies and then the process is gone, so
// whatever should follow never runs and only a durable intent recorded
// before the delete can recover the quota.
type deleteCrashJS struct {
	jetstream.JetStream
	crashed  bool
	onDelete string
}

type deleteCrashStore struct {
	jetstream.ObjectStore
	owner *deleteCrashJS
}

func (j *deleteCrashJS) ObjectStore(ctx context.Context, name string) (jetstream.ObjectStore, error) {
	store, err := j.JetStream.ObjectStore(ctx, name)
	if err != nil {
		return nil, err
	}
	if name == sweepBucket {
		return &deleteCrashStore{ObjectStore: store, owner: j}, nil
	}
	return store, nil
}

func (j *deleteCrashJS) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	kv, err := j.JetStream.KeyValue(ctx, bucket)
	if err != nil {
		return nil, err
	}
	return &deadKV{KeyValue: kv, crashed: &j.crashed}, nil
}

func (s *deleteCrashStore) Delete(ctx context.Context, name string) error {
	err := s.ObjectStore.Delete(ctx, name)
	if err == nil && name == s.owner.onDelete {
		s.owner.crashed = true
	}
	return err
}

// tombstonePurgeCrashJS simulates a process dying right after a destructive
// workspace chunk purge: the wrapped stream's Purge applies and then the
// process is gone, so the release that should follow never runs and only a
// durable intent recorded before the purge can recover the quota.
type tombstonePurgeCrashJS struct {
	jetstream.JetStream
	crashed bool
	purged  bool
}

type tombstonePurgeCrashStream struct {
	jetstream.Stream
	owner *tombstonePurgeCrashJS
}

func (j *tombstonePurgeCrashJS) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	kv, err := j.JetStream.KeyValue(ctx, bucket)
	if err != nil {
		return nil, err
	}
	return &deadKV{KeyValue: kv, crashed: &j.crashed}, nil
}

func (j *tombstonePurgeCrashJS) Stream(ctx context.Context, name string) (jetstream.Stream, error) {
	stream, err := j.JetStream.Stream(ctx, name)
	if err != nil {
		return nil, err
	}
	if name != "OBJ_"+sweepBucket {
		return stream, nil
	}
	return &tombstonePurgeCrashStream{Stream: stream, owner: j}, nil
}

func (s *tombstonePurgeCrashStream) Purge(ctx context.Context, opts ...jetstream.StreamPurgeOpt) error {
	err := s.Stream.Purge(ctx, opts...)
	if err == nil && !s.owner.purged {
		s.owner.purged = true
		s.owner.crashed = true
	}
	return err
}

// archiveSweepLater runs one sweep pass at an age where every archive is old.
func archiveSweepLater(js jetstream.JetStream) *session.BackstopSweeper {
	return &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, MaxAge: time.Hour,
		Now: func() time.Time { return time.Now().Add(2 * time.Hour) },
	}
}

// TestBackstopSweepTombstonePurgeRecordsReleaseIntentFirst pins the
// tombstone chunk purge's write order: a full backlog must refuse the purge
// before anything is destroyed, transiently, and a clean pass must then
// complete the purge and release the quota together.
func TestBackstopSweepTombstonePurgeRecordsReleaseIntentFirst(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: sweepBucket})
	if err != nil {
		t.Fatal(err)
	}
	name := proto.BackstopArchiveKey("thr1", "claim1")
	body, err := store.PutString(ctx, name, "x")
	if err != nil {
		t.Fatal(err)
	}
	tombstoneWorkspaceObject(ctx, t, js, sweepBucket, name)
	limits := natsx.StagingLimits{MaxBytes: 1024, MaxObjects: 1, GracePeriod: time.Hour}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, sweepBucket, body.NUID, 6, limits); err != nil || over {
		t.Fatalf("register tombstoned body usage: over=%v err=%v", over, err)
	}
	faults := &pendingBacklogJS{JetStream: js, full: true}
	if n, err := archiveSweepLater(faults).Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("full-backlog tombstone sweep = %d, %v; want 0, nil", n, err)
	}
	stream, err := js.Stream(ctx, "OBJ_"+sweepBucket)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.GetLastMsgForSubject(ctx, "$O."+sweepBucket+".C."+body.NUID); err != nil {
		t.Fatalf("the unrecorded sweep already purged the tombstoned body's chunks: %v", err)
	}
	if got := pendingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the refused purge = %d, want 0", got)
	}

	// A clean pass completes the purge and the release together.
	if n, err := archiveSweepLater(js).Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("clean tombstone sweep = %d, %v; want 1, nil", n, err)
	}
	if _, err := stream.GetLastMsgForSubject(ctx, "$O."+sweepBucket+".C."+body.NUID); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("the completed sweep left the tombstoned body's chunks: %v", err)
	}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, sweepBucket, "neworphannuid123456789012", 6, limits); err != nil || over {
		t.Fatalf("the completed sweep did not release the tombstoned body's quota: over=%v err=%v", over, err)
	}
	if got := pendingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the completed sweep = %d, want 0", got)
	}
}

// TestBackstopSweepReleasesCrashedTombstonePurge covers the tombstone chunk
// purge's crash window: a process dying right after the purge must leave the
// sweep a durable intent, recorded before the purge, and the sweep must
// release the quota from it exactly once.
func TestBackstopSweepReleasesCrashedTombstonePurge(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: sweepBucket})
	if err != nil {
		t.Fatal(err)
	}
	name := proto.BackstopArchiveKey("thr1", "claim1")
	body, err := store.PutString(ctx, name, "x")
	if err != nil {
		t.Fatal(err)
	}
	tombstoneWorkspaceObject(ctx, t, js, sweepBucket, name)
	limits := natsx.StagingLimits{MaxBytes: 1024, MaxObjects: 1, GracePeriod: time.Hour}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, sweepBucket, body.NUID, 6, limits); err != nil || over {
		t.Fatalf("register tombstoned body usage: over=%v err=%v", over, err)
	}
	faults := &tombstonePurgeCrashJS{JetStream: js}
	if n, err := archiveSweepLater(faults).Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("crashed tombstone sweep = %d, %v; want 0, nil", n, err)
	}
	if !faults.purged {
		t.Fatal("the sweep did not purge the tombstoned body's chunks")
	}
	if got := pendingReleaseKeys(ctx, t, js); got != 1 {
		t.Fatalf("pending release keys after the crashed purge = %d, want 1", got)
	}

	// The restarted process replays the durable intent recorded before the
	// purge, releasing the quota exactly once. The replay purges the
	// tombstoned body's already-empty chunk subject, so it counts no purge.
	faults.crashed = false
	agePendingReleases(ctx, t, js)
	if count, err := natsx.RetryStagingReleases(ctx, js, sweepBucket); err != nil || count != 0 {
		t.Fatalf("crashed-purge sweep = %d, %v; want 0 counted purges", count, err)
	}
	if got := pendingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the replay = %d, want 0", got)
	}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, sweepBucket, "neworphannuid123456789012", 6, limits); err != nil || over {
		t.Fatalf("the replay did not release the crashed purge's quota: over=%v err=%v", over, err)
	}
	if count, err := natsx.RetryStagingReleases(ctx, js, sweepBucket); err != nil || count != 0 {
		t.Fatalf("replayed crashed-purge sweep = %d, %v; want idempotent no-op", count, err)
	}
}

// TestBackstopSweepArchiveDeleteRecordsReleaseIntentFirst pins the live
// archive delete's write order: a full backlog must refuse the delete of the
// archive and its linked body whole — transiently, with both intact — and a
// clean pass must then complete the deletion.
func TestBackstopSweepArchiveDeleteRecordsReleaseIntentFirst(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: sweepBucket})
	if err != nil {
		t.Fatal(err)
	}
	body, err := store.PutString(ctx, "body1", "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddLink(ctx, proto.BackstopArchiveKey("thr1", "claim1"), body); err != nil {
		t.Fatal(err)
	}
	faults := &pendingBacklogJS{JetStream: js, full: true}
	if n, err := archiveSweepLater(faults).Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("full-backlog archive sweep = %d, %v; want 0, nil", n, err)
	}
	if got := backstopObjects(ctx, t, store); len(got) != 2 {
		t.Fatalf("the unrecorded sweep already deleted archive objects: %v", got)
	}
	if got := pendingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the refused delete = %d, want 0", got)
	}

	// Clean passes complete the deletion, the body's chunk purge and its
	// release. The second pass releases whether its recovery replay or the
	// tombstone revisit reaches it first, so only the release itself is
	// asserted, not the pass's count.
	if n, err := archiveSweepLater(js).Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("clean archive sweep = %d, %v; want 1, nil", n, err)
	}
	if got := backstopObjects(ctx, t, store); len(got) != 0 {
		t.Fatalf("the clean sweep left archive objects: %v", got)
	}
	limits := natsx.StagingLimits{MaxBytes: 1024, MaxObjects: 1, GracePeriod: time.Hour}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, sweepBucket, body.NUID, 6, limits); err != nil || over {
		t.Fatalf("register deleted body usage: over=%v err=%v", over, err)
	}
	if _, err := archiveSweepLater(js).Sweep(ctx); err != nil {
		t.Fatalf("clean tombstone sweep: %v", err)
	}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, sweepBucket, "neworphannuid123456789012", 6, limits); err != nil || over {
		t.Fatalf("the completed sweep did not release the deleted body's quota: over=%v err=%v", over, err)
	}
	if got := pendingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the completed sweep = %d, want 0", got)
	}
}

// TestBackstopSweepReleasesCrashedArchiveBodyDelete covers the live archive
// delete's crash window: a process dying right after the linked body's
// delete must leave the sweep a durable intent, recorded before either
// delete, and the sweep must release the body's quota from it exactly once.
func TestBackstopSweepReleasesCrashedArchiveBodyDelete(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: sweepBucket})
	if err != nil {
		t.Fatal(err)
	}
	body, err := store.PutString(ctx, "body1", "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddLink(ctx, proto.BackstopArchiveKey("thr1", "claim1"), body); err != nil {
		t.Fatal(err)
	}
	limits := natsx.StagingLimits{MaxBytes: 1024, MaxObjects: 1, GracePeriod: time.Hour}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, sweepBucket, body.NUID, 6, limits); err != nil || over {
		t.Fatalf("register body usage: over=%v err=%v", over, err)
	}
	faults := &deleteCrashJS{JetStream: js, onDelete: "body1"}
	// Both deletes complete before the crash takes the process down, so the
	// pass counts the archive; the release that should follow never runs.
	if n, err := archiveSweepLater(faults).Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("crashed archive sweep = %d, %v; want 1, nil", n, err)
	}
	if _, err := store.GetInfo(ctx, proto.BackstopArchiveKey("thr1", "claim1"), jetstream.GetObjectInfoShowDeleted()); err != nil {
		t.Fatalf("the crashed sweep did not tombstone the archive link: %v", err)
	}
	if got := pendingReleaseKeys(ctx, t, js); got != 1 {
		t.Fatalf("pending release keys after the crashed body delete = %d, want 1", got)
	}

	// The durable intent alone must recover the release: no metadata pass
	// and no reference state may be required. The replay purges the deleted
	// body's already-empty chunk subject, so it counts no purge.
	faults.crashed = false
	agePendingReleases(ctx, t, js)
	if count, err := natsx.RetryStagingReleases(ctx, js, sweepBucket); err != nil || count != 0 {
		t.Fatalf("crashed-archive sweep = %d, %v; want 0 counted purges", count, err)
	}
	if got := pendingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the replay = %d, want 0", got)
	}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, sweepBucket, "neworphannuid123456789012", 6, limits); err != nil || over {
		t.Fatalf("the replay did not release the crashed body delete's quota: over=%v err=%v", over, err)
	}
	if count, err := natsx.RetryStagingReleases(ctx, js, sweepBucket); err != nil || count != 0 {
		t.Fatalf("replayed crashed-archive sweep = %d, %v; want idempotent no-op", count, err)
	}
}

// TestBackstopSweepTombstoneBodyDeleteRecordsReleaseIntentFirst pins the
// tombstoned link's body delete: a full backlog must refuse the body's delete
// — transiently, with the body intact — and a clean pass must then delete
// the body and a later one finish its purge and release.
func TestBackstopSweepTombstoneBodyDeleteRecordsReleaseIntentFirst(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: sweepBucket})
	if err != nil {
		t.Fatal(err)
	}
	body, err := store.PutString(ctx, "body1", "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddLink(ctx, proto.BackstopArchiveKey("thr1", "claim1"), body); err != nil {
		t.Fatal(err)
	}
	tombstoneWorkspaceObject(ctx, t, js, sweepBucket, proto.BackstopArchiveKey("thr1", "claim1"))
	faults := &pendingBacklogJS{JetStream: js, full: true}
	if n, err := archiveSweepLater(faults).Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("full-backlog tombstone-link sweep = %d, %v; want 0, nil", n, err)
	}
	if _, err := store.GetInfo(ctx, "body1"); err != nil {
		t.Fatalf("the unrecorded sweep already deleted the tombstoned link's body: %v", err)
	}
	if got := pendingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the refused delete = %d, want 0", got)
	}

	// Clean passes delete the body, then finish its chunk purge and release.
	// The second pass releases whether its recovery replay or the tombstone
	// revisit reaches it first, so only the release itself is asserted, not
	// the pass's count.
	if n, err := archiveSweepLater(js).Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("clean tombstone-link sweep = %d, %v; want 1, nil", n, err)
	}
	if _, err := store.GetInfo(ctx, "body1", jetstream.GetObjectInfoShowDeleted()); err != nil {
		t.Fatalf("the clean sweep did not delete the body: %v", err)
	}
	limits := natsx.StagingLimits{MaxBytes: 1024, MaxObjects: 1, GracePeriod: time.Hour}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, sweepBucket, body.NUID, 6, limits); err != nil || over {
		t.Fatalf("register deleted body usage: over=%v err=%v", over, err)
	}
	if _, err := archiveSweepLater(js).Sweep(ctx); err != nil {
		t.Fatalf("clean tombstone purge sweep: %v", err)
	}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, sweepBucket, "neworphannuid123456789012", 6, limits); err != nil || over {
		t.Fatalf("the completed sweep did not release the deleted body's quota: over=%v err=%v", over, err)
	}
	if got := pendingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the completed sweep = %d, want 0", got)
	}
}

// TestBackstopSweepReleasesCrashedTombstoneBodyDelete covers the tombstoned
// link's body delete crash window: a process dying right after the body's
// delete must leave the sweep a durable intent, recorded before the delete,
// and the sweep must release the body's quota from it exactly once.
func TestBackstopSweepReleasesCrashedTombstoneBodyDelete(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: sweepBucket})
	if err != nil {
		t.Fatal(err)
	}
	body, err := store.PutString(ctx, "body1", "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddLink(ctx, proto.BackstopArchiveKey("thr1", "claim1"), body); err != nil {
		t.Fatal(err)
	}
	tombstoneWorkspaceObject(ctx, t, js, sweepBucket, proto.BackstopArchiveKey("thr1", "claim1"))
	limits := natsx.StagingLimits{MaxBytes: 1024, MaxObjects: 1, GracePeriod: time.Hour}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, sweepBucket, body.NUID, 6, limits); err != nil || over {
		t.Fatalf("register body usage: over=%v err=%v", over, err)
	}
	faults := &deleteCrashJS{JetStream: js, onDelete: "body1"}
	if n, err := archiveSweepLater(faults).Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("crashed tombstone-link sweep = %d, %v; want 1, nil", n, err)
	}
	if _, err := store.GetInfo(ctx, "body1", jetstream.GetObjectInfoShowDeleted()); err != nil {
		t.Fatalf("the crashed sweep did not tombstone the body: %v", err)
	}
	if got := pendingReleaseKeys(ctx, t, js); got != 1 {
		t.Fatalf("pending release keys after the crashed body delete = %d, want 1", got)
	}

	// The restarted process replays the durable intent recorded before the
	// delete, releasing the body's quota exactly once. The replay purges the
	// tombstoned body's already-empty chunk subject, so it counts no purge and
	// consumes no deletion budget.
	faults.crashed = false
	agePendingReleases(ctx, t, js)
	if count, err := natsx.RetryStagingReleases(ctx, js, sweepBucket); err != nil || count != 0 {
		t.Fatalf("crashed-tombstone-link sweep = %d, %v; want 0 counted purges", count, err)
	}
	if got := pendingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the replay = %d, want 0", got)
	}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, sweepBucket, "neworphannuid123456789012", 6, limits); err != nil || over {
		t.Fatalf("the replay did not release the crashed body delete's quota: over=%v err=%v", over, err)
	}
	if count, err := natsx.RetryStagingReleases(ctx, js, sweepBucket); err != nil || count != 0 {
		t.Fatalf("replayed crashed-tombstone-link sweep = %d, %v; want idempotent no-op", count, err)
	}
}

// TestBackstopSweepReplayOnEmptySubjectCostsNoBudget pins the deletion
// budget's accounting: a recovery replay that finds its named chunk subject
// already empty counts no purge, so it consumes none of the pass's MaxDeletes
// budget and cannot starve the archive deletions behind it.
func TestBackstopSweepReplayOnEmptySubjectCostsNoBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: sweepBucket})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "stage-tenantA"}); err != nil {
		t.Fatal(err)
	}
	// One old archive for the pass to delete under a one-delete budget, and one
	// durable orphan retirement whose chunk subject is already empty: its
	// release never ran, so only the intent is left behind.
	if _, err := store.PutString(ctx, proto.BackstopArchiveKey("thr1", "claim1"), "x"); err != nil {
		t.Fatal(err)
	}
	const gone = "purgedorphannuid12345678901"
	limits := natsx.StagingLimits{MaxBytes: 1024, MaxObjects: 1, GracePeriod: time.Hour}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, "stage-tenantA", gone, 6, limits); err != nil || over {
		t.Fatalf("register orphan usage: over=%v err=%v", over, err)
	}
	if err := natsx.PrepareStagingRelease(ctx, js, "stage-tenantA", "unscoped", gone); err != nil {
		t.Fatal(err)
	}
	agePendingReleases(ctx, t, js)

	// The recovery replay releases the orphan's quota but counts no purge, so
	// the one-delete budget still covers the archive in the same pass.
	s := &session.BackstopSweeper{
		JS: js, Leader: func() bool { return true }, MaxAge: time.Hour, MaxDeletes: 1,
		Now: func() time.Time { return time.Now().Add(2 * time.Hour) },
	}
	if n, err := s.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("bounded sweep = %d, %v; want the archive alone", n, err)
	}
	if got := backstopObjects(ctx, t, store); len(got) != 0 {
		t.Fatalf("the replay consumed the archive's deletion budget: %v", got)
	}
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, "stage-tenantA", "neworphannuid123456789012", 6, limits); err != nil || over {
		t.Fatalf("the replay did not release the orphan's quota: over=%v err=%v", over, err)
	}
	// A later pass clears the archive's own release intent, so nothing leaks.
	if n, err := archiveSweepLater(js).Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("second sweep = %d, %v; want 0, nil", n, err)
	}
	if got := pendingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the second sweep = %d, want 0", got)
	}
}
