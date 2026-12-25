package natsx_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// stagingCrashJS simulates a process dying inside a staging release, after the
// reference update and before the usage release. crashBeforeUsage is the full
// crash: the next usage read fails and every later staging KV operation fails
// until the test restarts the "process", so nothing after the crash —
// including any retry record a release might try to write — can reach the KV.
// failUsageOnce fails only that one usage read: a failure right after the
// intent write, with the process alive enough to report it.
type stagingCrashJS struct {
	jetstream.JetStream
	crashed          bool
	crashBeforeUsage bool
	failUsageOnce    bool
}

type stagingCrashKV struct {
	jetstream.KeyValue
	owner *stagingCrashJS
}

func (j *stagingCrashJS) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	kv, err := j.JetStream.KeyValue(ctx, bucket)
	if err != nil {
		return nil, err
	}
	return &stagingCrashKV{KeyValue: kv, owner: j}, nil
}

func (k *stagingCrashKV) Get(ctx context.Context, key string) (jetstream.KeyValueEntry, error) {
	if k.owner.crashBeforeUsage && strings.HasPrefix(key, "usage.") {
		k.owner.crashBeforeUsage = false
		k.owner.crashed = true
		return nil, errors.New("injected staging release crash")
	}
	if k.owner.failUsageOnce && strings.HasPrefix(key, "usage.") {
		k.owner.failUsageOnce = false
		return nil, errors.New("injected staging usage release failure")
	}
	if k.owner.crashed {
		return nil, errors.New("injected staging release crash")
	}
	return k.KeyValue.Get(ctx, key)
}

func (k *stagingCrashKV) Put(ctx context.Context, key string, value []byte) (uint64, error) {
	if k.owner.crashed {
		return 0, errors.New("injected staging release crash")
	}
	return k.KeyValue.Put(ctx, key, value)
}

func (k *stagingCrashKV) Create(ctx context.Context, key string, value []byte, opts ...jetstream.KVCreateOpt) (uint64, error) {
	if k.owner.crashed {
		return 0, errors.New("injected staging release crash")
	}
	return k.KeyValue.Create(ctx, key, value, opts...)
}

func (k *stagingCrashKV) Update(ctx context.Context, key string, value []byte, revision uint64) (uint64, error) {
	if k.owner.crashed {
		return 0, errors.New("injected staging release crash")
	}
	return k.KeyValue.Update(ctx, key, value, revision)
}

func (k *stagingCrashKV) Delete(ctx context.Context, key string, opts ...jetstream.KVDeleteOpt) error {
	if k.owner.crashed {
		return errors.New("injected staging release crash")
	}
	return k.KeyValue.Delete(ctx, key, opts...)
}

func assertNoPendingStagingReleases(ctx context.Context, t *testing.T, js jetstream.JetStream) {
	t.Helper()
	kv, err := js.KeyValue(ctx, natsx.KVWorkspaceStaging)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kv.Keys(ctx)
	if errors.Is(err, jetstream.ErrNoKeysFound) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if strings.HasPrefix(key, "pending.") {
			t.Fatalf("pending staging release %s was not cleared", key)
		}
	}
}

// agePendingStagingReleases rewrites every durable pending release intent's
// CreatedAt into the past, as if the settle window had passed, so a replay may
// process intents the crashed operation just recorded.
func agePendingStagingReleases(ctx context.Context, t *testing.T, js jetstream.JetStream) {
	t.Helper()
	kv, err := js.KeyValue(ctx, natsx.KVWorkspaceStaging)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kv.Keys(ctx)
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
		entry, err := kv.Get(ctx, key)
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
		if _, err := kv.Put(ctx, key, raw); err != nil {
			t.Fatal(err)
		}
	}
}

// stageCrashWindow prepares one finalized claim object whose delete releases
// claim quota, and returns the stores plus the staging bucket that release
// retires into.
func stageCrashWindow(ctx context.Context, t *testing.T, faults *stagingCrashJS) (
	core *natsx.SealedStore, node *natsx.SealedStore, key tenancy.Key, bucket string,
) {
	t.Helper()
	t.Setenv("STAGING_MAX_BYTES", "1048576")
	t.Setenv("STAGING_MAX_OBJECTS", "1")
	core, node, key = retryWorkspaceJS(ctx, t, faults)
	first, err := node.Put(ctx, key, "th1", "outputs/first", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim1", first.Staged); err != nil {
		t.Fatal(err)
	}
	return core, node, key, "stage-" + key.String()
}

// sweepCrashWindow runs the durable release sweep, as a restarted process
// would, and asserts the quota was released exactly once: the pending key is
// cleared, a second object fits the one-object claim quota again, and
// replaying the sweep is an idempotent no-op. The crashed release's intent is
// aged past the settle window first, as the time between a crash and the next
// sweep always is.
func sweepCrashWindow(ctx context.Context, t *testing.T, js jetstream.JetStream, core *natsx.SealedStore, node *natsx.SealedStore, key tenancy.Key, bucket string) {
	t.Helper()
	agePendingStagingReleases(ctx, t, js)
	if count, err := natsx.RetryStagingReleases(ctx, js, bucket); err != nil || count != 0 {
		t.Fatalf("staging release sweep = %d, %v; want 0, no error", count, err)
	}
	assertNoPendingStagingReleases(ctx, t, js)
	second, err := node.Put(ctx, key, "th1", "outputs/second", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim1", second.Staged); err != nil {
		t.Fatalf("sweep did not release the crashed release's claim quota: %v", err)
	}
	readRetryPayload(ctx, t, core, key, "outputs/second")
	if count, err := natsx.RetryStagingReleases(ctx, js, bucket); err != nil || count != 0 {
		t.Fatalf("replayed staging release sweep = %d, %v; want idempotent no-op", count, err)
	}
	assertNoPendingStagingReleases(ctx, t, js)
}

// TestSweepReleasesCrashedStagingRelease covers the crash windows the durable
// release intent exists for. The intent must be on record before the first
// release mutation, so a process dying between the mutations leaves a retry
// key the sweep replays instead of leaking claim quota for good.
func TestSweepReleasesCrashedStagingRelease(t *testing.T) {
	t.Run("crash after reference update", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, js := testenv.NATS(t)
		faults := &stagingCrashJS{JetStream: js}
		core, node, key, bucket := stageCrashWindow(ctx, t, faults)
		faults.crashBeforeUsage = true
		if err := core.Delete(ctx, key, "th1", "outputs/first"); err == nil {
			t.Fatal("crash during the staging release was not reported")
		}
		faults.crashed = false
		sweepCrashWindow(ctx, t, js, core, node, key, bucket)
	})
	t.Run("failure right after intent write", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, js := testenv.NATS(t)
		faults := &stagingCrashJS{JetStream: js}
		core, node, key, bucket := stageCrashWindow(ctx, t, faults)
		faults.failUsageOnce = true
		if err := core.Delete(ctx, key, "th1", "outputs/first"); err == nil {
			t.Fatal("injected staging usage release failure was not reported")
		}
		sweepCrashWindow(ctx, t, js, core, node, key, bucket)
	})
}

// refusePurgeCrashJS simulates a process dying right after the refuse path
// purged the staged chunks: the first successful staging chunk purge tears
// the process down, so the release that should follow never runs and only the
// release intent recorded before the purge can recover the claim quota.
type refusePurgeCrashJS struct {
	jetstream.JetStream
	crashed bool
	purged  bool
}

type refusePurgeCrashKV struct {
	jetstream.KeyValue
	owner *refusePurgeCrashJS
}

type refusePurgeCrashStream struct {
	jetstream.Stream
	owner *refusePurgeCrashJS
}

func (j *refusePurgeCrashJS) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	kv, err := j.JetStream.KeyValue(ctx, bucket)
	if err != nil {
		return nil, err
	}
	return &refusePurgeCrashKV{KeyValue: kv, owner: j}, nil
}

func (j *refusePurgeCrashJS) Stream(ctx context.Context, name string) (jetstream.Stream, error) {
	stream, err := j.JetStream.Stream(ctx, name)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(name, "OBJ_stage-") {
		return stream, nil
	}
	return &refusePurgeCrashStream{Stream: stream, owner: j}, nil
}

func (s *refusePurgeCrashStream) Purge(ctx context.Context, opts ...jetstream.StreamPurgeOpt) error {
	err := s.Stream.Purge(ctx, opts...)
	if err == nil && !s.owner.purged {
		s.owner.purged = true
		s.owner.crashed = true
	}
	return err
}

func (k *refusePurgeCrashKV) Get(ctx context.Context, key string) (jetstream.KeyValueEntry, error) {
	if k.owner.crashed {
		return nil, errors.New("injected crash after the staged chunk purge")
	}
	return k.KeyValue.Get(ctx, key)
}

func (k *refusePurgeCrashKV) Put(ctx context.Context, key string, value []byte) (uint64, error) {
	if k.owner.crashed {
		return 0, errors.New("injected crash after the staged chunk purge")
	}
	return k.KeyValue.Put(ctx, key, value)
}

func (k *refusePurgeCrashKV) Create(ctx context.Context, key string, value []byte, opts ...jetstream.KVCreateOpt) (uint64, error) {
	if k.owner.crashed {
		return 0, errors.New("injected crash after the staged chunk purge")
	}
	return k.KeyValue.Create(ctx, key, value, opts...)
}

func (k *refusePurgeCrashKV) Update(ctx context.Context, key string, value []byte, revision uint64) (uint64, error) {
	if k.owner.crashed {
		return 0, errors.New("injected crash after the staged chunk purge")
	}
	return k.KeyValue.Update(ctx, key, value, revision)
}

func (k *refusePurgeCrashKV) Delete(ctx context.Context, key string, opts ...jetstream.KVDeleteOpt) error {
	if k.owner.crashed {
		return errors.New("injected crash after the staged chunk purge")
	}
	return k.KeyValue.Delete(ctx, key, opts...)
}

// TestSweepReleasesCrashedRefusedStagingRelease pins the refuse path's crash
// window after the purge: the intent recorded before the purge is the only
// durable evidence left — the chunks are gone — and the sweep must release
// the refused claim's quota from it exactly once, with a replay an no-op.
func TestSweepReleasesCrashedRefusedStagingRelease(t *testing.T) {
	t.Setenv("STAGING_MAX_BYTES", "1048576")
	t.Setenv("STAGING_MAX_OBJECTS", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &refusePurgeCrashJS{JetStream: js}
	core, node, key := retryWorkspaceJS(ctx, t, faults)
	bucket := "stage-" + key.String()
	staged, err := node.Put(ctx, key, "th1", "outputs/refused", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	bad := *staged.Staged
	bad.Digest = "SHA-256=" + base64.URLEncoding.EncodeToString(make([]byte, 32))
	if err := core.FinalizeStaged(ctx, key, "th1", "claim1", &bad); !errors.Is(err, natsx.ErrObjectDigest) {
		t.Fatalf("crashed refused finalize = %v, want the digest refusal", err)
	}
	if !faults.purged {
		t.Fatal("the refuse path did not purge the staged chunks")
	}

	// The restarted process replays the durable intent the refusal recorded
	// before its purge, releasing the quota exactly once. The purge already
	// happened before the crash, so the replay finds the chunk subject empty
	// and counts no purge.
	faults.crashed = false
	agePendingStagingReleases(ctx, t, js)
	if count, err := natsx.RetryStagingReleases(ctx, js, bucket); err != nil || count != 0 {
		t.Fatalf("refused-release sweep = %d, %v; want 0 counted purges", count, err)
	}
	assertNoPendingStagingReleases(ctx, t, js)
	second, err := node.Put(ctx, key, "th1", "outputs/second", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim1", second.Staged); err != nil {
		t.Fatalf("sweep did not release the crashed refusal's claim quota: %v", err)
	}
	readRetryPayload(ctx, t, core, key, "outputs/second")

	// Replaying the sweep cannot release anything a second time.
	if count, err := natsx.RetryStagingReleases(ctx, js, bucket); err != nil || count != 0 {
		t.Fatalf("replayed refused-release sweep = %d, %v; want idempotent no-op", count, err)
	}
	assertNoPendingStagingReleases(ctx, t, js)
}
