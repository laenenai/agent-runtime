package natsx_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func TestFinalizeStagedEnforcesSessionQuota(t *testing.T) {
	t.Run("object count", func(t *testing.T) {
		t.Setenv("STAGING_MAX_BYTES", "1048576")
		t.Setenv("STAGING_MAX_OBJECTS", "1")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, js := testenv.NATS(t)
		core, node, tenant := retryWorkspace(ctx, t, &stagingFaultJS{JetStream: js})
		first, err := node.Put(ctx, tenant, "th1", "outputs/one", strings.NewReader("one"))
		if err != nil {
			t.Fatal(err)
		}
		if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", first.Staged); err != nil {
			t.Fatal(err)
		}
		second, err := node.Put(ctx, tenant, "th1", "outputs/two", strings.NewReader("two"))
		if err != nil {
			t.Fatal(err)
		}
		if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", second.Staged); !errors.Is(err, natsx.ErrStagingQuota) {
			t.Fatalf("second staged object = %v, want ErrStagingQuota", err)
		}
	})

	t.Run("bytes", func(t *testing.T) {
		t.Setenv("STAGING_MAX_BYTES", "1")
		t.Setenv("STAGING_MAX_OBJECTS", "64")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, js := testenv.NATS(t)
		core, node, tenant := retryWorkspace(ctx, t, &stagingFaultJS{JetStream: js})
		staged, err := node.Put(ctx, tenant, "th1", "outputs/large", strings.NewReader("more than one byte"))
		if err != nil {
			t.Fatal(err)
		}
		if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", staged.Staged); !errors.Is(err, natsx.ErrStagingQuota) {
			t.Fatalf("oversized staged object = %v, want ErrStagingQuota", err)
		}
	})
}

func TestFinalizeStagedOverwriteReleasesPreviousClaimQuota(t *testing.T) {
	t.Setenv("STAGING_MAX_BYTES", "1048576")
	t.Setenv("STAGING_MAX_OBJECTS", "2")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	core, node, tenant := retryWorkspace(ctx, t, &stagingFaultJS{JetStream: js})
	const name = "outputs/repeated-archive"
	for _, payload := range []string{"first", "second", "third"} {
		staged, err := node.Put(ctx, tenant, "th1", name, strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", staged.Staged); err != nil {
			t.Fatalf("finalize %s overwrite: %v", payload, err)
		}
	}
	readRetryValue(ctx, t, core, tenant, name, "third")
}

func TestFinalizeStagedRetryDoesNotDoubleCountCandidate(t *testing.T) {
	t.Setenv("STAGING_MAX_BYTES", "1048576")
	t.Setenv("STAGING_MAX_OBJECTS", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &stagingFaultJS{JetStream: js}
	core, node, tenant := retryWorkspace(ctx, t, faults)
	staged, err := node.Put(ctx, tenant, "th1", "outputs/retry", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	faults.putBeforeErr = true
	if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", staged.Staged); err == nil {
		t.Fatal("injected pointer failure was not returned")
	}
	if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", staged.Staged); err != nil {
		t.Fatalf("retry counted the candidate twice: %v", err)
	}
	readRetryPayload(ctx, t, core, tenant, "outputs/retry")
}

func TestFinalizeMigratesUnscopedOrphanUsage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	core, node, tenant := retryWorkspaceJS(ctx, t, &stagingFaultJS{JetStream: js})
	limits := natsx.StagingLimits{MaxBytes: 1048576, MaxObjects: 1, GracePeriod: 24 * time.Hour}
	bucket := "stage-" + tenant.String()
	first, err := node.Put(ctx, tenant, "th1", "outputs/first", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	firstID := strings.Split(first.Staged.Staging, "/")[2]
	if _, over, err := natsx.RegisterStagingOrphan(ctx, js, bucket, firstID, first.Staged.CipherBytes, limits); err != nil || over {
		t.Fatalf("register first orphan: over=%v err=%v", over, err)
	}
	if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", first.Staged); err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(ctx, "th1")
	if err != nil {
		t.Fatal(err)
	}
	other, err := node.WithSessionKey("th1", "claim2", dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	second, err := other.Put(ctx, tenant, "th1", "outputs/second", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	secondID := strings.Split(second.Staged.Staging, "/")[2]
	_, over, err := natsx.RegisterStagingOrphan(ctx, js, bucket, secondID, second.Staged.CipherBytes, limits)
	if err != nil || over {
		t.Fatalf("first claim left phantom unscoped usage: over=%v err=%v", over, err)
	}
	if err := core.FinalizeStaged(ctx, tenant, "th1", "claim2", second.Staged); err != nil {
		t.Fatalf("second claim could not finalize: %v", err)
	}
	readRetryPayload(ctx, t, core, tenant, "outputs/second")
}

type finalizeDuringTagCheckJS struct {
	jetstream.JetStream
	finalize func() error
	fired    atomic.Bool
}

type finalizeDuringTagCheckKV struct {
	jetstream.KeyValue
	owner *finalizeDuringTagCheckJS
}

func (j *finalizeDuringTagCheckJS) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	kv, err := j.JetStream.KeyValue(ctx, bucket)
	if err != nil {
		return nil, err
	}
	return &finalizeDuringTagCheckKV{KeyValue: kv, owner: j}, nil
}

func (k *finalizeDuringTagCheckKV) Get(ctx context.Context, key string) (jetstream.KeyValueEntry, error) {
	entry, err := k.KeyValue.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) && strings.HasPrefix(key, "usage.") && k.owner.fired.CompareAndSwap(false, true) {
		if finalizeErr := k.owner.finalize(); finalizeErr != nil {
			return nil, finalizeErr
		}
	}
	return entry, err
}

func TestStagingRegistrationRechecksTagOwnershipAfterWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &finalizeDuringTagCheckJS{JetStream: js}
	core, node, tenant := retryWorkspaceJS(ctx, t, faults)
	limits := natsx.StagingLimits{MaxBytes: 1048576, MaxObjects: 1, GracePeriod: 24 * time.Hour}
	bucket := "stage-" + tenant.String()
	first, err := node.Put(ctx, tenant, "th1", "outputs/first", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	firstID := strings.Split(first.Staged.Staging, "/")[2]
	faults.finalize = func() error {
		return core.FinalizeStaged(ctx, tenant, "th1", "claim1", first.Staged)
	}
	if _, _, err := natsx.RegisterStagingOrphan(ctx, faults, bucket, firstID, first.Staged.CipherBytes, limits); err != nil {
		t.Fatal(err)
	}
	if !faults.fired.Load() {
		t.Fatal("stale ownership fault did not fire")
	}
	dek, wrapped, err := core.ThreadKey(ctx, "th1")
	if err != nil {
		t.Fatal(err)
	}
	other, err := node.WithSessionKey("th1", "claim2", dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	second, err := other.Put(ctx, tenant, "th1", "outputs/second", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	secondID := strings.Split(second.Staged.Staging, "/")[2]
	_, over, err := natsx.RegisterStagingOrphan(ctx, js, bucket, secondID, second.Staged.CipherBytes, limits)
	if err != nil || over {
		t.Fatalf("known-tag migration left phantom unscoped usage: over=%v err=%v", over, err)
	}
}

func TestDeleteReleasesStagingQuota(t *testing.T) {
	t.Setenv("STAGING_MAX_BYTES", "1048576")
	t.Setenv("STAGING_MAX_OBJECTS", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	core, node, tenant := retryWorkspace(ctx, t, &stagingFaultJS{JetStream: js})
	first, err := node.Put(ctx, tenant, "th1", "outputs/first", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", first.Staged); err != nil {
		t.Fatal(err)
	}
	if err := core.Delete(ctx, tenant, "th1", "outputs/first"); err != nil {
		t.Fatal(err)
	}
	second, err := node.Put(ctx, tenant, "th1", "outputs/second", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", second.Staged); err != nil {
		t.Fatalf("deleted object still consumes claim quota: %v", err)
	}
	readRetryPayload(ctx, t, core, tenant, "outputs/second")
}

func TestFinalizeStagedAcceptsLegacyNUID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	core, node, tenant := retryWorkspace(ctx, t, &stagingFaultJS{JetStream: js})
	staged, err := node.Put(ctx, tenant, "th1", "outputs/legacy", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(staged.Staged.Staging, "/")
	stream, err := js.Stream(ctx, "OBJ_stage-"+tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	chunk, err := stream.GetLastMsgForSubject(ctx, "$O.stage-"+tenant.String()+".C."+parts[2])
	if err != nil {
		t.Fatal(err)
	}
	const legacyID = "0123456789ABCDEFGHJKMN"
	legacy := *staged.Staged
	legacy.Staging = "th1/claim1/" + legacyID
	if _, err := js.Publish(ctx, "$O.stage-"+tenant.String()+".C."+legacyID, chunk.Data); err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", &legacy); err != nil {
		t.Fatalf("pre-upgrade NUID was rejected: %v", err)
	}
	readRetryPayload(ctx, t, core, tenant, "outputs/legacy")
}

type finalizeDuringGCJS struct {
	jetstream.JetStream
	finalize func() error
	fired    atomic.Bool
}

type finalizeDuringGCKV struct {
	jetstream.KeyValue
	owner *finalizeDuringGCJS
}

func (j *finalizeDuringGCJS) KeyValue(ctx context.Context, bucket string) (jetstream.KeyValue, error) {
	kv, err := j.JetStream.KeyValue(ctx, bucket)
	if err != nil {
		return nil, err
	}
	return &finalizeDuringGCKV{KeyValue: kv, owner: j}, nil
}

func (k *finalizeDuringGCKV) Get(ctx context.Context, key string) (jetstream.KeyValueEntry, error) {
	entry, err := k.KeyValue.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) && strings.HasPrefix(key, "reference.") && k.owner.fired.CompareAndSwap(false, true) {
		// Return the old "unreferenced" answer after making it stale. Correct GC
		// must acquire its fence and repeat the liveness check before purging ID.
		if finalizeErr := k.owner.finalize(); finalizeErr != nil {
			return nil, finalizeErr
		}
	}
	return entry, err
}

func TestStagingReferenceRejectsStaleTombstone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	const id = "0123456789ABCDEFGHJKMN"
	if err := natsx.SetStagingReference(ctx, js, "ws-tenant", id, 20, true); err != nil {
		t.Fatal(err)
	}
	if err := natsx.SetStagingReference(ctx, js, "ws-tenant", id, 10, false); err != nil {
		t.Fatal(err)
	}
	live, err := natsx.StagingReferencedForGC(ctx, js, "ws-tenant", id)
	if err != nil || !live {
		t.Fatalf("stale tombstone erased live reference: live=%v err=%v", live, err)
	}
	if err := natsx.SetStagingReference(ctx, js, "ws-tenant", id, 30, false); err != nil {
		t.Fatal(err)
	}
	live, err = natsx.StagingReferencedForGC(ctx, js, "ws-tenant", id)
	if err != nil || live {
		t.Fatalf("newer tombstone was not applied: live=%v err=%v", live, err)
	}
}

func TestRetireStagingChunksAfterFinalizeKeepsWorkspaceCopy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	faults := &finalizeDuringGCJS{JetStream: js}
	core, node, tenant := retryWorkspaceJS(ctx, t, faults)
	staged, err := node.Put(ctx, tenant, "th1", "outputs/stale-gc", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Split(staged.Staged.Staging, "/")[2]
	faults.finalize = func() error {
		return core.FinalizeStaged(ctx, tenant, "th1", "claim1", staged.Staged)
	}
	stream, err := js.Stream(ctx, "OBJ_stage-"+tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	purged, err := natsx.RetireStagingChunks(ctx, faults, "stage-"+tenant.String(), id, func() error {
		return stream.Purge(ctx, jetstream.WithPurgeSubject("$O.stage-"+tenant.String()+".C."+id))
	})
	if err != nil {
		t.Fatal(err)
	}
	if !purged || !faults.fired.Load() {
		t.Fatalf("post-finalize staging retirement purged=%v hook=%v, want retired staging", purged, faults.fired.Load())
	}
	readRetryPayload(ctx, t, core, tenant, "outputs/stale-gc")
}

func TestUnscopedStagingUsageRefusesOversizeRecords(t *testing.T) {
	t.Run("aggregate bytes", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, js := testenv.NATS(t)
		limits := natsx.StagingLimits{MaxBytes: 16, MaxObjects: 64}
		if _, _, err := natsx.RegisterStagingOrphan(ctx, js, "stage-tenant", "0000000000000000000001", 16, limits); err != nil {
			t.Fatal(err)
		}
		if _, _, err := natsx.RegisterStagingOrphan(ctx, js, "stage-tenant", "0000000000000000000002", 1, limits); !errors.Is(err, natsx.ErrStagingQuota) {
			t.Fatalf("unscoped bytes exceeded the bound: %v", err)
		}
	})
	t.Run("entries", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, js := testenv.NATS(t)
		limits := natsx.StagingLimits{MaxBytes: 1 << 20, MaxObjects: 100}
		for i := range 65 {
			id := fmt.Sprintf("%022d", i+1)
			_, _, err := natsx.RegisterStagingOrphan(ctx, js, "stage-tenant", id, 1, limits)
			if i == 64 {
				if !errors.Is(err, natsx.ErrStagingQuota) {
					t.Fatalf("65th unscoped entry = %v, want ErrStagingQuota", err)
				}
			} else if err != nil {
				t.Fatalf("entry %d: %v", i+1, err)
			}
		}
	})
	t.Run("encoded JSON", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, js := testenv.NATS(t)
		limits := natsx.StagingLimits{MaxBytes: 1 << 20, MaxObjects: 64}
		if _, _, err := natsx.RegisterStagingOrphan(ctx, js, "stage-tenant", "0000000000000000000001", 1, limits); err != nil {
			t.Fatal(err)
		}
		kv, err := js.KeyValue(ctx, natsx.KVWorkspaceStaging)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := kv.Keys(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range keys {
			if strings.HasPrefix(key, "usage.") {
				if _, err := kv.Put(ctx, key, make([]byte, 128<<10)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, _, err := natsx.RegisterStagingOrphan(ctx, js, "stage-tenant", "0000000000000000000002", 1, limits); !errors.Is(err, natsx.ErrStagingQuota) {
			t.Fatalf("oversize usage JSON = %v, want ErrStagingQuota", err)
		}
	})
}

func TestFullStagingBucketDoesNotBlockWorkspace(t *testing.T) {
	t.Setenv("STAGING_BUCKET_MAX_BYTES", "4096")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	core, node, tenant := retryWorkspace(ctx, t, &stagingFaultJS{JetStream: js})
	if _, err := core.Put(ctx, tenant, "th1", "outputs/existing", strings.NewReader("before")); err != nil {
		t.Fatal(err)
	}
	staged, err := node.Put(ctx, tenant, "th1", "outputs/staged", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := js.Publish(ctx, "$O.stage-"+tenant.String()+".C.filler", make([]byte, 3000)); err != nil {
		t.Fatal(err)
	}
	if _, err := node.Put(ctx, tenant, "th1", "outputs/blocked", strings.NewReader(string(make([]byte, 5000)))); err == nil {
		t.Fatal("new upload succeeded despite the full staging bucket")
	}
	if err := core.FinalizeStaged(ctx, tenant, "th1", "claim1", staged.Staged); err != nil {
		t.Fatalf("full staging bucket blocked finalization of an already-staged set: %v", err)
	}
	if _, err := core.Put(ctx, tenant, "th1", "outputs/metadata", strings.NewReader("runtime")); err != nil {
		t.Fatalf("full staging bucket blocked workspace metadata writes: %v", err)
	}
	rc, err := core.Get(ctx, tenant, "th1", "outputs/existing")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	if closeErr := rc.Close(); err == nil {
		err = closeErr
	}
	if err != nil || string(got) != "before" {
		t.Fatalf("workspace read during full staging = %q, %v", got, err)
	}
}

func TestWorkspaceBucketHasConfiguredByteCeiling(t *testing.T) {
	t.Setenv("WORKSPACE_MAX_BYTES", "4096")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	core, _, tenant := retryWorkspace(ctx, t, &stagingFaultJS{JetStream: js})
	if core == nil {
		t.Fatal("missing core store")
	}
	stream, err := js.Stream(ctx, "OBJ_ws-"+tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Config.MaxBytes != 4096 {
		t.Fatalf("workspace MaxBytes = %d, want 4096", info.Config.MaxBytes)
	}
}
