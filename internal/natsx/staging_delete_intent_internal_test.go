package natsx

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// intentTestStores builds one core store and its claim1 node on a private
// server, for tests that pin a destructive step's durable release intent.
func intentTestStores(ctx context.Context, t *testing.T, js jetstream.JetStream, tenant string) (core, node *SealedStore, key tenancy.Key) {
	t.Helper()
	key = tenancy.KeyFor("https://issuer.test", tenant)
	var err error
	core, err = WorkspaceBucket(ctx, js, key, refuseTestKeys(ctx, t))
	if err != nil {
		t.Fatal(err)
	}
	dek, wrapped, err := core.ThreadKey(ctx, "th1")
	if err != nil {
		t.Fatal(err)
	}
	base, err := WorkspaceBucket(ctx, js, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err = base.WithSessionKey("th1", "claim1", dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	return core, node, key
}

// TestDeleteRecordsStagedSourceIntentBeforeDelete pins the staged-source
// delete's write order: the ws object's delete may run only after the durable
// release intent for its staged source exists. A full backlog must refuse the
// delete before anything is destroyed — transiently, with the object and its
// claim's reservation intact — and the drained retry must delete, release and
// keep the already-deleted retry path working.
func TestDeleteRecordsStagedSourceIntentBeforeDelete(t *testing.T) {
	t.Setenv("STAGING_MAX_BYTES", "1048576")
	t.Setenv("STAGING_MAX_OBJECTS", "1")
	oldBound := maxPendingStagingReleases
	maxPendingStagingReleases = 2
	t.Cleanup(func() { maxPendingStagingReleases = oldBound })
	js := stagingBacklogNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := EnsureStreams(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	core, node, key := intentTestStores(ctx, t, js, "delete-source")
	bucket := "stage-" + key.String()
	first, err := node.Put(ctx, key, "th1", "outputs/first", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim1", first.Staged); err != nil {
		t.Fatal(err)
	}
	id := strings.Split(first.Staged.Staging, "/")[2]
	session := stagingSessionForObject(first.Staged.Staging)
	fill := []string{"0123456789ABCDEFGHJKM1", "0123456789ABCDEFGHJKM2"}
	for _, filler := range fill {
		if err := PrepareStagingRelease(ctx, js, bucket, "unscoped", filler); err != nil {
			t.Fatal(err)
		}
	}

	// The full backlog refuses the delete before anything is destroyed: the
	// object, its claim's reservation and the backlog all stay untouched.
	err = core.Delete(ctx, key, "th1", "outputs/first")
	if !errors.Is(err, ErrStagingReleaseBacklog) {
		t.Fatalf("delete against a full backlog = %v, want ErrStagingReleaseBacklog", err)
	}
	info, infoErr := core.store.GetInfo(ctx, "outputs/first")
	if infoErr != nil || info == nil || info.Deleted {
		t.Fatalf("the unrecorded delete already destroyed the object: %v", infoErr)
	}
	reserved, err := stagingIDReserved(ctx, js, bucket, session, id)
	if err != nil || !reserved {
		t.Fatalf("staged usage after the refused delete = reserved %v, %v; want kept", reserved, err)
	}
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != len(fill) {
		t.Fatalf("pending release keys after the refused delete = %d, want the %d backlog fillers", got, len(fill))
	}

	// Once the backlog drains, the retry deletes and releases together.
	if err := releaseStagingClaimObject(ctx, js, bucket, "unscoped", fill[1]); err != nil {
		t.Fatal(err)
	}
	if err := core.Delete(ctx, key, "th1", "outputs/first"); err != nil {
		t.Fatalf("delete after the backlog drained: %v", err)
	}
	if err := core.Delete(ctx, key, "th1", "outputs/first"); err != nil {
		t.Fatalf("already-deleted delete retry: %v", err)
	}
	second, err := node.Put(ctx, key, "th1", "outputs/second", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim1", second.Staged); err != nil {
		t.Fatalf("the refused delete leaked claim quota: %v", err)
	}
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != 1 {
		t.Fatalf("pending release keys after the completed delete = %d, want the 1 remaining filler", got)
	}
}

// TestOverwriteFinalizeRecordsRetiredIntentBeforePurge pins the overwrite
// path's write order: the retired body's chunk purge may run only after the
// durable release intent for the replaced claim exists — the marker that
// carries it can itself be dropped by the next overwrite. The overwritten
// body is a crash-window tombstone, so both its chunks and its claim's
// reservation are still at stake. A full backlog must refuse the finalize
// before anything is purged, transiently, and the drained retry must purge,
// release the replaced claim and leave it able to stage again.
func TestOverwriteFinalizeRecordsRetiredIntentBeforePurge(t *testing.T) {
	t.Setenv("STAGING_MAX_BYTES", "1048576")
	t.Setenv("STAGING_MAX_OBJECTS", "1")
	oldBound := maxPendingStagingReleases
	maxPendingStagingReleases = 2
	t.Cleanup(func() { maxPendingStagingReleases = oldBound })
	js := stagingBacklogNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := EnsureStreams(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	core, node, key := intentTestStores(ctx, t, js, "overwrite-intent")
	dek, wrapped, err := core.ThreadKey(ctx, "th1")
	if err != nil {
		t.Fatal(err)
	}
	base, err := WorkspaceBucket(ctx, js, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	node2, err := base.WithSessionKey("th1", "claim2", dek, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	first, err := node.Put(ctx, key, "th1", "outputs/shared", strings.NewReader("first-payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim1", first.Staged); err != nil {
		t.Fatal(err)
	}
	bucket := "stage-" + key.String()
	wsBucket := "ws-" + key.String()
	wsStream, err := js.Stream(ctx, "OBJ_"+wsBucket)
	if err != nil {
		t.Fatal(err)
	}
	// A crash-window tombstone: the metadata is deleted, but neither the
	// chunks nor the claim's reservation were released with it.
	tombstoneWorkspaceObject(ctx, t, js, wsBucket, "outputs/shared")
	deleted, err := core.store.GetInfo(ctx, "outputs/shared", jetstream.GetObjectInfoShowDeleted())
	if err != nil || !deleted.Deleted {
		t.Fatalf("the crash-window tombstone was not published: %v", err)
	}
	sourceID := strings.Split(first.Staged.Staging, "/")[2]
	session := stagingSessionForObject(first.Staged.Staging)
	fill := []string{"0123456789ABCDEFGHJKM1", "0123456789ABCDEFGHJKM2"}
	for _, filler := range fill {
		if err := PrepareStagingRelease(ctx, js, bucket, "unscoped", filler); err != nil {
			t.Fatal(err)
		}
	}

	// The full backlog refuses the overwrite before anything is purged: the
	// tombstoned body's chunks, the replaced claim's reservation and the
	// backlog all stay untouched, and the published copy stays readable.
	second, err := node2.Put(ctx, key, "th1", "outputs/shared", strings.NewReader("second-payload"))
	if err != nil {
		t.Fatal(err)
	}
	err = core.FinalizeStaged(ctx, key, "th1", "claim2", second.Staged)
	if !errors.Is(err, ErrStagingReleaseBacklog) {
		t.Fatalf("overwriting finalize against a full backlog = %v, want ErrStagingReleaseBacklog", err)
	}
	if _, err := wsStream.GetLastMsgForSubject(ctx, "$O."+wsBucket+".C."+deleted.NUID); err != nil {
		t.Fatalf("the unrecorded overwrite already purged the retired chunks: %v", err)
	}
	rc, readErr := core.Get(ctx, key, "th1", "outputs/shared")
	if readErr != nil {
		t.Fatalf("the refused overwrite destroyed the published object: %v", readErr)
	}
	if cerr := rc.Close(); cerr != nil {
		t.Fatalf("the refused overwrite left an unreadable object: %v", cerr)
	}
	reserved, err := stagingIDReserved(ctx, js, bucket, session, sourceID)
	if err != nil || !reserved {
		t.Fatalf("replaced claim usage after the refused overwrite = %v, %v; want kept", reserved, err)
	}
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != len(fill) {
		t.Fatalf("pending release keys after the refused overwrite = %d, want the %d backlog fillers", got, len(fill))
	}

	// Once the backlog drains, the retry completes the overwrite: the
	// tombstoned body's chunks are purged and the replaced claim can stage
	// again.
	if err := releaseStagingClaimObject(ctx, js, bucket, "unscoped", fill[1]); err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim2", second.Staged); err != nil {
		t.Fatalf("overwriting finalize after the backlog drained: %v", err)
	}
	if _, err := wsStream.GetLastMsgForSubject(ctx, "$O."+wsBucket+".C."+deleted.NUID); !errors.Is(err, jetstream.ErrMsgNotFound) {
		t.Fatalf("the completed overwrite left retired chunks: %v", err)
	}
	reserved, err = stagingIDReserved(ctx, js, bucket, session, sourceID)
	if err != nil || reserved {
		t.Fatalf("replaced claim usage after the completed overwrite = %v, %v; want released", reserved, err)
	}
	third, err := node.Put(ctx, key, "th1", "outputs/third", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim1", third.Staged); err != nil {
		t.Fatalf("the refused overwrite leaked the replaced claim's quota: %v", err)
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

// TestDeleteRecordsLinkedBodyIntentBeforeDelete pins the same order for a
// legacy linked body: its delete may run only after the durable release
// intent for the body exists, so a full backlog refuses the whole delete with
// both objects intact and the drained retry removes them together.
func TestDeleteRecordsLinkedBodyIntentBeforeDelete(t *testing.T) {
	oldBound := maxPendingStagingReleases
	maxPendingStagingReleases = 2
	t.Cleanup(func() { maxPendingStagingReleases = oldBound })
	js := stagingBacklogNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := EnsureStreams(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	core, _, key := intentTestStores(ctx, t, js, "delete-body")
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
	fill := []string{"0123456789ABCDEFGHJKM1", "0123456789ABCDEFGHJKM2"}
	for _, filler := range fill {
		if err := PrepareStagingRelease(ctx, js, bucket, "unscoped", filler); err != nil {
			t.Fatal(err)
		}
	}

	// The full backlog refuses the delete with the link and its body intact.
	err = core.Delete(ctx, key, "th1", "outputs/legacy")
	if !errors.Is(err, ErrStagingReleaseBacklog) {
		t.Fatalf("linked delete against a full backlog = %v, want ErrStagingReleaseBacklog", err)
	}
	if _, err := ws.GetInfo(ctx, "outputs/legacy"); err != nil {
		t.Fatalf("the unrecorded delete already destroyed the link: %v", err)
	}
	if _, err := ws.GetInfo(ctx, "body1"); err != nil {
		t.Fatalf("the unrecorded delete already destroyed the body: %v", err)
	}
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != len(fill) {
		t.Fatalf("pending release keys after the refused delete = %d, want the %d backlog fillers", got, len(fill))
	}

	// The drained retry removes the link and its body together.
	if err := releaseStagingClaimObject(ctx, js, bucket, "unscoped", fill[1]); err != nil {
		t.Fatal(err)
	}
	if err := core.Delete(ctx, key, "th1", "outputs/legacy"); err != nil {
		t.Fatalf("linked delete after the backlog drained: %v", err)
	}
	if _, err := ws.GetInfo(ctx, "outputs/legacy"); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("the completed delete left the link behind: %v", err)
	}
	if _, err := ws.GetInfo(ctx, "body1"); !errors.Is(err, jetstream.ErrObjectNotFound) {
		t.Fatalf("the completed delete left the body behind: %v", err)
	}
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != 1 {
		t.Fatalf("pending release keys after the completed delete = %d, want the 1 remaining filler", got)
	}
}
