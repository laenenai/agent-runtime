package natsx

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// setStagingClock fakes the staging registry's clock at now. The durable
// release intents' settle window is measured against it, so tests age an
// intent by advancing the clock instead of sleeping.
func setStagingClock(t *testing.T, now time.Time) {
	t.Helper()
	old := stagingNow
	stagingNow = func() time.Time { return now }
	t.Cleanup(func() { stagingNow = old })
}

// refuseDeleteJS simulates a process dying between a delete's durable release
// intent and the delete itself: the wrapped ws store refuses the one named
// object, so the destructive step never happens and the caller's retry has to
// re-record the intent.
type refuseDeleteJS struct {
	jetstream.JetStream
	refuse string
}

type refuseDeleteStore struct {
	jetstream.ObjectStore
	owner *refuseDeleteJS
}

func (j *refuseDeleteJS) CreateOrUpdateObjectStore(ctx context.Context, cfg jetstream.ObjectStoreConfig) (jetstream.ObjectStore, error) {
	store, err := j.JetStream.CreateOrUpdateObjectStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(cfg.Bucket, "ws-") {
		return &refuseDeleteStore{ObjectStore: store, owner: j}, nil
	}
	return store, nil
}

func (s *refuseDeleteStore) Delete(ctx context.Context, name string) error {
	if name == s.owner.refuse {
		return errors.New("injected pre-delete failure")
	}
	return s.ObjectStore.Delete(ctx, name)
}

// wsPurgeFailJS refuses the first failCount purges on the tenant's workspace
// stream, so an overwrite finalize dies between its durable release intent and
// the retired chunk purge.
type wsPurgeFailJS struct {
	jetstream.JetStream
	failCount int
}

type wsPurgeFailStream struct {
	jetstream.Stream
	owner *wsPurgeFailJS
}

func (j *wsPurgeFailJS) Stream(ctx context.Context, name string) (jetstream.Stream, error) {
	stream, err := j.JetStream.Stream(ctx, name)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(name, "OBJ_ws-") {
		return stream, nil
	}
	return &wsPurgeFailStream{Stream: stream, owner: j}, nil
}

func (s *wsPurgeFailStream) Purge(ctx context.Context, opts ...jetstream.StreamPurgeOpt) error {
	if s.owner.failCount > 0 {
		s.owner.failCount--
		return errors.New("injected retired chunk purge failure")
	}
	return s.Stream.Purge(ctx, opts...)
}

// partialPurgeJS lets one workspace stream purge complete while a racing writer
// immediately republishes to the same chunk subject, so the subject still
// holds messages after the purge.
type partialPurgeJS struct {
	jetstream.JetStream
	subject   string
	republish bool
}

type partialPurgeStream struct {
	jetstream.Stream
	owner *partialPurgeJS
}

func (j *partialPurgeJS) Stream(ctx context.Context, name string) (jetstream.Stream, error) {
	stream, err := j.JetStream.Stream(ctx, name)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(name, "OBJ_ws-") {
		return stream, nil
	}
	return &partialPurgeStream{Stream: stream, owner: j}, nil
}

func (s *partialPurgeStream) Purge(ctx context.Context, opts ...jetstream.StreamPurgeOpt) error {
	err := s.Stream.Purge(ctx, opts...)
	if err == nil && s.owner.republish {
		s.owner.republish = false
		if _, err := s.owner.Publish(ctx, s.owner.subject, []byte("racing chunk")); err != nil {
			return err
		}
	}
	return err
}

// replayRuleIntent prepares the armed release intent the replay-rule tests
// replay: one finalized claim object whose delete was refused before the
// destructive step, so the intent is durably on record while the object, its
// meta and its chunk set are intact. It returns the stores plus the ws body
// NUID and the staged source's session and ID.
func replayRuleIntent(ctx context.Context, t *testing.T, tenant string, faults jetstream.JetStream) (
	core, node *SealedStore, key tenancy.Key, nuid, session, stagedID string,
) {
	t.Helper()
	core, node, key = intentTestStores(ctx, t, faults, tenant)
	first, err := node.Put(ctx, key, "th1", "outputs/first", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim1", first.Staged); err != nil {
		t.Fatal(err)
	}
	info, err := core.store.GetInfo(ctx, "outputs/first")
	if err != nil {
		t.Fatal(err)
	}
	return core, node, key, info.NUID, stagingSessionForObject(first.Staged.Staging), strings.Split(first.Staged.Staging, "/")[2]
}

func assertReplayRuleReserved(ctx context.Context, t *testing.T, js jetstream.JetStream, bucket, session, stagedID string, want bool) {
	t.Helper()
	reserved, err := stagingIDReserved(ctx, js, bucket, session, stagedID)
	if err != nil || reserved != want {
		t.Fatalf("staged usage for the claim = reserved %v, %v; want %v", reserved, err, want)
	}
}

func assertReplayRuleChunks(ctx context.Context, t *testing.T, js jetstream.JetStream, bucket, nuid string, wantGone bool) {
	t.Helper()
	stream, err := js.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		t.Fatal(err)
	}
	_, err = stream.GetLastMsgForSubject(ctx, "$O."+bucket+".C."+nuid)
	gone := errors.Is(err, jetstream.ErrMsgNotFound)
	if err != nil && !gone {
		t.Fatalf("inspect chunks: %v", err)
	}
	if gone != wantGone {
		t.Fatalf("chunks gone for %s = %v; want %v", nuid, gone, wantGone)
	}
}

// TestStagingReplaySkipsIntentInsideSettleWindow pins the replay rule's first
// clause: a sweep that runs between prepare and destroy — an intent younger
// than the settle window — must do nothing at all, because the operation that
// recorded the intent may still complete it.
func TestStagingReplaySkipsIntentInsideSettleWindow(t *testing.T) {
	js := stagingBacklogNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := EnsureStreams(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	setStagingClock(t, start)
	faults := &refuseDeleteJS{JetStream: js, refuse: "outputs/first"}
	core, _, key, nuid, session, stagedID := replayRuleIntent(ctx, t, "replay-young", faults)
	bucket := "stage-" + key.String()
	if err := core.Delete(ctx, key, "th1", "outputs/first"); err == nil {
		t.Fatal("the injected pre-delete failure was not reported")
	}
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != 1 {
		t.Fatalf("pending release keys after the refused delete = %d, want 1", got)
	}

	// The sweep runs while the intent is still inside the settle window: it
	// must skip the intent whole — not release, not clear, not purge.
	if count, err := RetryStagingReleases(ctx, js, bucket); err != nil || count != 0 {
		t.Fatalf("young-intent replay = %d, %v; want 0, no error", count, err)
	}
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != 1 {
		t.Fatalf("the young replay touched the intent: %d pending keys, want 1", got)
	}
	assertReplayRuleReserved(ctx, t, js, bucket, session, stagedID, true)
	if _, err := core.store.GetInfo(ctx, "outputs/first"); err != nil {
		t.Fatalf("the young replay removed the intact object: %v", err)
	}
	assertReplayRuleChunks(ctx, t, js, "ws-"+key.String(), nuid, false)
}

// TestStagingReplayAbortsIntactDestruction pins the replay rule's abort
// clause: once the settle window has passed, an intent whose destruction never
// happened — the object's current meta still exists, is not deleted, and still
// names that NUID — is cleared without releasing: the quota is still
// legitimately held by the live object, and the caller's retry re-records the
// intent when it finally deletes.
func TestStagingReplayAbortsIntactDestruction(t *testing.T) {
	js := stagingBacklogNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := EnsureStreams(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	setStagingClock(t, start)
	faults := &refuseDeleteJS{JetStream: js, refuse: "outputs/first"}
	core, node, key, nuid, session, stagedID := replayRuleIntent(ctx, t, "replay-abort", faults)
	bucket := "stage-" + key.String()
	if err := core.Delete(ctx, key, "th1", "outputs/first"); err == nil {
		t.Fatal("the injected pre-delete failure was not reported")
	}

	// Past the settle window the operation is dead and the object is intact:
	// the replay aborts — clear the intent without releasing the quota.
	setStagingClock(t, start.Add(2*stagedCleanupTimeout+time.Second))
	if count, err := RetryStagingReleases(ctx, js, bucket); err != nil || count != 0 {
		t.Fatalf("aborted replay = %d, %v; want 0 counted purges", count, err)
	}
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("the aborted intent was not cleared: %d pending keys", got)
	}
	assertReplayRuleReserved(ctx, t, js, bucket, session, stagedID, true)
	if _, err := core.store.GetInfo(ctx, "outputs/first"); err != nil {
		t.Fatalf("the aborted replay removed the intact object: %v", err)
	}
	assertReplayRuleChunks(ctx, t, js, "ws-"+key.String(), nuid, false)

	// The caller's retry still works: it re-records the intent, deletes, and
	// releases, so the claim can stage again.
	faults.refuse = ""
	if err := core.Delete(ctx, key, "th1", "outputs/first"); err != nil {
		t.Fatalf("delete retry after the abort: %v", err)
	}
	assertReplayRuleReserved(ctx, t, js, bucket, session, stagedID, false)
	second, err := node.Put(ctx, key, "th1", "outputs/second", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim1", second.Staged); err != nil {
		t.Fatalf("the aborted intent leaked claim quota: %v", err)
	}
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the completed retry = %d, want 0", got)
	}
}

// TestStagingReplayRollsForwardTombstoneWithoutChunkPurge pins the replay
// rule's roll-forward on a delete that destroyed the object's meta but died
// before its chunk purge: past the settle window the replay purges the named
// chunk subject itself, confirms it is empty, and only then releases the
// quota — exactly once.
func TestStagingReplayRollsForwardTombstoneWithoutChunkPurge(t *testing.T) {
	js := stagingBacklogNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := EnsureStreams(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	setStagingClock(t, start)
	faults := &refuseDeleteJS{JetStream: js, refuse: "outputs/first"}
	core, _, key, nuid, session, stagedID := replayRuleIntent(ctx, t, "replay-roll", faults)
	bucket := "stage-" + key.String()
	wsBucket := "ws-" + key.String()
	if err := core.Delete(ctx, key, "th1", "outputs/first"); err == nil {
		t.Fatal("the injected pre-delete failure was not reported")
	}
	// Destroy the meta and die before the chunk purge: the tombstone keeps
	// the NUID while the body chunks stay behind.
	tombstoneWorkspaceObject(ctx, t, js, wsBucket, "outputs/first")
	assertReplayRuleChunks(ctx, t, js, wsBucket, nuid, false)

	// Past the settle window the replay rolls forward: it purges the tombstoned
	// object's chunks, confirms the subject is empty, releases the quota once
	// and clears the intent.
	setStagingClock(t, start.Add(2*stagedCleanupTimeout+time.Second))
	if count, err := RetryStagingReleases(ctx, js, bucket); err != nil || count != 1 {
		t.Fatalf("tombstone replay = %d, %v; want the one chunk purge performed", count, err)
	}
	assertReplayRuleChunks(ctx, t, js, wsBucket, nuid, true)
	assertReplayRuleReserved(ctx, t, js, bucket, session, stagedID, false)
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the roll forward = %d, want 0", got)
	}
	if count, err := RetryStagingReleases(ctx, js, bucket); err != nil || count != 0 {
		t.Fatalf("replayed roll forward = %d, %v; want idempotent no-op", count, err)
	}
	assertReplayRuleReserved(ctx, t, js, bucket, session, stagedID, false)
}

// TestStagingReplayHoldsReleaseWhileSubjectHoldsMessages pins the invariant
// the release gates on: a replay never releases quota while a named chunk
// subject still holds messages, even after its own purge completed — a racing
// writer may have refilled the subject — and the intent stays for a later pass.
func TestStagingReplayHoldsReleaseWhileSubjectHoldsMessages(t *testing.T) {
	js := stagingBacklogNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := EnsureStreams(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	setStagingClock(t, start)
	faults := &refuseDeleteJS{JetStream: js, refuse: "outputs/first"}
	core, _, key, nuid, session, stagedID := replayRuleIntent(ctx, t, "replay-hold", faults)
	bucket := "stage-" + key.String()
	wsBucket := "ws-" + key.String()
	if err := core.Delete(ctx, key, "th1", "outputs/first"); err == nil {
		t.Fatal("the injected pre-delete failure was not reported")
	}
	tombstoneWorkspaceObject(ctx, t, js, wsBucket, "outputs/first")
	racing := &partialPurgeJS{JetStream: js, subject: "$O." + wsBucket + ".C." + nuid, republish: true}

	// The replay purges, but a racing writer refills the subject: the quota
	// must not be released and the intent must stay for a later pass.
	setStagingClock(t, start.Add(2*stagedCleanupTimeout+time.Second))
	if count, err := RetryStagingReleases(ctx, racing, bucket); err != nil || count != 1 {
		t.Fatalf("racing-writer replay = %d, %v; want the purge performed and reported", count, err)
	}
	assertReplayRuleChunks(ctx, t, js, wsBucket, nuid, false)
	assertReplayRuleReserved(ctx, t, js, bucket, session, stagedID, true)
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != 1 {
		t.Fatalf("pending release keys after the racing writer = %d, want the retained intent", got)
	}

	// A clean later pass completes the roll forward: the chunks are gone and
	// the quota is released exactly once.
	if count, err := RetryStagingReleases(ctx, js, bucket); err != nil || count != 1 {
		t.Fatalf("clean replay = %d, %v; want the republished chunks purged", count, err)
	}
	assertReplayRuleChunks(ctx, t, js, wsBucket, nuid, true)
	assertReplayRuleReserved(ctx, t, js, bucket, session, stagedID, false)
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the clean replay = %d, want 0", got)
	}
	if count, err := RetryStagingReleases(ctx, js, bucket); err != nil || count != 0 {
		t.Fatalf("replayed clean sweep = %d, %v; want idempotent no-op", count, err)
	}
}

// TestStagingReplayPurgesRetiredChunksBehindReplacedMarker pins the retired
// overwrite fix: the overwrite's intent names the actual retired ws NUID chunk
// subject, so a crash before the purge followed by a second overwrite that
// replaces the retired-NUID marker can no longer strand the first retired
// chunks — the replay still purges them and releases the replaced claim.
func TestStagingReplayPurgesRetiredChunksBehindReplacedMarker(t *testing.T) {
	js := stagingBacklogNATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := EnsureStreams(ctx, js, 1); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	setStagingClock(t, start)
	purgeFaults := &wsPurgeFailJS{JetStream: js, failCount: 2}
	core, node, key := intentTestStores(ctx, t, purgeFaults, "replay-retired")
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
	bucket := "stage-" + key.String()
	wsBucket := "ws-" + key.String()
	first, err := node.Put(ctx, key, "th1", "outputs/shared", strings.NewReader("first-payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim1", first.Staged); err != nil {
		t.Fatal(err)
	}
	retired, err := core.store.GetInfo(ctx, "outputs/shared")
	if err != nil {
		t.Fatal(err)
	}
	session := stagingSessionForObject(first.Staged.Staging)
	stagedID := strings.Split(first.Staged.Staging, "/")[2]
	// The overwritten body is a crash-window tombstone: its chunk purge is the
	// destructive step the finalize performs — the store's own overwrite path
	// leaves a tombstoned body's chunks alone.
	tombstoneWorkspaceObject(ctx, t, js, wsBucket, "outputs/shared")
	assertReplayRuleChunks(ctx, t, js, wsBucket, retired.NUID, false)

	// The overwriting finalize dies between its durable release intent and the
	// retired chunk purge: the replacement is published, the intent is on
	// record, and the retired chunks are still behind the intact marker.
	second, err := node2.Put(ctx, key, "th1", "outputs/shared", strings.NewReader("second-payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim2", second.Staged); err == nil {
		t.Fatal("the crashed overwrite was not reported")
	}
	assertReplayRuleChunks(ctx, t, js, wsBucket, retired.NUID, false)
	assertReplayRuleReserved(ctx, t, js, bucket, session, stagedID, true)
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != 1 {
		t.Fatalf("pending release keys after the crashed overwrite = %d, want 1", got)
	}

	// A second overwrite replaces the retired-NUID marker, so no metadata
	// names the first retired chunk set anymore.
	third, err := node2.Put(ctx, key, "th1", "outputs/shared", strings.NewReader("third-payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := core.FinalizeStaged(ctx, key, "th1", "claim2", third.Staged); err != nil {
		t.Fatalf("the replacing overwrite: %v", err)
	}

	// The replay still purges the first retired chunks behind the replaced
	// marker and releases the replaced claim's quota.
	setStagingClock(t, start.Add(2*stagedCleanupTimeout+time.Second))
	if count, err := RetryStagingReleases(ctx, js, bucket); err != nil || count != 1 {
		t.Fatalf("replaced-marker replay = %d, %v; want the stranded retired chunks purged", count, err)
	}
	assertReplayRuleChunks(ctx, t, js, wsBucket, retired.NUID, true)
	assertReplayRuleReserved(ctx, t, js, bucket, session, stagedID, false)
	if got := countPendingStagingReleaseKeys(ctx, t, js); got != 0 {
		t.Fatalf("pending release keys after the replaced-marker replay = %d, want 0", got)
	}
}
