package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// Backstop sweep defaults (R3 Task 16g, item 6).
const (
	// BackstopSweepInterval is how often the leader sweeps.
	BackstopSweepInterval = time.Hour
	// BackstopSweepMaxDeletes bounds the archives one pass deletes.
	BackstopSweepMaxDeletes = 500
	// BackstopSweepMaxBuckets bounds the tenant workspaces one pass lists.
	BackstopSweepMaxBuckets = 2000
	// BackstopSweepMaxObjectsPerBucket bounds one bucket's object batch. The
	// JetStream version in use has no prefix-filtered object List operation.
	BackstopSweepMaxObjectsPerBucket = 10000
	// BackstopSweepBudget bounds one pass's wall time.
	BackstopSweepBudget            = time.Minute
	backstopFetchMaxWait           = 250 * time.Millisecond
	backstopConsumerCleanupTimeout = 2 * time.Second
	// backstopRestoreWindow is how long after it was written a backstop
	// archive may still be restored: the thread's coordination state lives
	// 24 h idle (agent threadStateTTL), which is also the default workspace
	// retention (natsx.DefaultWorkspaceTTL).
	backstopRestoreWindow = 24 * time.Hour
)

// BackstopMaxAge is the age past which a backstop archive is deleted:
// the sandbox maximum lifetime plus one day.
//
// Why this number: sandboxd's backstop writes threads/<t>/backstop/<claim>.tar.gz
// when a sandbox outlives its idle or maximum lifetime and the session did not
// archive it. The session restores the archive on the thread's next Ensure,
// and deletes it then (dropBackstopArchive); an archive of an earlier claim (an
// orphaned sandbox) is never restored at all. A thread idle for a day loses
// its coordination state (threadStateTTL, 24 h) and, with the default
// retention, its workspace too, so an archive a day old is past any turn that
// would still restore it. The maximum lifetime is added as margin: a turn that
// began just inside that day can run a sandbox for up to its full lifetime
// before the next Ensure. With a WORKSPACE_TTL longer than this age, a thread
// resumed after more than this age restores from its workspace archive
// instead of a newer backstop.
func BackstopMaxAge() time.Duration {
	_, maximum := Lifecycle()
	return maximum + backstopRestoreWindow
}

// BackstopSweeper deletes backstop archives older than MaxAge from every
// tenant's workspace bucket. It runs on one runtime replica at a time: the
// holder of the ops lease (Leader), like the ops scanner's record reads; a
// pass on a replica that is not the leader does nothing. Each pass is bounded
// by MaxDeletes, MaxBuckets and Budget; what it does not reach waits for the
// next pass. It logs fixed messages and counts only, never a thread, claim or
// tenant.
type BackstopSweeper struct {
	JS jetstream.JetStream
	// Leader reports whether this replica holds the ops lease. Nil never
	// sweeps (fail closed: two replicas sweeping is harmless, but a sweeper
	// with no lease wiring is a mistake).
	Leader func() bool
	// MaxAge is the archive age past which it is deleted; zero is
	// BackstopMaxAge().
	MaxAge time.Duration
	// MaxDeletes, MaxBuckets, MaxObjectsPerBucket, Budget and Interval bound
	// and pace the passes; zero is the package default.
	MaxDeletes          int
	MaxBuckets          int
	MaxObjectsPerBucket int
	Budget              time.Duration
	Interval            time.Duration
	// StagingMaxBytes and StagingMaxObjects bound per-claim finalize usage.
	// StagingGracePeriod delays collection after claim or node liveness ends.
	// Zero values use STAGING_* environment configuration and package defaults.
	StagingMaxBytes    uint64
	StagingMaxObjects  int
	StagingGracePeriod time.Duration
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// Errors counts failed per-bucket operations. Its zero value discards them.
	Errors telemetry.BackstopSweepErrorsCounter
	// StagingCeilingSwept counts staging chunk sets this sweep retired because
	// their still-live claim passed the absolute lifetime ceiling. Its zero
	// value discards them.
	StagingCeilingSwept telemetry.StagingCeilingSweptCounter

	cursorMu            sync.Mutex
	bucketCursor        string
	objectCursor        map[string]uint64
	stagingCursor       map[string]uint64
	stagingPending      map[string]map[string]*stagingChunkUsage
	referenceReady      map[string]bool
	beforeStagingRetire func()
}

// IsBackstopArchive reports whether name is a backstop archive's object
// name, threads/<thread>/backstop/<claim>.tar.gz with valid ids.
func IsBackstopArchive(name string) bool {
	parts := strings.Split(name, "/")
	if len(parts) != 4 || parts[0] != "threads" || parts[2] != "backstop" || !strings.HasSuffix(parts[3], ".tar.gz") {
		return false
	}
	claim := strings.TrimSuffix(parts[3], ".tar.gz")
	return proto.BackstopArchiveKey(parts[1], claim) == name
}

// Sweep runs one pass and returns how many archives it deleted.
func (s *BackstopSweeper) Sweep(ctx context.Context) (int, error) {
	if s.JS == nil || s.Leader == nil || !s.Leader() {
		return 0, nil
	}
	s.cursorMu.Lock()
	defer s.cursorMu.Unlock()
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	maxAge := s.MaxAge
	if maxAge <= 0 {
		maxAge = BackstopMaxAge()
	}
	current := now()
	cutoff := current.Add(-maxAge)
	staging, err := natsx.StagingLimitsFromEnv()
	if err != nil {
		return 0, fmt.Errorf("session: staging sweep limits: %w", err)
	}
	if s.StagingMaxBytes > 0 {
		staging.MaxBytes = s.StagingMaxBytes
	}
	if s.StagingMaxObjects > 0 {
		staging.MaxObjects = s.StagingMaxObjects
	}
	if s.StagingGracePeriod > 0 {
		staging.GracePeriod = s.StagingGracePeriod
	}
	maxDeletes := orDefaultInt(s.MaxDeletes, BackstopSweepMaxDeletes)
	maxBuckets := orDefaultInt(s.MaxBuckets, BackstopSweepMaxBuckets)
	maxObjects := orDefaultInt(s.MaxObjectsPerBucket, BackstopSweepMaxObjectsPerBucket)
	budget := s.Budget
	if budget <= 0 {
		budget = BackstopSweepBudget
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	var buckets, stagingBuckets []string
	names := s.JS.ObjectStoreNames(ctx)
	for name := range names.Name() {
		switch {
		case natsx.IsWorkspaceBucket(name):
			buckets = append(buckets, name)
		case natsx.IsStagingBucket(name):
			stagingBuckets = append(stagingBuckets, name)
		}
	}
	if err := names.Error(); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return 0, fmt.Errorf("session: backstop sweep: list buckets: %w", err)
	}
	sort.Strings(buckets)
	sort.Strings(stagingBuckets)
	deleted := 0
	// Durable recovery has its own scheduling ahead of ordinary archive work.
	// Otherwise a full deletion budget could postpone it indefinitely.
	for _, group := range [][]string{buckets, stagingBuckets} {
		for attempted := 0; attempted < min(maxBuckets, len(group)); attempted++ {
			if ctx.Err() != nil {
				break
			}
			recovered, err := natsx.RetryStagingReleases(ctx, s.JS, group[attempted])
			deleted += recovered
			if err != nil {
				s.Errors.Add(ctx, telemetry.BackstopSweepDeleteObject)
			}
		}
	}
	if len(buckets) > 0 {
		start := 0
		if s.bucketCursor != "" {
			start = sort.SearchStrings(buckets, s.bucketCursor)
			if start == len(buckets) {
				start = 0
			}
		}
		for attempted := 0; attempted < min(maxBuckets, len(buckets)); {
			if deleted >= maxDeletes || ctx.Err() != nil {
				break
			}
			bucket := buckets[(start+attempted)%len(buckets)]
			// Record the current bucket until its batch was actually attempted.
			// Once that bounded attempt ends, visit the peer even when this
			// bucket has more work: its object cursor preserves that work.
			s.bucketCursor = bucket
			next := buckets[(start+attempted+1)%len(buckets)]
			store, err := s.JS.ObjectStore(ctx, bucket)
			if err != nil {
				s.Errors.Add(ctx, telemetry.BackstopSweepOpenBucket)
				attempted++
				s.bucketCursor = next
				continue
			}
			s.sweepBucket(ctx, bucket, store, cutoff, maxObjects, maxDeletes, &deleted)
			attempted++
			s.bucketCursor = next
		}
	}
	for attempted := 0; attempted < min(maxBuckets, len(stagingBuckets)); attempted++ {
		if deleted >= maxDeletes || ctx.Err() != nil {
			break
		}
		s.sweepStagingBucket(ctx, stagingBuckets[attempted], current, staging, maxObjects, maxDeletes, &deleted)
	}
	if deleted > 0 {
		slog.Info("sandbox: backstop sweep deleted orphaned archives", "count", deleted)
	}
	return deleted, nil
}

// sweepBucket reads at most maxObjects metadata messages from this bucket's
// saved stream position. Object names are base64-encoded into NATS subjects,
// so this store cannot filter the decoded threads/ prefix: the bounded
// per-bucket fallback resumes by sequence instead of re-listing every pass.
// After a full cycle it starts over so young backstops age into deletion.
// Unfinished work keeps its object cursor; the outer bucket cursor advances
// independently so one busy bucket cannot starve its peers. A false result
// suppresses the staging scan: an unhealthy metadata pass cannot prove that a
// chunk is unreferenced, even if the injected ObjectStore view disagrees.
func (s *BackstopSweeper) sweepBucket(ctx context.Context, bucket string, store jetstream.ObjectStore, cutoff time.Time, maxObjects, maxDeletes int, deleted *int) (healthy bool) {
	healthy = true
	stream, err := s.JS.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		s.Errors.Add(ctx, telemetry.BackstopSweepOpenBucket)
		return false
	}
	if s.objectCursor == nil {
		s.objectCursor = make(map[string]uint64)
	}
	start := s.objectCursor[bucket]
	config := jetstream.ConsumerConfig{
		DeliverPolicy: jetstream.DeliverAllPolicy, AckPolicy: jetstream.AckNonePolicy,
		FilterSubject: fmt.Sprintf("$O.%s.M.>", bucket), MaxAckPending: maxObjects,
		InactiveThreshold: 2 * backstopFetchMaxWait,
	}
	if start > 0 {
		config.DeliverPolicy = jetstream.DeliverByStartSequencePolicy
		config.OptStartSeq = start
	}
	consumer, err := stream.CreateConsumer(ctx, config)
	if err != nil {
		s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
		return false
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), backstopConsumerCleanupTimeout)
		defer cancel()
		_ = stream.DeleteConsumer(cctx, consumer.CachedInfo().Name)
	}()
	fetchCtx, stopFetch := context.WithTimeout(ctx, backstopFetchMaxWait)
	defer stopFetch()
	batch, err := consumer.Fetch(maxObjects, jetstream.FetchContext(fetchCtx))
	if err != nil {
		s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
		return false
	}
	received := 0
	retry := false
	stopping := false
	for msg := range batch.Messages() {
		received++
		if stopping {
			continue
		}
		if ctx.Err() != nil {
			retry, stopping = true, true
			stopFetch()
			continue
		}
		metadata, err := msg.Metadata()
		if err != nil {
			s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
			healthy = false
			stopping = true
			stopFetch()
			continue
		}
		var info jetstream.ObjectInfo
		if err := json.Unmarshal(msg.Data(), &info); err != nil {
			// A malformed metadata entry cannot be acted on. Count and skip it
			// instead of letting one poison record strand this bucket forever.
			s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
			healthy = false
			s.objectCursor[bucket] = metadata.Sequence.Stream + 1
			continue
		}
		info.ModTime = metadata.Timestamp
		if info.NUID != "" {
			if err := natsx.SetStagingReference(ctx, s.JS, bucket, info.NUID, metadata.Sequence.Stream, !info.Deleted); err != nil {
				s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
				healthy = false
				stopping = true
				stopFetch()
				continue
			}
		}
		// A tombstoned current link still names the immutable body whose
		// deletion may have failed on an earlier pass, so Deleted is not skipped.
		if !IsBackstopArchive(info.Name) || !info.ModTime.Before(cutoff) {
			s.objectCursor[bucket] = metadata.Sequence.Stream + 1
			continue
		}
		if *deleted >= maxDeletes {
			retry, stopping = true, true
			stopFetch()
			continue
		}
		s.objectCursor[bucket] = metadata.Sequence.Stream + 1
		linked := info.Opts != nil && info.Opts.Link != nil && info.Opts.Link.Name != "" && info.Opts.Link.Bucket == bucket
		if info.Deleted {
			nuid := info.NUID
			bodyName := info.Name
			if linked {
				body, err := store.GetInfo(ctx, info.Opts.Link.Name, jetstream.GetObjectInfoShowDeleted())
				if errors.Is(err, jetstream.ErrObjectNotFound) {
					continue
				}
				if err != nil {
					s.Errors.Add(ctx, telemetry.BackstopSweepDeleteObject)
					healthy = false
					stopping = true
					stopFetch()
					continue
				}
				if !body.Deleted {
					// The body delete strands the release that retires its
					// chunk set's quota on a later pass, so its durable release
					// intent is recorded first: a backlog refusal or transient
					// failure skips the delete whole and leaves it to the next
					// pass, and a crash after the delete leaves the sweep a
					// retry key.
					if err := natsx.PrepareRetiredStagingRelease(ctx, s.JS, bucket, body.Name, body.NUID); err != nil {
						s.Errors.Add(ctx, telemetry.BackstopSweepDeleteObject)
						healthy = false
						stopping = true
						stopFetch()
						continue
					}
					if err := store.Delete(ctx, body.Name); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
						s.Errors.Add(ctx, telemetry.BackstopSweepDeleteObject)
						healthy = false
						stopping = true
						stopFetch()
						continue
					}
					(*deleted)++
					continue
				}
				nuid = body.NUID
				bodyName = body.Name
			}
			purged, err := s.purgeDeletedBodyChunks(ctx, bucket, bodyName, nuid)
			if err != nil {
				s.Errors.Add(ctx, telemetry.BackstopSweepDeleteObject)
				healthy = false
				stopping = true
				stopFetch()
				continue
			}
			if purged {
				(*deleted)++
			}
			continue
		}
		// Both deletes below remove the metadata a later pass would need to
		// pair the archive's chunk set with the release that retires it, so
		// the durable release intent is recorded first: a backlog refusal or
		// transient failure skips the archive whole, and a crash between the
		// deletes and that release leaves the sweep a retry key.
		prepareErr := error(nil)
		if linked {
			body, err := store.GetInfo(ctx, info.Opts.Link.Name, jetstream.GetObjectInfoShowDeleted())
			switch {
			case errors.Is(err, jetstream.ErrObjectNotFound):
				// The body is already gone; the deletes below tolerate that.
			case err != nil:
				prepareErr = err
			default:
				prepareErr = natsx.PrepareRetiredStagingRelease(ctx, s.JS, bucket, body.Name, body.NUID)
			}
		} else if info.NUID != "" {
			prepareErr = natsx.PrepareRetiredStagingRelease(ctx, s.JS, bucket, info.Name, info.NUID)
		}
		if prepareErr != nil {
			s.Errors.Add(ctx, telemetry.BackstopSweepDeleteObject)
			healthy = false
			stopping = true
			stopFetch()
			continue
		}
		if err := store.Delete(ctx, info.Name); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
			s.Errors.Add(ctx, telemetry.BackstopSweepDeleteObject)
			healthy = false
			stopping = true
			stopFetch()
			continue
		}
		if linked {
			if err := store.Delete(ctx, info.Opts.Link.Name); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
				s.Errors.Add(ctx, telemetry.BackstopSweepDeleteObject)
				healthy = false
				stopping = true
				stopFetch()
				continue
			}
		}
		(*deleted)++
	}
	if err := batch.Error(); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
		healthy = false
	}
	if received >= maxObjects {
		// An exactly full batch may have successors. Confirm an empty fetch
		// before moving on; this also keeps up with a continuously written bucket.
		retry = true
	}
	if s.referenceReady == nil {
		s.referenceReady = make(map[string]bool)
	}
	if !healthy {
		s.referenceReady[bucket] = false
	} else if !retry {
		// A full metadata cycle has indexed every current reference. Later
		// cycles update that index incrementally before each chunk page.
		s.referenceReady[bucket] = true
		s.objectCursor[bucket] = 0
	}
	return healthy
}

type stagingChunkUsage struct {
	bytes  uint64
	latest time.Time
}

// sweepStagingBucket scans one bounded chunk page per pass. Orphan usage is
// evaluated only at a complete cycle, after the metadata cursor built its
// reference index. Every retirement re-checks that index under the finalize fence.
func (s *BackstopSweeper) sweepStagingBucket(ctx context.Context, bucket string,
	now time.Time, limits natsx.StagingLimits, maxMessages, maxDeletes int, deleted *int,
) {
	if *deleted >= maxDeletes || ctx.Err() != nil {
		return
	}
	stream, err := s.JS.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		s.Errors.Add(ctx, telemetry.BackstopSweepOpenBucket)
		return
	}
	if s.stagingCursor == nil {
		s.stagingCursor = make(map[string]uint64)
	}
	if s.stagingPending == nil {
		s.stagingPending = make(map[string]map[string]*stagingChunkUsage)
	}
	start := s.stagingCursor[bucket]
	config := jetstream.ConsumerConfig{
		DeliverPolicy: jetstream.DeliverAllPolicy, AckPolicy: jetstream.AckNonePolicy,
		FilterSubject: fmt.Sprintf("$O.%s.C.>", bucket), MaxAckPending: maxMessages,
		InactiveThreshold: 2 * backstopFetchMaxWait,
	}
	if start > 0 {
		config.DeliverPolicy = jetstream.DeliverByStartSequencePolicy
		config.OptStartSeq = start
	}
	consumer, err := stream.CreateConsumer(ctx, config)
	if err != nil {
		s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
		return
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), backstopConsumerCleanupTimeout)
		defer cancel()
		_ = stream.DeleteConsumer(cctx, consumer.CachedInfo().Name)
	}()
	fetchCtx, stopFetch := context.WithTimeout(ctx, backstopFetchMaxWait)
	defer stopFetch()
	batch, err := consumer.Fetch(maxMessages, jetstream.FetchContext(fetchCtx))
	if err != nil {
		s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
		return
	}
	page := make(map[string]*stagingChunkUsage)
	truncated, failed := false, false
	received := 0
	var lastSequence uint64
	prefix := fmt.Sprintf("$O.%s.C.", bucket)
	for msg := range batch.Messages() {
		if truncated {
			continue
		}
		metadata, err := msg.Metadata()
		if err != nil {
			s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
			failed = true
			stopFetch()
			continue
		}
		lastSequence = metadata.Sequence.Stream
		received++
		if received >= maxMessages {
			truncated = true
			stopFetch()
		}
		id, ok := strings.CutPrefix(msg.Subject(), prefix)
		if !ok || id == "" || strings.Contains(id, ".") || !natsx.ValidID(id) {
			// Nodes may publish additional subject tokens. Such a message cannot
			// belong to a staged object; skip it without blocking valid orphans.
			s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
			continue
		}
		referenced, err := natsx.StagingReferencedForGC(ctx, s.JS, bucket, id)
		if err != nil {
			s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
			failed = true
			stopFetch()
			continue
		}
		if referenced {
			continue
		}
		entry := page[id]
		if entry == nil {
			entry = &stagingChunkUsage{}
			page[id] = entry
		}
		entry.bytes += uint64(len(msg.Data()))
		if metadata.Timestamp.After(entry.latest) {
			entry.latest = metadata.Timestamp
		}
	}
	if err := batch.Error(); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
		failed = true
	}
	if failed {
		return
	}
	pending := s.stagingPending[bucket]
	if pending == nil {
		pending = make(map[string]*stagingChunkUsage)
		s.stagingPending[bucket] = pending
	}
	for id, entry := range page {
		current := pending[id]
		if current == nil {
			current = &stagingChunkUsage{}
			pending[id] = current
		}
		current.bytes += entry.bytes
		if entry.latest.After(current.latest) {
			current.latest = entry.latest
		}
	}
	if truncated {
		s.stagingCursor[bucket] = lastSequence + 1
		return
	}

	delete(s.stagingPending, bucket)
	s.stagingCursor[bucket] = 0
	ids := make([]string, 0, len(pending))
	for id := range pending {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	sessions := make(map[string]string, len(ids))
	retirable := make(map[string]bool, len(ids))
	sweptByCeiling := make(map[string]bool, len(ids))
	for _, id := range ids {
		usage := pending[id]
		tag, tagged := natsx.StagingSessionKey(id)
		if tagged {
			found, eligible, ceiling, err := natsx.StagingClaimRetirable(ctx, s.JS, bucket, tag, now, limits.GracePeriod)
			if err != nil {
				s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
				continue
			}
			if found {
				retirable[id] = eligible
				sweptByCeiling[id] = ceiling
			} else {
				retirable[id] = usage.latest.Before(now.Add(-(limits.GracePeriod + time.Hour)))
			}
		} else {
			retirable[id] = usage.latest.Before(now.Add(-(limits.GracePeriod + time.Hour)))
		}
		session, _, err := natsx.RegisterStagingOrphan(ctx, s.JS, bucket, id, usage.bytes, limits)
		if err != nil && !errors.Is(err, natsx.ErrStagingQuota) {
			s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
			continue
		}
		if err != nil {
			// A full usage record must never prevent collection of data already
			// proven dead. Release below still removes any prior entry for this ID.
			session = "unscoped"
		}
		sessions[id] = session
	}
	for _, id := range ids {
		if *deleted >= maxDeletes || ctx.Err() != nil {
			return
		}
		session := sessions[id]
		if session == "" || !retirable[id] {
			continue
		}
		if err := natsx.PrepareStagingRelease(ctx, s.JS, bucket, session, id); err != nil {
			s.Errors.Add(ctx, telemetry.BackstopSweepDeleteObject)
			continue
		}
		if s.beforeStagingRetire != nil {
			s.beforeStagingRetire()
		}
		purged, err := natsx.RetireStagingChunks(ctx, s.JS, bucket, id, func() error {
			return stream.Purge(ctx, jetstream.WithPurgeSubject(prefix+id))
		})
		if err != nil {
			s.Errors.Add(ctx, telemetry.BackstopSweepDeleteObject)
			if purged {
				slog.Warn("sandbox: staging chunk retirement reported an error; will reconcile", "reason", "nats")
			} else {
				slog.Warn("sandbox: staging chunk purge failed; will retry", "reason", "nats")
			}
		}
		if !purged {
			continue
		}
		if sweptByCeiling[id] {
			// The chunks are gone, so the set counts as swept even if the
			// release below leaves a durable retry record.
			s.StagingCeilingSwept.Add(ctx, telemetry.StagingCeilingClaimLifetime)
		}
		if err := natsx.ReleaseStagingOrphan(ctx, s.JS, bucket, session, id); err != nil {
			s.Errors.Add(ctx, telemetry.BackstopSweepDeleteObject)
			slog.Warn("sandbox: staging usage release failed; pending release will retry", "reason", "nats")
			continue
		}
		(*deleted)++
	}
}

// purgeDeletedBodyChunks finishes a tombstone-only delete without publishing
// another metadata record. Checking first prevents old tombstones from consuming
// the delete bound on every pass after their chunks are already gone.
func (s *BackstopSweeper) purgeDeletedBodyChunks(ctx context.Context, bucket, name, id string) (bool, error) {
	if id == "" {
		return false, nil
	}
	stream, err := s.JS.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		return false, err
	}
	subject := "$O." + bucket + ".C." + id
	if _, err := stream.GetLastMsgForSubject(ctx, subject); errors.Is(err, jetstream.ErrMsgNotFound) {
		return false, natsx.ReleaseRetiredStaging(ctx, s.JS, bucket, name, id)
	} else if err != nil {
		return false, err
	}
	// The purge below destroys the chunk set that ties this body to the
	// release that retires its quota, so the durable release intent is
	// recorded first: a backlog refusal or transient failure purges nothing
	// and leaves the chunks and their quota paired for the next pass, and a
	// crash after the purge leaves the sweep a retry key.
	if err := natsx.PrepareRetiredStagingRelease(ctx, s.JS, bucket, name, id); err != nil {
		return false, err
	}
	if err := stream.Purge(ctx, jetstream.WithPurgeSubject(subject)); err != nil {
		return false, err
	}
	return true, natsx.ReleaseRetiredStaging(ctx, s.JS, bucket, name, id)
}

// Run sweeps every Interval until ctx ends.
func (s *BackstopSweeper) Run(ctx context.Context) {
	interval := s.Interval
	if interval <= 0 {
		interval = BackstopSweepInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.Sweep(ctx); err != nil {
				slog.Warn("sandbox: backstop sweep failed")
			}
		}
	}
}

func orDefaultInt(v, d int) int {
	if v > 0 {
		return v
	}
	return d
}
