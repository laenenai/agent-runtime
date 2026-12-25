package natsx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	stagingFenceStateFinalizing = "finalizing"
	stagingFenceStateCommitted  = "committed"
	maxStagingUsageJSON         = 64 << 10
	maxUnscopedUsageEntries     = 64
	maxStagingClaimLifetime     = 8 * time.Hour
)

var errStagingFenced = errors.New("natsx: staged object is fenced")

type stagingUsageEntry struct {
	Size     uint64 `json:"size"`
	Reserved bool   `json:"reserved"`
}

type stagingUsageRecord struct {
	Objects map[string]stagingUsageEntry `json:"objects"`
}

func decodeStagingUsage(raw []byte) (stagingUsageRecord, error) {
	if len(raw) > maxStagingUsageJSON {
		return stagingUsageRecord{}, ErrStagingQuota
	}
	var record stagingUsageRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return stagingUsageRecord{}, fmt.Errorf("natsx: decode staging usage: %w", err)
	}
	return record, nil
}

type stagingFenceRecord struct {
	State string `json:"state"`
	At    int64  `json:"at"`
}

type stagingReferenceRecord struct {
	Sequence uint64 `json:"sequence"`
	Live     bool   `json:"live"`
}

type stagingClaimRecord struct {
	SessionID   string    `json:"session_id"`
	NodeID      string    `json:"node_id,omitempty"`
	Live        bool      `json:"live"`
	StartedAt   time.Time `json:"started_at"`
	EndedAt     time.Time `json:"ended_at,omitzero"`
	HeartbeatAt time.Time `json:"heartbeat_at,omitzero"`
}

func stagingClaimKey(bucket, tag string) string {
	return stagingStateKey("claim", bucket, tag)
}

// BeginStagingClaim records runtime claim liveness before a node can stage its
// first chunk. Restate replays never reopen an ended claim.
func BeginStagingClaim(ctx context.Context, js jetstream.JetStream, tenant tenancy.Key, sessionID, thread, claim string, at time.Time) error {
	if tenant.IsZero() || !ValidID(tenant.String()) || !ValidID(sessionID) || !ValidID(thread) || !ValidID(claim) {
		return fmt.Errorf("natsx: staging claim: %w", ErrInvalidID)
	}
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return err
	}
	key := stagingClaimKey(stagingBucketPrefix+tenant.String(), stagingSessionTag(thread, claim))
	if _, err := kv.Get(ctx, key); err == nil {
		return nil
	} else if !errors.Is(err, jetstream.ErrKeyNotFound) {
		return fmt.Errorf("natsx: read staging claim: %w", err)
	}
	raw, err := json.Marshal(stagingClaimRecord{SessionID: sessionID, Live: true, StartedAt: at})
	if err != nil {
		return fmt.Errorf("natsx: encode staging claim: %w", err)
	}
	if _, err := kv.Create(ctx, key, raw); err != nil && !errors.Is(err, jetstream.ErrKeyExists) {
		return fmt.Errorf("natsx: begin staging claim: %w", err)
	}
	return nil
}

// BindStagingClaimNode records the node that claimed a session. Ownership is
// write-once: subsequent heartbeats may refresh HeartbeatAt, never replace it.
func BindStagingClaimNode(ctx context.Context, js jetstream.JetStream, tenant tenancy.Key, thread, claim, nodeID string) error {
	if tenant.IsZero() || !ValidID(tenant.String()) || !ValidID(thread) || !ValidID(claim) || !ValidID(nodeID) {
		return fmt.Errorf("natsx: staging claim node: %w", ErrInvalidID)
	}
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return err
	}
	key := stagingClaimKey(stagingBucketPrefix+tenant.String(), stagingSessionTag(thread, claim))
	for range 32 {
		entry, err := kv.Get(ctx, key)
		if err != nil {
			return fmt.Errorf("natsx: read staging claim for node binding: %w", err)
		}
		var record stagingClaimRecord
		if err := json.Unmarshal(entry.Value(), &record); err != nil {
			return fmt.Errorf("natsx: decode staging claim for node binding: %w", err)
		}
		if !record.Live || record.NodeID == nodeID {
			return nil
		}
		if record.NodeID != "" {
			return errors.New("natsx: staging claim already has a node")
		}
		record.NodeID = nodeID
		raw, err := json.Marshal(record)
		if err != nil {
			return fmt.Errorf("natsx: encode staging claim node binding: %w", err)
		}
		if _, err := kv.Update(ctx, key, raw, entry.Revision()); err == nil {
			return nil
		} else if !errors.Is(err, jetstream.ErrKeyRevisionMismatch) {
			return fmt.Errorf("natsx: bind staging claim node: %w", err)
		}
	}
	return errors.New("natsx: staging claim node binding is contended")
}

// StagingClaimLive reads the runtime-owned liveness bit without consulting
// node presence. Missing and ended claims are both not live.
func StagingClaimLive(ctx context.Context, js jetstream.JetStream, tenant tenancy.Key, thread, claim string) (bool, error) {
	if tenant.IsZero() || !ValidID(tenant.String()) || !ValidID(thread) || !ValidID(claim) {
		return false, fmt.Errorf("natsx: staging claim: %w", ErrInvalidID)
	}
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return false, err
	}
	entry, err := kv.Get(ctx, stagingClaimKey(stagingBucketPrefix+tenant.String(), stagingSessionTag(thread, claim)))
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("natsx: read staging claim liveness: %w", err)
	}
	var record stagingClaimRecord
	if err := json.Unmarshal(entry.Value(), &record); err != nil {
		return false, fmt.Errorf("natsx: decode staging claim liveness: %w", err)
	}
	return record.Live, nil
}

// EndStagingClaim marks a claim ended after its runtime state transition. It is
// idempotent and preserves the first end time.
func EndStagingClaim(ctx context.Context, js jetstream.JetStream, tenant tenancy.Key, thread, claim string, at time.Time) error {
	if tenant.IsZero() || !ValidID(tenant.String()) || !ValidID(thread) || !ValidID(claim) {
		return fmt.Errorf("natsx: staging claim: %w", ErrInvalidID)
	}
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return err
	}
	key := stagingClaimKey(stagingBucketPrefix+tenant.String(), stagingSessionTag(thread, claim))
	for range 32 {
		entry, err := kv.Get(ctx, key)
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("natsx: read staging claim for end: %w", err)
		}
		var record stagingClaimRecord
		if err := json.Unmarshal(entry.Value(), &record); err != nil {
			return fmt.Errorf("natsx: decode staging claim: %w", err)
		}
		if !record.Live {
			return nil
		}
		record.Live = false
		record.EndedAt = at
		raw, err := json.Marshal(record)
		if err != nil {
			return fmt.Errorf("natsx: encode staging claim end: %w", err)
		}
		if _, err := kv.Update(ctx, key, raw, entry.Revision()); err == nil {
			return nil
		} else if !errors.Is(err, jetstream.ErrKeyRevisionMismatch) {
			return fmt.Errorf("natsx: end staging claim: %w", err)
		}
	}
	return errors.New("natsx: staging claim end is contended")
}

// StagingClaimRetirable applies claim liveness and the existing 30-second node
// presence bound. found=false means the chunk tag has no attributable claim.
// ceiling=true reports that eligibility came from the absolute claim-lifetime
// bound (StartedAt plus the maximum claim lifetime plus grace) while the claim
// record was still live.
func StagingClaimRetirable(ctx context.Context, js jetstream.JetStream, bucket, tag string, now time.Time, grace time.Duration) (found, retirable, ceiling bool, err error) {
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return false, false, false, err
	}
	key := stagingClaimKey(bucket, tag)
	entry, err := kv.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return false, false, false, nil
	}
	if err != nil {
		return false, false, false, fmt.Errorf("natsx: read staging claim for GC: %w", err)
	}
	var record stagingClaimRecord
	if err := json.Unmarshal(entry.Value(), &record); err != nil {
		return false, false, false, fmt.Errorf("natsx: decode staging claim for GC: %w", err)
	}
	if !record.Live {
		return true, !now.Before(record.EndedAt.Add(grace)), false, nil
	}
	// No heartbeat, including one supplied by another node, can extend a claim
	// beyond the sandbox's absolute maximum session lifetime plus GC grace.
	if !now.Before(record.StartedAt.Add(maxStagingClaimLifetime + grace)) {
		return true, true, true, nil
	}
	if !ValidID(record.NodeID) {
		// An assignment has not bound an owner yet. The absolute bound above is
		// also the limit for a claim that is never observed by any heartbeat.
		return true, false, false, nil
	}
	nodes, err := js.KeyValue(ctx, KVSandboxNodes)
	if err != nil {
		return true, false, false, fmt.Errorf("natsx: open node presence for staging GC: %w", err)
	}
	latest := record.HeartbeatAt
	heartbeat, err := nodes.Get(ctx, record.NodeID)
	if err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
		return true, false, false, fmt.Errorf("natsx: read node presence for staging GC: %w", err)
	}
	if err == nil {
		var body struct {
			Sandboxes []struct {
				ID string `json:"id"`
			} `json:"sandboxes"`
		}
		if json.Unmarshal(heartbeat.Value(), &body) == nil {
			for _, sandbox := range body.Sandboxes {
				if sandbox.ID == record.SessionID && heartbeat.Created().After(latest) {
					latest = heartbeat.Created()
				}
			}
		}
	}
	if latest.After(record.HeartbeatAt) {
		record.HeartbeatAt = latest
		raw, err := json.Marshal(record)
		if err != nil {
			return true, false, false, fmt.Errorf("natsx: encode staging heartbeat: %w", err)
		}
		if _, err := kv.Update(ctx, key, raw, entry.Revision()); err != nil {
			return true, false, false, fmt.Errorf("natsx: record staging heartbeat: %w", err)
		}
	}
	if latest.IsZero() {
		return true, false, false, nil
	}
	return true, !now.Before(latest.Add(sandboxNodesTTL + grace)), false, nil
}

// ReleaseRetiredStaging drops both liveness and usage after their chunks are gone.
func ReleaseRetiredStaging(ctx context.Context, js jetstream.JetStream, bucket, name, id string) error {
	if id == "" || !ValidID(id) {
		return nil
	}
	return releaseStagingClaimObject(ctx, js, bucket, stagingSessionForObject(name), id)
}

// PrepareRetiredStagingRelease durably records the release intent that pairs
// with a later ReleaseRetiredStaging for the same bucket, object name and ID,
// before the destructive step — a delete or a chunk purge — whose crash or
// backlog refusal would otherwise strand that release with no evidence left
// to retry it from. The session is derived from the name exactly like the
// release, so the two share one intent key and the release clears what this
// records. The intent names the chunk subjects its release depends on and the
// object whose destruction gates them, so a replay rolls the destruction
// forward or aborts on an intact object instead of releasing blindly. It is
// a no-op for an invalid ID, mirroring the release it precedes, and
// idempotent per claim/object pair, so replays never grow the backlog.
func PrepareRetiredStagingRelease(ctx context.Context, js jetstream.JetStream, bucket, name, id string) error {
	return prepareRetiredStagingRelease(ctx, js, bucket, name, id, stagingReleaseGuard{Bucket: bucket, Name: name, NUID: id})
}

// stagingReleaseGuard identifies the object whose destruction a pending
// release intent depends on: its chunk subject is what a replay must purge,
// and its current meta still naming the NUID is what a replay aborts on — the
// destruction never happened, so the quota is still legitimately held and the
// caller's own retry re-records the intent.
type stagingReleaseGuard struct {
	Bucket string `json:"bucket"`
	Name   string `json:"name"`
	NUID   string `json:"nuid"`
}

type stagingPendingReleaseRecord struct {
	Bucket        string               `json:"bucket"`
	Session       string               `json:"session"`
	ID            string               `json:"id"`
	ChunkSubjects []string             `json:"chunk_subjects,omitempty"`
	Guard         *stagingReleaseGuard `json:"guard,omitempty"`
	CreatedAt     int64                `json:"created_at"`
}

// stagingReleaseSettleWindow is how long a replay waits before touching a
// freshly recorded intent: an in-flight operation may still be between
// prepare and destroy. Twice the staged cleanup timeout covers the bounded
// cleanup window the operation's own retry path uses.
func stagingReleaseSettleWindow() time.Duration { return 2 * stagedCleanupTimeout }

// prepareRetiredStagingRelease records the armed form of the intent: the
// release identity plus the guard object and the chunk subjects the release
// depends on. The exported wrapper above derives the guard from the release
// identity for callers whose destroyed object is that identity itself; the
// cross-bucket forms — a finalized object's staged source, retired by a delete
// or an overwrite of a different bucket's object — pass the real object.
func prepareRetiredStagingRelease(ctx context.Context, js jetstream.JetStream, bucket, name, id string, guard stagingReleaseGuard) error {
	if id == "" || !ValidID(id) {
		return nil
	}
	if !validStagingReleaseGuard(guard) {
		return fmt.Errorf("natsx: staging release guard: %w", ErrInvalidID)
	}
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return err
	}
	session := stagingSessionForObject(name)
	key := stagingPendingReleaseKey(bucket, session, id)
	return recordStagingPendingRelease(ctx, kv, key, stagingPendingReleaseRecord{
		Bucket: bucket, Session: session, ID: id,
		ChunkSubjects: stagingReleaseSubjects(bucket, id, guard),
		Guard:         &guard,
		CreatedAt:     stagingNow().UnixNano(),
	})
}

// stagingReleaseSubjects names the chunk subjects that must be gone before a
// release's quota may be released: the released chunk set itself and, when the
// guard names a different object, that object's body chunks. Subjects are
// derived from validated parts only, never assembled from raw names.
func stagingReleaseSubjects(bucket, id string, guard stagingReleaseGuard) []string {
	subjects := []string{"$O." + bucket + ".C." + id}
	if guard.Bucket != bucket || guard.NUID != id {
		subjects = append(subjects, "$O."+guard.Bucket+".C."+guard.NUID)
	}
	return subjects
}

// validStagingReleaseGuard checks every guard field before it reaches an
// object store lookup: the bucket must be a runtime bucket shape, the name a
// valid object key, the NUID a valid identifier.
func validStagingReleaseGuard(guard stagingReleaseGuard) bool {
	if !IsWorkspaceBucket(guard.Bucket) && !IsStagingBucket(guard.Bucket) {
		return false
	}
	return validObjectName(guard.Name) && ValidID(guard.NUID)
}

// stagingChunkSubjectParts validates one durable intent's recorded chunk
// subject and splits it into its bucket and NUID. Nothing from a registry
// record reaches a stream or subject unvalidated.
func stagingChunkSubjectParts(subject string) (bucket string, ok bool) {
	rest, ok := strings.CutPrefix(subject, "$O.")
	if !ok {
		return "", false
	}
	bucket, nuid, found := strings.Cut(rest, ".C.")
	if !found || bucket == "" || nuid == "" || strings.Contains(nuid, ".") || !ValidID(nuid) {
		return "", false
	}
	if !IsWorkspaceBucket(bucket) && !IsStagingBucket(bucket) {
		return "", false
	}
	return bucket, true
}

// stagingPendingReleaseKeyPrefix opens every durable release intent's key.
// The bucket hash follows it, so one bucket's intents share a subject token
// its count and the sweep's reader can list alone.
const stagingPendingReleaseKeyPrefix = "pending"

// maxPendingStagingReleases bounds one bucket's durable pending-release
// records. Tests shorten this package default; production never changes it.
var maxPendingStagingReleases = 4096

// stagingNow is the clock the staging registry reads. Durable release intents
// timestamp themselves with it and their replay measures the settle window
// against it. Tests fake it to age an intent without sleeping.
var stagingNow = time.Now

// stagingBucketHash derives one staging bucket's key token. Keys are hashed —
// never the raw name — so no bucket name reaches a subject verbatim.
func stagingBucketHash(bucket string) string {
	digest := sha256.Sum256([]byte(bucket))
	return hex.EncodeToString(digest[:8])
}

// stagingPendingReleaseKey derives one claim/object pair's durable release
// intent. The key names its bucket, so listing pending.<bucket hash>.>
// touches one bucket's intents alone; the record still carries bucket,
// session and ID, so a hash collision can never release another bucket's
// quota. The previous registry-wide format has no reader: it could only be
// written by unmerged code.
func stagingPendingReleaseKey(bucket, session, id string) string {
	digest := sha256.Sum256([]byte(session + "\x00" + id))
	return stagingPendingReleaseKeyPrefix + "." + stagingBucketHash(bucket) + "." + hex.EncodeToString(digest[:])
}

// ErrStagingReleaseBacklog refuses a new release intent — the Delete or
// finalize whose quota release needs one — once its bucket already holds
// maxPendingStagingReleases durable intents. It is transient, 503-class: the
// caller retries once the sweep has drained the backlog. It carries no
// bucket, session or object id.
var ErrStagingReleaseBacklog = errors.New("natsx: staging release backlog is full")

// releaseStagingClaimObject is idempotent for one claim tag and object ID. The
// pending-release intent is recorded before the first release mutation and
// cleared only after the release fully succeeds: a crash in between leaves a
// durable retry key the sweep replays — every release caller runs after its
// destructive step, so this bare record replays as a plain roll-forward
// release — instead of leaking claim quota for good. A failure that leaves the
// intent in place is returned as is, so the caller retries or the sweep does.
func releaseStagingClaimObject(ctx context.Context, js jetstream.JetStream, bucket, session, id string) error {
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return err
	}
	key := stagingPendingReleaseKey(bucket, session, id)
	if err := recordStagingPendingRelease(ctx, kv, key, stagingPendingReleaseRecord{
		Bucket: bucket, Session: session, ID: id, CreatedAt: stagingNow().UnixNano(),
	}); err != nil {
		return err
	}
	releaseErr := errors.Join(
		SetStagingReference(ctx, js, bucket, id, 0, false),
		releaseStagingUsage(ctx, js, bucket, session, id),
	)
	if releaseErr != nil {
		return releaseErr
	}
	if err := kv.Delete(ctx, key); err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
		return fmt.Errorf("natsx: clear pending staging release: %w", err)
	}
	return nil
}

func validStagingReleaseSession(session string) bool {
	if session == "unscoped" {
		return true
	}
	if len(session) != 16 {
		return false
	}
	_, err := hex.DecodeString(session)
	return err == nil
}

func putStagingPendingRelease(ctx context.Context, kv jetstream.KeyValue, key string, record stagingPendingReleaseRecord) error {
	raw, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("natsx: encode pending staging release: %w", err)
	}
	if _, err := kv.Put(ctx, key, raw); err != nil {
		return fmt.Errorf("natsx: record pending staging release: %w", err)
	}
	return nil
}

// recordStagingPendingRelease durably writes one release intent. An intent
// whose record already exists is an idempotent replay: overwriting it never
// grows the backlog, so the sweep can always drain one. Only a new intent is
// subject to the per-bucket bound, and beyond it the operation is refused
// with ErrStagingReleaseBacklog rather than proceeding with no durable
// intent. The bound is deliberately soft: concurrent finalizers racing past
// the count may exceed it by their number, because it guards against
// unbounded growth, not an exact quota. There is deliberately no CAS counter
// on this path.
func recordStagingPendingRelease(ctx context.Context, kv jetstream.KeyValue, key string, record stagingPendingReleaseRecord) error {
	_, err := kv.Get(ctx, key)
	switch {
	case err == nil:
		return putStagingPendingRelease(ctx, kv, key, record)
	case !errors.Is(err, jetstream.ErrKeyNotFound):
		return fmt.Errorf("natsx: read pending staging release: %w", err)
	}
	count, err := stagingPendingReleaseCount(ctx, kv, record.Bucket)
	if err != nil {
		return err
	}
	if count >= maxPendingStagingReleases {
		return ErrStagingReleaseBacklog
	}
	return putStagingPendingRelease(ctx, kv, key, record)
}

// stagingPendingReleaseCount reads one bucket's durable pending-release
// records. The keys name their bucket, so the filtered lister touches only
// that bucket's intents — never the whole registry, whatever other buckets
// hold — and stops at the bound, so even a full backlog costs no more keys
// than the bound itself.
func stagingPendingReleaseCount(ctx context.Context, kv jetstream.KeyValue, bucket string) (int, error) {
	lister, err := kv.ListKeysFiltered(ctx, stagingPendingReleaseKeyPrefix+"."+stagingBucketHash(bucket)+".>")
	if err != nil {
		return 0, fmt.Errorf("natsx: list pending staging releases: %w", err)
	}
	defer func() { _ = lister.Stop() }()
	count := 0
	for range lister.Keys() {
		count++
		if count >= maxPendingStagingReleases {
			break
		}
	}
	return count, nil
}

// PrepareStagingRelease durably records an authorized orphan retirement before
// its destructive purge. The intent names the orphan's own chunk subject, so a
// replay purges it — the retirement's reference and liveness checks already
// ran before this was recorded.
func PrepareStagingRelease(ctx context.Context, js jetstream.JetStream, bucket, session, id string) error {
	if !ValidID(id) || !validStagingReleaseSession(session) {
		return fmt.Errorf("natsx: prepare staging release: %w", ErrInvalidID)
	}
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return err
	}
	key := stagingPendingReleaseKey(bucket, session, id)
	return recordStagingPendingRelease(ctx, kv, key, stagingPendingReleaseRecord{
		Bucket: bucket, Session: session, ID: id,
		ChunkSubjects: []string{"$O." + bucket + ".C." + id},
		CreatedAt:     stagingNow().UnixNano(),
	})
}

// RetryStagingReleases replays every durable pending release intent for one
// bucket under a single rule, so a crashed or refused release can never leak
// claim quota and a crashed or refused destruction can never strand its
// chunks:
//
//  1. Too young: an intent younger than the settle window is skipped whole.
//     The operation that recorded it may still be between prepare and destroy,
//     which is what a concurrent sweep would otherwise race.
//  2. Abort: an intent whose destruction never happened — the guard object's
//     current meta still exists, is not deleted, and still names that NUID —
//     is cleared without releasing: the quota is still legitimately held and
//     the caller's retry re-records the intent.
//  3. Roll forward: otherwise each named chunk subject is purged idempotently
//     and confirmed empty, then the quota is released and the intent cleared.
//     Quota is never released while a named chunk subject still holds
//     messages.
//
// The returned count includes only chunk purges this call actually performed:
// a replay that finds a subject already empty counts nothing, so it consumes
// no deletion budget.
func RetryStagingReleases(ctx context.Context, js jetstream.JetStream, bucket string) (int, error) {
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return 0, err
	}
	// The keys name their bucket, so this lists and replays this bucket's
	// intents alone; no other bucket's backlog slows the pass.
	lister, err := kv.ListKeysFiltered(ctx, stagingPendingReleaseKeyPrefix+"."+stagingBucketHash(bucket)+".>")
	if err != nil {
		return 0, fmt.Errorf("natsx: list pending staging releases: %w", err)
	}
	defer func() { _ = lister.Stop() }()
	purgedCount := 0
	var errs []error
	for key := range lister.Keys() {
		entry, err := kv.Get(ctx, key)
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("natsx: read pending staging release: %w", err))
			continue
		}
		var record stagingPendingReleaseRecord
		if err := json.Unmarshal(entry.Value(), &record); err != nil {
			errs = append(errs, fmt.Errorf("natsx: decode pending staging release: %w", err))
			continue
		}
		if record.Bucket != bucket {
			continue
		}
		if !ValidID(record.ID) || !validStagingReleaseSession(record.Session) {
			errs = append(errs, errors.New("natsx: invalid pending staging release"))
			continue
		}
		// 1. Too young: skip the intent whole. An in-flight operation may
		// still be between prepare and destroy.
		if stagingNow().Sub(time.Unix(0, record.CreatedAt)) < stagingReleaseSettleWindow() {
			continue
		}
		// 2. Abort: the destruction never happened, so the release is not due.
		if record.Guard != nil {
			if !validStagingReleaseGuard(*record.Guard) {
				errs = append(errs, errors.New("natsx: invalid pending staging release"))
				continue
			}
			pending, err := stagingDestructionPending(ctx, js, *record.Guard)
			if err != nil {
				errs = append(errs, fmt.Errorf("natsx: inspect pending staging release guard: %w", err))
				continue
			}
			if pending {
				if err := kv.Delete(ctx, key); err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
					errs = append(errs, fmt.Errorf("natsx: abort pending staging release: %w", err))
				}
				continue
			}
		}
		// 3. Roll forward: purge each named chunk subject, confirm it is
		// empty, then release the quota and clear the intent.
		subjects := record.ChunkSubjects
		if len(subjects) == 0 {
			// A bare record — a release-path restart or a pre-format intent —
			// guards only its own released chunk set.
			subjects = []string{"$O." + record.Bucket + ".C." + record.ID}
		}
		performed, empty, err := purgeStagingReleaseSubjects(ctx, js, subjects)
		purgedCount += performed
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !empty {
			// A named subject still holds messages. Never release quota while
			// one does; the retained intent retries on the next pass.
			continue
		}
		if err := releaseStagingClaimObject(ctx, js, record.Bucket, record.Session, record.ID); err != nil {
			errs = append(errs, fmt.Errorf("natsx: retry staging release: %w", err))
			continue
		}
	}
	return purgedCount, errors.Join(errs...)
}

// stagingDestructionPending reports whether the guard object's destruction
// never happened: its current meta still exists, is not deleted, and still
// names that NUID. A tombstone, a missing object or a replacement body all
// mean the destruction is not pending, because none of them can still be the
// intact object the release was gated on.
func stagingDestructionPending(ctx context.Context, js jetstream.JetStream, guard stagingReleaseGuard) (bool, error) {
	store, err := js.ObjectStore(ctx, guard.Bucket)
	if err != nil {
		return false, fmt.Errorf("natsx: open guard object store: %w", err)
	}
	info, err := store.GetInfo(ctx, guard.Name)
	if errors.Is(err, jetstream.ErrObjectNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("natsx: inspect guard object: %w", err)
	}
	return !info.Deleted && info.NUID == guard.NUID, nil
}

// purgeStagingReleaseSubjects purges each named chunk subject and confirms it
// holds no messages. performed counts only the subjects this call actually
// purged; empty reports that every subject is confirmed empty, which is the
// gate the release may pass.
func purgeStagingReleaseSubjects(ctx context.Context, js jetstream.JetStream, subjects []string) (performed int, empty bool, err error) {
	empty = true
	for _, subject := range subjects {
		bucket, ok := stagingChunkSubjectParts(subject)
		if !ok {
			return performed, false, errors.New("natsx: invalid pending staging chunk subject")
		}
		stream, err := js.Stream(ctx, "OBJ_"+bucket)
		if err != nil {
			return performed, false, fmt.Errorf("natsx: open pending staging chunks: %w", err)
		}
		if _, err := stream.GetLastMsgForSubject(ctx, subject); errors.Is(err, jetstream.ErrMsgNotFound) {
			// Already gone: nothing to perform, nothing to count.
			continue
		} else if err != nil {
			return performed, false, fmt.Errorf("natsx: inspect pending staging chunks: %w", err)
		}
		if err := stream.Purge(ctx, jetstream.WithPurgeSubject(subject)); err != nil {
			return performed, false, fmt.Errorf("natsx: purge pending staging chunks: %w", err)
		}
		performed++
		if _, err := stream.GetLastMsgForSubject(ctx, subject); err == nil {
			// Messages remain after the purge: the release may not pass.
			empty = false
		} else if !errors.Is(err, jetstream.ErrMsgNotFound) {
			return performed, false, fmt.Errorf("natsx: confirm pending staging chunks: %w", err)
		}
	}
	return performed, empty, nil
}

func stagingSessionForObject(name string) string {
	parts := strings.Split(name, "/")
	if len(parts) == 3 && ValidID(parts[0]) && ValidID(parts[1]) {
		return stagingSessionTag(parts[0], parts[1])
	}
	return "unscoped"
}

func stagingStateKey(kind, bucket, id string) string {
	digest := sha256.Sum256([]byte(kind + "\x00" + bucket + "\x00" + id))
	return kind + "." + hex.EncodeToString(digest[:])
}

func stagingKV(ctx context.Context, js jetstream.JetStream) (jetstream.KeyValue, error) {
	kv, err := js.KeyValue(ctx, KVWorkspaceStaging)
	if err != nil {
		return nil, fmt.Errorf("natsx: open staging registry: %w", err)
	}
	return kv, nil
}

// SetStagingReference maintains the bounded metadata index used by GC. Positive
// sequence comes from the workspace metadata stream; older tombstones cannot
// erase a newer live reference. Sequence zero is a forced release after chunks
// are already gone. Tombstones retain their sequence until that forced release.
func SetStagingReference(ctx context.Context, js jetstream.JetStream, bucket, id string, sequence uint64, live bool) error {
	if !ValidID(id) {
		return fmt.Errorf("natsx: staging reference id: %w", ErrInvalidID)
	}
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return err
	}
	key := stagingStateKey("reference", bucket, id)
	for range 32 {
		entry, err := kv.Get(ctx, key)
		notFound := errors.Is(err, jetstream.ErrKeyNotFound)
		if err != nil && !notFound {
			return fmt.Errorf("natsx: read staging reference for update: %w", err)
		}
		var old stagingReferenceRecord
		var revision uint64
		if !notFound {
			revision = entry.Revision()
			if err := json.Unmarshal(entry.Value(), &old); err != nil {
				return fmt.Errorf("natsx: decode staging reference: %w", err)
			}
			if old.Sequence > sequence && sequence > 0 {
				return nil
			}
		}
		if sequence == 0 && !live {
			if notFound {
				return nil
			}
			if err := kv.Delete(ctx, key); err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
				return fmt.Errorf("natsx: clear staging reference: %w", err)
			}
			return nil
		}
		raw, err := json.Marshal(stagingReferenceRecord{Sequence: sequence, Live: live})
		if err != nil {
			return fmt.Errorf("natsx: encode staging reference: %w", err)
		}
		if notFound {
			_, err = kv.Create(ctx, key, raw)
		} else {
			_, err = kv.Update(ctx, key, raw, revision)
		}
		if err == nil {
			return nil
		}
		if !errors.Is(err, jetstream.ErrKeyRevisionMismatch) && !errors.Is(err, jetstream.ErrKeyExists) {
			return fmt.Errorf("natsx: record staging reference: %w", err)
		}
	}
	return errors.New("natsx: staging reference is contended")
}

// StagingReferencedForGC reports whether a live metadata record owns ID.
func StagingReferencedForGC(ctx context.Context, js jetstream.JetStream, bucket, id string) (bool, error) {
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return false, err
	}
	entry, err := kv.Get(ctx, stagingStateKey("reference", bucket, id))
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("natsx: read staging reference: %w", err)
	}
	var reference stagingReferenceRecord
	if err := json.Unmarshal(entry.Value(), &reference); err != nil {
		return false, fmt.Errorf("natsx: decode staging reference for GC: %w", err)
	}
	return reference.Live, nil
}

func stagingIDReserved(ctx context.Context, js jetstream.JetStream, bucket, tag, id string) (bool, error) {
	if tag == "" {
		return false, nil
	}
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return false, err
	}
	entry, err := kv.Get(ctx, stagingStateKey("usage", bucket, tag))
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("natsx: read staging usage binding: %w", err)
	}
	record, err := decodeStagingUsage(entry.Value())
	if err != nil {
		return false, err
	}
	return record.Objects[id].Reserved, nil
}

// RegisterStagingOrphan accounts for an unreferenced ID. Only the exact ID
// reserved by runtime finalization is trusted to a claim; a copied tag cannot
// authenticate a fresh NUID. All other IDs share the age-only unscoped bucket.
func RegisterStagingOrphan(ctx context.Context, js jetstream.JetStream, bucket, id string, size uint64, limits StagingLimits) (string, bool, error) {
	session := "unscoped"
	tag, tagged := StagingSessionKey(id)
	if tagged {
		known, err := stagingIDReserved(ctx, js, bucket, tag, id)
		if err != nil {
			return "", false, err
		}
		if known {
			session = tag
		}
	}
	over, err := updateStagingUsage(ctx, js, bucket, session, id, size, limits, false)
	if err != nil {
		return "", false, err
	}
	if session == "unscoped" && tagged {
		known, checkErr := stagingIDReserved(ctx, js, bucket, tag, id)
		if checkErr != nil {
			return "", false, checkErr
		}
		if known {
			// A finalize became authoritative between our first check and write.
			// Reconcile in the other order than finalize so neither leaves a stale
			// unscoped entry after both operations return.
			taggedOver, updateErr := updateStagingUsage(ctx, js, bucket, tag, id, size, limits, false)
			releaseErr := releaseStagingUsage(ctx, js, bucket, "unscoped", id)
			return tag, taggedOver, errors.Join(updateErr, releaseErr)
		}
	}
	return session, over, nil
}

// ReleaseStagingOrphan removes a purged ID from its usage record and durably
// schedules a retry if either quota or its reference cannot be released.
func ReleaseStagingOrphan(ctx context.Context, js jetstream.JetStream, bucket, session, id string) error {
	if id == "" || !ValidID(id) {
		return nil
	}
	return releaseStagingClaimObject(ctx, js, bucket, session, id)
}

// updateStagingUsage atomically reconciles one ID without ever double counting
// a retry. Sweep registrations may exceed a limit so the caller can report and
// remove them; finalization reservations enforce it before mutation.
func updateStagingUsage(ctx context.Context, js jetstream.JetStream, bucket, session, id string, size uint64, limits StagingLimits, reserve bool) (bool, error) {
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return false, err
	}
	key := stagingStateKey("usage", bucket, session)
	for range 32 {
		var revision uint64
		record := stagingUsageRecord{Objects: make(map[string]stagingUsageEntry)}
		entry, err := kv.Get(ctx, key)
		if err == nil {
			revision = entry.Revision()
			record, err = decodeStagingUsage(entry.Value())
			if err != nil {
				return false, err
			}
		} else if !errors.Is(err, jetstream.ErrKeyNotFound) {
			return false, fmt.Errorf("natsx: read staging usage: %w", err)
		}
		old, exists := record.Objects[id]
		if exists && old.Size != size {
			return false, ErrObjectDigest
		}
		var bytes uint64
		for _, object := range record.Objects {
			bytes += object.Size
		}
		objects := len(record.Objects)
		if !exists {
			objects++
			if ^uint64(0)-bytes < size {
				return false, ErrStagingQuota
			}
			bytes += size
		}
		over := objects > limits.MaxObjects || bytes > limits.MaxBytes
		if session == "unscoped" && (over || (!exists && len(record.Objects) >= maxUnscopedUsageEntries)) {
			return true, ErrStagingQuota
		}
		if reserve && over {
			return true, ErrStagingQuota
		}
		if exists && (!reserve || old.Reserved) {
			if reserve && session != "unscoped" {
				return over, releaseStagingUsage(ctx, js, bucket, "unscoped", id)
			}
			return over, nil
		}
		old.Size = size
		old.Reserved = old.Reserved || reserve
		record.Objects[id] = old
		raw, err := json.Marshal(record)
		if err != nil {
			return false, fmt.Errorf("natsx: encode staging usage: %w", err)
		}
		if len(raw) > maxStagingUsageJSON {
			return false, ErrStagingQuota
		}
		if revision == 0 {
			_, err = kv.Create(ctx, key, raw)
		} else {
			_, err = kv.Update(ctx, key, raw, revision)
		}
		if err == nil {
			if reserve && session != "unscoped" {
				return over, releaseStagingUsage(ctx, js, bucket, "unscoped", id)
			}
			return over, nil
		}
		if !errors.Is(err, jetstream.ErrKeyRevisionMismatch) && !errors.Is(err, jetstream.ErrKeyExists) {
			return false, fmt.Errorf("natsx: write staging usage: %w", err)
		}
	}
	return false, errors.New("natsx: staging usage is contended")
}

func releaseStagingUsage(ctx context.Context, js jetstream.JetStream, bucket, session, id string) error {
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return err
	}
	key := stagingStateKey("usage", bucket, session)
	for range 32 {
		entry, err := kv.Get(ctx, key)
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("natsx: read staging usage for release: %w", err)
		}
		var record stagingUsageRecord
		if err := json.Unmarshal(entry.Value(), &record); err != nil {
			return fmt.Errorf("natsx: decode staging usage for release: %w", err)
		}
		if _, ok := record.Objects[id]; !ok {
			return nil
		}
		delete(record.Objects, id)
		raw, err := json.Marshal(record)
		if err != nil {
			return fmt.Errorf("natsx: encode staging usage release: %w", err)
		}
		if _, err := kv.Update(ctx, key, raw, entry.Revision()); err == nil {
			return nil
		} else if !errors.Is(err, jetstream.ErrKeyRevisionMismatch) {
			return fmt.Errorf("natsx: release staging usage: %w", err)
		}
	}
	return errors.New("natsx: staging usage release is contended")
}

func beginStagingFinalize(ctx context.Context, js jetstream.JetStream, bucket, id string) (uint64, bool, error) {
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return 0, false, err
	}
	key := stagingStateKey("finalize", bucket, id)
	entry, err := kv.Get(ctx, key)
	if err == nil {
		var fence stagingFenceRecord
		if err := json.Unmarshal(entry.Value(), &fence); err != nil {
			return 0, false, fmt.Errorf("natsx: decode finalize fence: %w", err)
		}
		if fence.State == stagingFenceStateCommitted {
			return entry.Revision(), true, nil
		}
		if fence.State != stagingFenceStateFinalizing {
			return 0, false, errStagingFenced
		}
		return entry.Revision(), false, nil
	}
	if !errors.Is(err, jetstream.ErrKeyNotFound) {
		return 0, false, fmt.Errorf("natsx: read finalize fence: %w", err)
	}
	raw, _ := json.Marshal(stagingFenceRecord{State: stagingFenceStateFinalizing, At: time.Now().UnixNano()})
	revision, err := kv.Create(ctx, key, raw)
	if err != nil {
		return 0, false, fmt.Errorf("natsx: create finalize fence: %w", err)
	}
	return revision, false, nil
}

func finishStagingFinalize(ctx context.Context, js jetstream.JetStream, bucket, id string, revision uint64) error {
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return err
	}
	key := stagingStateKey("finalize", bucket, id)
	raw, _ := json.Marshal(stagingFenceRecord{State: stagingFenceStateCommitted, At: time.Now().UnixNano()})
	if _, err := kv.Update(ctx, key, raw, revision); err != nil {
		return fmt.Errorf("natsx: commit finalize fence: %w", errStagingFenced)
	}
	if err := kv.Delete(ctx, key); err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
		return fmt.Errorf("natsx: clear finalize fence: %w", err)
	}
	return nil
}

func abandonStagingFinalize(ctx context.Context, js jetstream.JetStream, bucket, id string, revision uint64) {
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return
	}
	key := stagingStateKey("finalize", bucket, id)
	entry, err := kv.Get(ctx, key)
	if err != nil || entry.Revision() != revision {
		return
	}
	_ = kv.Delete(ctx, key)
}

// RetireStagingChunks atomically fences GC against finalization. If finalization
// commits first, retirement does nothing. If retirement wins, finalization's CAS
// cannot commit an acknowledged object. The live-reference check after fencing
// closes the other side of that interleaving.
func RetireStagingChunks(ctx context.Context, js jetstream.JetStream, bucket, id string, purge func() error) (bool, error) {
	referenced, err := StagingReferencedForGC(ctx, js, bucket, id)
	if err != nil || referenced {
		return false, err
	}
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return false, err
	}
	key := stagingStateKey("finalize", bucket, id)
	entry, err := kv.Get(ctx, key)
	switch {
	case err == nil:
		var fence stagingFenceRecord
		if err := json.Unmarshal(entry.Value(), &fence); err != nil {
			return false, fmt.Errorf("natsx: decode finalize fence for GC: %w", err)
		}
		if fence.State != stagingFenceStateFinalizing || time.Since(time.Unix(0, fence.At)) < 24*time.Hour {
			return false, nil
		}
		raw, _ := json.Marshal(stagingFenceRecord{State: "retiring", At: time.Now().UnixNano()})
		if _, err := kv.Update(ctx, key, raw, entry.Revision()); err != nil {
			return false, nil
		}
	case errors.Is(err, jetstream.ErrKeyNotFound):
		raw, _ := json.Marshal(stagingFenceRecord{State: "retiring", At: time.Now().UnixNano()})
		if _, err := kv.Create(ctx, key, raw); err != nil {
			return false, nil
		}
	default:
		return false, fmt.Errorf("natsx: read finalize fence for GC: %w", err)
	}
	referenced, err = StagingReferencedForGC(ctx, js, bucket, id)
	if err != nil {
		return false, err
	}
	if referenced {
		if err := kv.Delete(ctx, key); err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
			return false, fmt.Errorf("natsx: clear unused retirement fence: %w", err)
		}
		return false, nil
	}
	if err := purge(); err != nil {
		if clearErr := kv.Delete(ctx, key); clearErr != nil && !errors.Is(clearErr, jetstream.ErrKeyNotFound) {
			return false, errors.Join(err, clearErr)
		}
		return false, err
	}
	if err := kv.Delete(ctx, key); err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
		return true, fmt.Errorf("natsx: clear retirement fence: %w", err)
	}
	return true, nil
}
