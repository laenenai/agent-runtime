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
func StagingClaimRetirable(ctx context.Context, js jetstream.JetStream, bucket, tag string, now time.Time, grace time.Duration) (found, retirable bool, err error) {
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return false, false, err
	}
	key := stagingClaimKey(bucket, tag)
	entry, err := kv.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("natsx: read staging claim for GC: %w", err)
	}
	var record stagingClaimRecord
	if err := json.Unmarshal(entry.Value(), &record); err != nil {
		return false, false, fmt.Errorf("natsx: decode staging claim for GC: %w", err)
	}
	if !record.Live {
		return true, !now.Before(record.EndedAt.Add(grace)), nil
	}
	nodes, err := js.KeyValue(ctx, KVSandboxNodes)
	if err != nil {
		return true, false, fmt.Errorf("natsx: open node presence for staging GC: %w", err)
	}
	keys, err := nodes.Keys(ctx)
	if err != nil && !errors.Is(err, jetstream.ErrNoKeysFound) {
		return true, false, fmt.Errorf("natsx: list node presence for staging GC: %w", err)
	}
	var latest time.Time
	var nodeID string
	for _, node := range keys {
		if !ValidID(node) {
			continue
		}
		heartbeat, err := nodes.Get(ctx, node)
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			continue
		}
		if err != nil {
			return true, false, fmt.Errorf("natsx: read node presence for staging GC: %w", err)
		}
		var body struct {
			Sandboxes []struct {
				ID string `json:"id"`
			} `json:"sandboxes"`
		}
		if err := json.Unmarshal(heartbeat.Value(), &body); err != nil {
			// A node controls its own presence value. Malformed data from one
			// node must not prevent unrelated claims from being collected.
			continue
		}
		for _, sandbox := range body.Sandboxes {
			if sandbox.ID == record.SessionID && heartbeat.Created().After(latest) {
				latest, nodeID = heartbeat.Created(), node
			}
		}
	}
	if latest.IsZero() {
		latest = record.HeartbeatAt
	}
	if latest.IsZero() {
		// The claim is live in runtime state and has never been observed on a
		// node. Age cannot prove that its in-flight upload is abandoned.
		return true, false, nil
	}
	if latest != record.HeartbeatAt || (nodeID != "" && nodeID != record.NodeID) {
		record.HeartbeatAt = latest
		if nodeID != "" {
			record.NodeID = nodeID
		}
		raw, err := json.Marshal(record)
		if err != nil {
			return true, false, fmt.Errorf("natsx: encode staging heartbeat: %w", err)
		}
		if _, err := kv.Update(ctx, key, raw, entry.Revision()); err != nil {
			return true, false, fmt.Errorf("natsx: record staging heartbeat: %w", err)
		}
	}
	return true, !now.Before(latest.Add(sandboxNodesTTL + grace)), nil
}

// ReleaseRetiredStaging drops both liveness and usage after their chunks are gone.
func ReleaseRetiredStaging(ctx context.Context, js jetstream.JetStream, bucket, name, id string) error {
	if id == "" || !ValidID(id) {
		return nil
	}
	referenceErr := SetStagingReference(ctx, js, bucket, id, 0, false)
	usageErr := releaseStagingUsage(ctx, js, bucket, stagingSessionForObject(name), id)
	return errors.Join(referenceErr, usageErr)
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

// ReleaseStagingOrphan removes a purged ID from its usage record.
func ReleaseStagingOrphan(ctx context.Context, js jetstream.JetStream, bucket, session, id string) error {
	return releaseStagingUsage(ctx, js, bucket, session, id)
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
