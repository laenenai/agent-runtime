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
)

const stagingFenceStateFinalizing = "finalizing"

var errStagingFenced = errors.New("natsx: staged object is fenced")

type stagingUsageEntry struct {
	Size     uint64 `json:"size"`
	Reserved bool   `json:"reserved"`
}

type stagingUsageRecord struct {
	Objects map[string]stagingUsageEntry `json:"objects"`
}

type stagingFenceRecord struct {
	State string `json:"state"`
	At    int64  `json:"at"`
}

type stagingReferenceRecord struct {
	Sequence uint64 `json:"sequence"`
	Live     bool   `json:"live"`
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
	var record stagingUsageRecord
	if err := json.Unmarshal(entry.Value(), &record); err != nil {
		return false, fmt.Errorf("natsx: decode staging usage binding: %w", err)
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
			if err := json.Unmarshal(entry.Value(), &record); err != nil {
				return false, fmt.Errorf("natsx: decode staging usage: %w", err)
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

func beginStagingFinalize(ctx context.Context, js jetstream.JetStream, bucket, id string) (uint64, error) {
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return 0, err
	}
	key := stagingStateKey("finalize", bucket, id)
	entry, err := kv.Get(ctx, key)
	if err == nil {
		var fence stagingFenceRecord
		if err := json.Unmarshal(entry.Value(), &fence); err != nil {
			return 0, fmt.Errorf("natsx: decode finalize fence: %w", err)
		}
		if fence.State != stagingFenceStateFinalizing {
			return 0, errStagingFenced
		}
		return entry.Revision(), nil
	}
	if !errors.Is(err, jetstream.ErrKeyNotFound) {
		return 0, fmt.Errorf("natsx: read finalize fence: %w", err)
	}
	raw, _ := json.Marshal(stagingFenceRecord{State: stagingFenceStateFinalizing, At: time.Now().UnixNano()})
	revision, err := kv.Create(ctx, key, raw)
	if err != nil {
		return 0, fmt.Errorf("natsx: create finalize fence: %w", err)
	}
	return revision, nil
}

func finishStagingFinalize(ctx context.Context, js jetstream.JetStream, bucket, id string, revision uint64) error {
	kv, err := stagingKV(ctx, js)
	if err != nil {
		return err
	}
	key := stagingStateKey("finalize", bucket, id)
	raw, _ := json.Marshal(stagingFenceRecord{State: "committed", At: time.Now().UnixNano()})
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
