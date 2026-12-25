package natsx

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// A "successful" object-store Put can be hollow. The lab measured a 500 MiB
// staged finalize whose ws chunk publishes the server dropped while the
// ingest queue was full (2026-12-25, pn55): the object's meta still recorded
// the intended size and chunk count, the chunks were gone, and the finalize
// reported success — after which the staging purge destroyed the only
// remaining copy. Whether the drop is surfaced to the publisher depends on
// versions, timing and the server's reply path, so this package treats every
// runtime-side Put into an object store as unproven until it has compared
// the published meta against what the stream actually holds.

// ErrPutIncomplete refuses an object-store Put whose success acknowledgement
// did not leave the object's chunks in the stream. It is transient by
// construction: the caller has changed nothing durable (the partial object is
// rolled back, the staged chunks stay intact), so a retry — the bridge's
// redelivery — is always safe and never cached as a verdict about the data.
// It carries no bucket, object name, NUID or size.
var ErrPutIncomplete = errors.New("natsx: object store put is incomplete")

// putVerifyRollbackTimeout bounds the removal of a hollow object's remains.
// The caller is already returning the failure; this only caps the cleanup.
const putVerifyRollbackTimeout = 10 * time.Second

// putVerifyTestHook runs between an object-store Put and its fail-safe
// verification. Production never sets it; tests use it to delete the object's
// chunk messages so the verification sees exactly the hollow object the lab
// incident produced.
var putVerifyTestHook func(ctx context.Context, js jetstream.JetStream, bucket string, info *jetstream.ObjectInfo)

// objectChunkSubject is the subject one object version's chunk messages are
// stored under.
func objectChunkSubject(bucket, nuid string) string {
	return "$O." + bucket + ".C." + nuid
}

// verifyStoredObject is the fail-safe check behind every runtime-side
// object-store Put. It compares the chunk count the Put's meta claims with
// the number of messages the stream actually holds under the object's chunk
// subject, read through one subject-filtered stream info: no read-back of the
// data itself. The per-subject answer the server returns is the message count
// (StreamState.Subjects); per-subject byte totals are not part of it, so the
// count is the fail-safe comparison.
//
// A mismatch is recorded (metric and WARN, reason only) and refused with
// ErrPutIncomplete. A stream info that cannot be read is returned as an
// ordinary error: the object is not known broken, so nothing is rolled back
// and the caller retries.
func verifyStoredObject(ctx context.Context, js jetstream.JetStream, bucket string, info *jetstream.ObjectInfo) error {
	if info == nil || !ValidID(info.NUID) || !ValidID(bucket) {
		return fmt.Errorf("natsx: verify stored object: %w", ErrInvalidID)
	}
	if putVerifyTestHook != nil {
		putVerifyTestHook(ctx, js, bucket, info)
	}
	stream, err := js.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		return fmt.Errorf("natsx: open object stream for verify: %w", err)
	}
	subject := objectChunkSubject(bucket, info.NUID)
	sinfo, err := stream.Info(ctx, jetstream.WithSubjectFilter(subject))
	if err != nil {
		return fmt.Errorf("natsx: read stored object chunks: %w", err)
	}
	if held := sinfo.State.Subjects[subject]; held != uint64(info.Chunks) {
		telemetry.NewPutVerifyFailedCounter(nil).Add(ctx, telemetry.PutVerifyChunkCount)
		slog.Warn("natsx: object store put verification failed", "reason", string(telemetry.PutVerifyChunkCount))
		return ErrPutIncomplete
	}
	return nil
}

// verifyStoredPut runs the fail-safe verification after one object-store Put
// and, when the stream does not hold what the meta claims, rolls the partial
// object back: the hollow NUID's chunk messages are purged (the object
// store's own Put does the same on its error paths) and the meta that points
// at them is removed — unless a newer version has replaced it meanwhile, in
// which case the newer object is left alone. The error is ErrPutIncomplete,
// wrapped with the rollback's error when the rollback itself failed: the
// caller retries either way, and the redelivery's own verification refuses
// to treat a surviving hollow object as completed.
func verifyStoredPut(ctx context.Context, js jetstream.JetStream, store jetstream.ObjectStore, bucket, name string, info *jetstream.ObjectInfo) error {
	err := verifyStoredObject(ctx, js, bucket, info)
	if err == nil || !errors.Is(err, ErrPutIncomplete) {
		return err
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), putVerifyRollbackTimeout)
	defer cancel()
	if rerr := rollbackIncompleteObject(rctx, js, store, bucket, name, info.NUID); rerr != nil {
		return errors.Join(err, fmt.Errorf("natsx: roll back incomplete object: %w", rerr))
	}
	return err
}

// rollbackIncompleteObject removes one hollow object's remains. It is
// idempotent: purging an absent chunk subject and deleting an absent meta are
// both fine to repeat.
func rollbackIncompleteObject(ctx context.Context, js jetstream.JetStream, store jetstream.ObjectStore, bucket, name, nuid string) error {
	if !ValidID(nuid) || !ValidID(bucket) || !validObjectName(name) {
		return fmt.Errorf("natsx: roll back incomplete object: %w", ErrInvalidID)
	}
	stream, err := js.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		return fmt.Errorf("natsx: open object stream for rollback: %w", err)
	}
	if err := stream.Purge(ctx, jetstream.WithPurgeSubject(objectChunkSubject(bucket, nuid))); err != nil {
		return fmt.Errorf("natsx: purge incomplete object chunks: %w", err)
	}
	current, err := store.GetInfo(ctx, name, jetstream.GetObjectInfoShowDeleted())
	if errors.Is(err, jetstream.ErrObjectNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("natsx: inspect incomplete object: %w", err)
	}
	if current.Deleted || current.NUID != nuid {
		// The meta is already gone, or a newer version replaced this one;
		// neither may be disturbed.
		return nil
	}
	if err := store.Delete(ctx, name); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
		return fmt.Errorf("natsx: remove incomplete object meta: %w", err)
	}
	return nil
}
