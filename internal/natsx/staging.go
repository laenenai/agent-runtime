package natsx

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nuid"

	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	workspaceChunkSize  = 128 * 1024
	maxStagedChunks     = 1 << 20
	stagedVerifyTimeout = 30 * time.Second

	// DefaultStagingMaxBytes bounds one claim's sealed staging bytes.
	DefaultStagingMaxBytes = uint64(1 << 30)
	// DefaultStagingMaxObjects bounds one claim's immutable chunk bodies.
	DefaultStagingMaxObjects = 64
	// DefaultStagingGracePeriod protects chunks after their claim or node stops
	// being live. It is never an age limit for a live claim's upload.
	DefaultStagingGracePeriod = 15 * time.Minute
	// DefaultWorkspaceMaxBytes is the NATS-level per-tenant finalized-data ceiling.
	DefaultWorkspaceMaxBytes = int64(10 << 30)
	// DefaultStagingBucketMaxBytes bounds one tenant's separate staging bucket.
	DefaultStagingBucketMaxBytes = int64(4 << 30)
)

// Tests shorten this package default to exercise cleanup cancellation without
// changing the public store contract.
var stagedCleanupTimeout = 30 * time.Second

// StagingLimits bounds one claim's chunks and the post-liveness grace period.
type StagingLimits struct {
	MaxBytes    uint64
	MaxObjects  int
	GracePeriod time.Duration
}

// StagingLimitsFromEnv reads STAGING_MAX_BYTES, STAGING_MAX_OBJECTS and
// STAGING_GRACE_PERIOD. Byte counts are integers; grace is a Go duration.
func StagingLimitsFromEnv() (StagingLimits, error) {
	limits := StagingLimits{MaxBytes: DefaultStagingMaxBytes, MaxObjects: DefaultStagingMaxObjects, GracePeriod: DefaultStagingGracePeriod}
	var err error
	if limits.MaxBytes, err = positiveEnvUint("STAGING_MAX_BYTES", limits.MaxBytes); err != nil {
		return StagingLimits{}, err
	}
	objects, err := positiveEnvBytes("STAGING_MAX_OBJECTS", int64(limits.MaxObjects))
	if err != nil {
		return StagingLimits{}, err
	}
	limits.MaxObjects = int(objects)
	if raw := os.Getenv("STAGING_GRACE_PERIOD"); raw != "" {
		limits.GracePeriod, err = time.ParseDuration(raw)
		if err != nil {
			return StagingLimits{}, fmt.Errorf("natsx: STAGING_GRACE_PERIOD: %w", err)
		}
		if limits.GracePeriod <= 0 {
			return StagingLimits{}, errors.New("natsx: STAGING_GRACE_PERIOD must be positive")
		}
	}
	return limits, nil
}

// WorkspaceMaxBytesFromEnv reads WORKSPACE_MAX_BYTES, the underlying
// ws-* stream's discard-new byte ceiling.
func WorkspaceMaxBytesFromEnv() (int64, error) {
	return positiveEnvBytes("WORKSPACE_MAX_BYTES", DefaultWorkspaceMaxBytes)
}

// StagingBucketMaxBytesFromEnv reads STAGING_BUCKET_MAX_BYTES, the independent
// NATS-level discard-new ceiling for one tenant's stage-* stream.
func StagingBucketMaxBytesFromEnv() (int64, error) {
	return positiveEnvBytes("STAGING_BUCKET_MAX_BYTES", DefaultStagingBucketMaxBytes)
}

func positiveEnvUint(name string, fallback uint64) (uint64, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("natsx: %s: %w", name, err)
	}
	if value == 0 {
		return 0, fmt.Errorf("natsx: %s must be positive", name)
	}
	return value, nil
}

func positiveEnvBytes(name string, fallback int64) (int64, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("natsx: %s: %w", name, err)
	}
	if value <= 0 {
		return 0, fmt.Errorf("natsx: %s must be positive", name)
	}
	return value, nil
}

// StagedObject identifies the immutable chunk set behind a node result. Digest
// is JetStream's native SHA-256 over the sealed bytes. PlaintextBytes is only a
// reporting hint; decryption still authenticates every sealed frame.
type StagedObject struct {
	Name           string `json:"name"`
	Staging        string `json:"staging"`
	Digest         string `json:"digest"`
	Chunks         uint32 `json:"chunks"`
	CipherBytes    uint64 `json:"cipher_bytes"`
	PlaintextBytes int64  `json:"plaintext_bytes"`
}

// ErrObjectDigest rejects chunks that do not match the digest and size claimed
// by a node result. It carries neither the digest nor any object content.
var ErrObjectDigest = errors.New("natsx: staged object digest does not match")

// ErrStagingQuota refuses a result after its claim exceeded the runtime's
// staging byte or object bound. It carries no object name or chunk content.
var ErrStagingQuota = errors.New("natsx: staged object quota exceeded")

type chunkWriter struct {
	ctx     context.Context
	pub     *verifiedAckPublisher
	subject string
	buf     []byte
	hash    hash.Hash
	chunks  uint32
	size    uint64
	staging string
}

func stagingSessionTag(thread, generation string) string {
	digest := sha256.Sum256([]byte(thread + "\x00" + generation))
	return hex.EncodeToString(digest[:8])
}

func stagingID(thread, generation string) string {
	return stagingSessionTag(thread, generation) + "_" + nuid.Next()
}

func validStagingID(thread, generation, id string) bool {
	// Pre-tag nodes wrote ordinary 22-character NUIDs. In-flight results and
	// rolling upgrades must remain finalizable; the sweep treats them as unscoped.
	if len(id) == 22 && ValidID(id) {
		return true
	}
	tag, ok := StagingSessionKey(id)
	return ok && tag == stagingSessionTag(thread, generation)
}

// StagingSessionKey returns the non-reversible claim tag embedded in a staged
// chunk ID. The sweep aggregates those tags without logging a thread or claim.
func StagingSessionKey(id string) (string, bool) {
	if len(id) != 16+1+22 || id[16] != '_' || !ValidID(id) {
		return "", false
	}
	if _, err := hex.DecodeString(id[:16]); err != nil {
		return "", false
	}
	return id[:16], true
}

func (s *SealedStore) stageChunks(ctx context.Context, r io.Reader) (*StagedObject, error) {
	if s.generation == "" {
		return nil, fmt.Errorf("natsx: workspace generation: %w", ErrInvalidID)
	}
	id := stagingID(s.thread, s.generation)
	// The staged uploads use the same checked-ack publisher as VerifiedPut:
	// every chunk publish is acknowledged before the staged object is
	// reported. The node's permissions are unchanged — it still publishes
	// only chunk messages to its own staging subjects.
	pub, err := newVerifiedAckPublisher(s.js, s.stagingBucket)
	if err != nil {
		return nil, err
	}
	defer pub.close()
	w := &chunkWriter{
		ctx: ctx, pub: pub, subject: "$O." + s.stagingBucket + ".C." + id, buf: make([]byte, 0, workspaceChunkSize),
		hash: sha256.New(), staging: s.thread + "/" + s.generation + "/" + id,
	}
	if _, err := io.Copy(w, r); err != nil {
		return nil, err
	}
	if err := w.flush(ctx); err != nil {
		return nil, err
	}
	// Every chunk must be acknowledged before the staged object exists for
	// the runtime: a result that claims chunks the stream may not hold is
	// refused at finalize, and failing here keeps the claim retryable.
	if _, err := pub.drain(ctx); err != nil {
		return nil, fmt.Errorf("publish workspace chunk: %w", err)
	}
	return &StagedObject{
		Staging: w.staging, Digest: objectDigest(w.hash), Chunks: w.chunks, CipherBytes: w.size,
	}, nil
}

func (w *chunkWriter) Write(p []byte) (int, error) {
	original := len(p)
	for len(p) > 0 {
		space := workspaceChunkSize - len(w.buf)
		n := min(space, len(p))
		w.buf = append(w.buf, p[:n]...)
		p = p[n:]
		if len(w.buf) == workspaceChunkSize {
			if err := w.flush(w.ctx); err != nil {
				return 0, err
			}
		}
	}
	return original, nil
}

func (w *chunkWriter) flush(ctx context.Context) error {
	if len(w.buf) == 0 {
		return nil
	}
	if err := w.pub.publish(ctx, &nats.Msg{Subject: w.subject, Data: w.buf}); err != nil {
		return fmt.Errorf("publish workspace chunk: %w", err)
	}
	_, _ = w.hash.Write(w.buf)
	w.size += uint64(len(w.buf))
	w.chunks++
	w.buf = w.buf[:0]
	return nil
}

func objectDigest(h hash.Hash) string {
	return "SHA-256=" + base64.URLEncoding.EncodeToString(h.Sum(nil))
}

// FinalizeStaged authenticates a node's private chunks while the runtime copies
// them through an ordinary workspace ObjectStore.Put. Nodes never write ws-*
// chunks or metadata; only the acknowledged runtime copy becomes visible.
func (s *SealedStore) FinalizeStaged(ctx context.Context, tenantKey tenancy.Key, thread, generation string, staged *StagedObject) error {
	if s.km == nil {
		return ErrKeyManagerRequired
	}
	if staged == nil {
		return fmt.Errorf("natsx: staged object: %w", ErrInvalidObjectName)
	}
	if err := s.checkTarget(tenantKey, thread, staged.Name); err != nil {
		return err
	}
	parts := strings.Split(staged.Staging, "/")
	if generation == "" || !ValidID(generation) || len(parts) != 3 || parts[0] != thread || parts[1] != generation || !validStagingID(thread, generation, parts[2]) {
		return fmt.Errorf("natsx: staged object generation: %w", ErrInvalidID)
	}
	if staged.PlaintextBytes < 0 || staged.Chunks > maxStagedChunks {
		return ErrObjectDigest
	}
	fence, committed, err := beginStagingFinalize(ctx, s.js, s.stagingBucket, parts[2])
	if err != nil {
		return fmt.Errorf("natsx: begin staged finalization: %w", err)
	}
	published, err := s.stagedIsCurrent(ctx, staged.Name, staged.Staging)
	if err != nil {
		return fmt.Errorf("natsx: inspect current staged object: %w", err)
	}
	if committed && !published {
		return fmt.Errorf("natsx: committed staged object is not current: %w", errStagingFenced)
	}
	if !published {
		session := stagingSessionTag(thread, generation)
		if _, err := updateStagingUsage(ctx, s.js, s.stagingBucket, session, parts[2], staged.CipherBytes, s.staging, true); err != nil {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stagedCleanupTimeout)
			defer cancel()
			abandonStagingFinalize(cleanupCtx, s.js, s.stagingBucket, parts[2], fence)
			return err
		}
		copyCtx, cancel := context.WithTimeout(ctx, stagedVerifyTimeout)
		err = s.copyStaged(copyCtx, thread, staged, parts[2])
		cancel()
		if err != nil {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stagedCleanupTimeout)
			defer cancel()
			// A lost acknowledgement may have completed the copy. Never let a
			// conflicting duplicate erase that visible object or fail its retry.
			published, currentErr := s.stagedIsCurrent(cleanupCtx, staged.Name, staged.Staging)
			if currentErr != nil {
				return errors.Join(err, currentErr)
			}
			if !published {
				if !errors.Is(err, ErrObjectDigest) {
					return err
				}
				// The refusal is about to purge this claim's staged chunks and
				// release its reserved quota, so its durable release intent
				// comes first: a backlog that refuses the intent, or a crash
				// after the purge, would otherwise leave the reservation with
				// no chunks and no retry key, and the quota would leak for
				// good. An intent that cannot be written fails the whole
				// refusal transiently — the digest verdict stays unreported,
				// so no caller can cache it as final — and a redelivery
				// retries once the intent can be recorded.
				if intentErr := PrepareStagingRelease(cleanupCtx, s.js, s.stagingBucket, session, parts[2]); intentErr != nil {
					return fmt.Errorf("natsx: record refused staging release intent: %w", intentErr)
				}
				abandonStagingFinalize(cleanupCtx, s.js, s.stagingBucket, parts[2], fence)
				s.discardStaged(cleanupCtx, staged.Staging, s.stagingBucket, parts[2], true)
				return err
			}
		}
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stagedCleanupTimeout)
	defer cancel()
	if err := s.purgeRetiredChunks(cleanupCtx, staged.Name); err != nil {
		return err
	}
	// releaseUsage=false is the invariant: the usage now lives on the ws object, so there is nothing to release and nothing a crash can lose; leftover staging chunks after a crash are handled by stagedIsCurrent plus the liveness sweep.
	s.discardStaged(cleanupCtx, staged.Staging, s.stagingBucket, parts[2], false)
	if err := finishStagingFinalize(cleanupCtx, s.js, s.stagingBucket, parts[2], fence); err != nil {
		return fmt.Errorf("natsx: finish staged finalization: %w", err)
	}
	return nil
}

// stagedIsCurrent recognizes a copy whose acknowledgement was lost before the
// staging chunks were purged. The source ID, rather than caller-supplied digest
// fields, authenticates the duplicate delivery against the completed object.
func (s *SealedStore) stagedIsCurrent(ctx context.Context, name, staging string) (bool, error) {
	current, err := s.store.GetInfo(ctx, name)
	if errors.Is(err, jetstream.ErrObjectNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if current.Deleted || current.Metadata[metadataStagedSource] != staging {
		return false, nil
	}
	// The meta alone is not proof of a completed copy: a copy whose chunks
	// the stream dropped reads as unfinished here, so a redelivery re-copies
	// it instead of trusting the meta — even if the hollow copy's own
	// rollback failed halfway.
	if err := verifyStoredObject(ctx, s.js, s.bucket, current); err != nil {
		if errors.Is(err, ErrPutIncomplete) {
			return false, nil
		}
		return false, fmt.Errorf("natsx: inspect current staged object: %w", err)
	}
	return true, nil
}

func (s *SealedStore) copyStaged(ctx context.Context, thread string, staged *StagedObject, id string) error {
	key, err := s.ensureThreadKey(ctx, thread)
	if err != nil {
		return err
	}
	wrapped, err := encodeWrapped(key.wrapped)
	if err != nil {
		return err
	}
	source := &jetstream.ObjectInfo{
		Bucket: s.stagingBucket, NUID: id, Size: staged.CipherBytes, Chunks: staged.Chunks, Digest: staged.Digest,
	}
	r, err := newDirectObjectReaderBucket(ctx, s, s.stagingBucket, source)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	meta := jetstream.ObjectMeta{Name: staged.Name, Metadata: map[string]string{
		metadataWrappedDEK: wrapped, metadataPlaintextSize: strconv.FormatInt(staged.PlaintextBytes, 10),
		metadataStagedSource: staged.Staging,
	}}
	previous, err := s.store.GetInfo(ctx, staged.Name, jetstream.GetObjectInfoShowDeleted())
	if err == nil && (previous.Opts == nil || previous.Opts.Link == nil) && previous.NUID != "" {
		meta.Metadata[metadataRetiredNUID] = previous.NUID
		if previousSource := previous.Metadata[metadataStagedSource]; previousSource != "" {
			// Retain the replaced claim binding until its usage release succeeds;
			// a retry after a lost cleanup acknowledgement must not forget it.
			meta.Metadata[metadataRetiredStagedSource] = previousSource
		}
	} else if err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
		return fmt.Errorf("natsx: inspect replaced workspace object: %w", err)
	}
	// VerifiedPut commits the new meta under the compare-and-set, and only
	// then retires the replaced version through the step below: the
	// replaced claim's durable release intent must be recorded before its
	// chunks are destroyed, and the replaced version must survive until the
	// new meta commits — the ordering that makes an interrupted overwrite
	// retryable instead of destructive.
	retire := func(rctx context.Context, _ string) error {
		return s.purgeRetiredChunks(rctx, staged.Name)
	}
	_, _, err = VerifiedPut(ctx, s.js, s.bucket, meta, r, WithVerifiedRetire(retire))
	if err != nil {
		if errors.Is(err, ErrObjectDigest) {
			return ErrObjectDigest
		}
		return fmt.Errorf("natsx: copy staged object: %w", err)
	}
	return nil
}

func (s *SealedStore) purgeRetiredChunks(ctx context.Context, name string) error {
	current, err := s.store.GetInfo(ctx, name)
	if errors.Is(err, jetstream.ErrObjectNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("natsx: inspect retired chunks: %w", err)
	}
	previousSource := current.Metadata[metadataRetiredStagedSource]
	previousParts := strings.Split(previousSource, "/")
	replaceRelease := len(previousParts) == 3
	id := current.Metadata[metadataRetiredNUID]
	if replaceRelease {
		// The purge below destroys the retired body's chunk set, and the next
		// overwrite of this object can drop the marker that carries this
		// binding, so the replaced claim's durable release intent comes first:
		// a backlog refusal fails the finalize before anything is purged, and
		// a crash after the purge leaves the sweep a retry key instead of a
		// quota leaked for good. The intent names the retired chunk subject
		// itself, so a replay rolls that purge forward even after a later
		// overwrite has replaced the marker and no metadata names the retired
		// chunks anymore.
		guard := stagingReleaseGuard{Bucket: s.stagingBucket, Name: previousSource, NUID: previousParts[2]}
		if ValidID(id) {
			guard = stagingReleaseGuard{Bucket: s.bucket, Name: name, NUID: id}
		}
		if err := prepareRetiredStagingRelease(ctx, s.js, s.stagingBucket, previousSource, previousParts[2], guard); err != nil {
			return fmt.Errorf("natsx: record overwritten staging release intent: %w", err)
		}
	}
	if id != "" && id != current.NUID {
		stream, err := s.js.Stream(ctx, "OBJ_"+s.bucket)
		if err != nil {
			return fmt.Errorf("natsx: open retired chunks: %w", err)
		}
		if err := stream.Purge(ctx, jetstream.WithPurgeSubject("$O."+s.bucket+".C."+id)); err != nil {
			return fmt.Errorf("natsx: purge retired chunks: %w", err)
		}
		// Keep the marker: replacing metadata through a plain-object request can
		// unlink its chunks. Repeating this subject purge is idempotent and cannot
		// touch the current object's different NUID.
	}
	if replaceRelease {
		if err := ReleaseRetiredStaging(ctx, s.js, s.stagingBucket, previousSource, previousParts[2]); err != nil {
			return fmt.Errorf("natsx: release overwritten staging quota: %w", err)
		}
	}
	return nil
}

// The reader below performs the only staged verification pass as it streams into Put.
// directObjectReader reads an object's chunks without creating a consumer.
// Besides avoiding consumer-delete rights on nodes, its explicit size/digest
// check preserves ObjectStore.Get's integrity check at end of stream.
type directObjectReader struct {
	ctx      context.Context
	stream   jetstream.Stream
	subject  string
	sequence uint64
	buf      []byte
	hash     hash.Hash
	size     uint64
	chunks   uint32
	info     *jetstream.ObjectInfo
	closed   bool
}

func newDirectObjectReader(ctx context.Context, store *SealedStore, info *jetstream.ObjectInfo) (*directObjectReader, error) {
	return newDirectObjectReaderBucket(ctx, store, store.bucket, info)
}

func newDirectObjectReaderBucket(ctx context.Context, store *SealedStore, bucket string, info *jetstream.ObjectInfo) (*directObjectReader, error) {
	if info.NUID == "" {
		return nil, jetstream.ErrBadObjectMeta
	}
	r := &directObjectReader{
		ctx: ctx, sequence: 1, subject: "$O." + bucket + ".C." + info.NUID,
		hash: sha256.New(), info: info,
	}
	stream, err := store.js.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		return nil, fmt.Errorf("natsx: open workspace chunks: %w", err)
	}
	r.stream = stream
	return r, nil
}

func (r *directObjectReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(r.buf) == 0 {
		if r.stream == nil || r.chunks > r.info.Chunks {
			r.stream = nil
			return 0, r.finish()
		}
		msg, err := r.stream.GetMsg(r.ctx, r.sequence, jetstream.WithGetMsgSubject(r.subject))
		if errors.Is(err, jetstream.ErrMsgNotFound) {
			r.stream = nil
			return 0, r.finish()
		}
		if err != nil {
			return 0, fmt.Errorf("natsx: read workspace chunk: %w", err)
		}
		r.sequence = msg.Sequence + 1
		r.chunks++
		r.buf = msg.Data
		_, _ = r.hash.Write(msg.Data)
		r.size += uint64(len(msg.Data))
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *directObjectReader) finish() error {
	if r.chunks != r.info.Chunks || r.size != r.info.Size {
		return ErrObjectDigest
	}
	got := objectDigest(r.hash)
	if subtle.ConstantTimeCompare([]byte(got), []byte(r.info.Digest)) != 1 {
		return ErrObjectDigest
	}
	return io.EOF
}

func (r *directObjectReader) Close() error {
	r.closed = true
	r.buf = nil
	return nil
}

// New writes are ordinary objects; legacy workspace links remain read-compatible.
// A releaseUsage caller must durably record the pending-release intent before
// this purge: once the chunks are gone, that intent is the only remaining
// evidence that the claim's reserved quota still needs releasing.
func (s *SealedStore) discardStaged(ctx context.Context, name, bucket, id string, releaseUsage bool) {
	if err := s.stagingStore.Delete(ctx, name); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
		slog.Warn("natsx: staged metadata cleanup failed; sweep will retry", "reason", "nats")
	}
	if id == "" {
		return
	}
	stream, err := s.js.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		slog.Warn("natsx: staged chunk cleanup failed; sweep will retry", "reason", "nats")
		return
	}
	if err := stream.Purge(ctx, jetstream.WithPurgeSubject("$O."+bucket+".C."+id)); err != nil {
		slog.Warn("natsx: staged chunk purge failed; sweep will retry", "reason", "nats")
	}
	if releaseUsage {
		if err := ReleaseRetiredStaging(ctx, s.js, bucket, name, id); err != nil {
			slog.Warn("natsx: staged usage cleanup failed; sweep will reconcile", "reason", "nats")
		}
	}
}
