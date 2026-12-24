package natsx

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	// DefaultStagingMaxAge bounds metadata-less chunks left by failed nodes.
	DefaultStagingMaxAge = time.Hour
	// DefaultWorkspaceMaxBytes is the NATS-level per-tenant disk ceiling.
	DefaultWorkspaceMaxBytes = int64(10 << 30)
)

// StagingLimits bounds one session's chunks and the age of unreferenced chunks.
type StagingLimits struct {
	MaxBytes   uint64
	MaxObjects int
	MaxAge     time.Duration
}

// StagingLimitsFromEnv reads STAGING_MAX_BYTES, STAGING_MAX_OBJECTS and
// STAGING_ORPHAN_MAX_AGE. Byte counts are integers; the age is a Go duration.
func StagingLimitsFromEnv() (StagingLimits, error) {
	limits := StagingLimits{MaxBytes: DefaultStagingMaxBytes, MaxObjects: DefaultStagingMaxObjects, MaxAge: DefaultStagingMaxAge}
	var err error
	if limits.MaxBytes, err = positiveEnvUint("STAGING_MAX_BYTES", limits.MaxBytes); err != nil {
		return StagingLimits{}, err
	}
	objects, err := positiveEnvBytes("STAGING_MAX_OBJECTS", int64(limits.MaxObjects))
	if err != nil {
		return StagingLimits{}, err
	}
	limits.MaxObjects = int(objects)
	if raw := os.Getenv("STAGING_ORPHAN_MAX_AGE"); raw != "" {
		limits.MaxAge, err = time.ParseDuration(raw)
		if err != nil {
			return StagingLimits{}, fmt.Errorf("natsx: STAGING_ORPHAN_MAX_AGE: %w", err)
		}
		if limits.MaxAge <= 0 {
			return StagingLimits{}, errors.New("natsx: STAGING_ORPHAN_MAX_AGE must be positive")
		}
	}
	return limits, nil
}

// WorkspaceMaxBytesFromEnv reads WORKSPACE_MAX_BYTES, the underlying
// ws-* stream's discard-new byte ceiling.
func WorkspaceMaxBytesFromEnv() (int64, error) {
	return positiveEnvBytes("WORKSPACE_MAX_BYTES", DefaultWorkspaceMaxBytes)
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
	js      jetstream.JetStream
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
	w := &chunkWriter{
		ctx: ctx, js: s.js, subject: "$O." + s.bucket + ".C." + id, buf: make([]byte, 0, workspaceChunkSize),
		hash: sha256.New(), staging: s.thread + "/" + s.generation + "/" + id,
	}
	if _, err := io.Copy(w, r); err != nil {
		return nil, err
	}
	if err := w.flush(ctx); err != nil {
		return nil, err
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
	if _, err := w.js.Publish(ctx, w.subject, w.buf); err != nil {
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

// FinalizeStaged verifies a node's immutable chunks before creating metadata,
// then replaces the current object through a JetStream object link. All deletes,
// overwrites and failed-verification purges use this runtime-side view.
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
	published, err := s.stagedIsCurrent(ctx, staged.Name, staged.Staging)
	if err != nil {
		return fmt.Errorf("natsx: inspect current staged pointer: %w", err)
	}
	if published {
		return s.cleanupSuperseded(ctx, staged.Staging)
	}
	fence, err := beginStagingFinalize(ctx, s.js, s.bucket, parts[2])
	if err != nil {
		return fmt.Errorf("natsx: begin staged finalization: %w", err)
	}
	if err := s.verifyChunks(ctx, s.bucket, parts[2], staged); err != nil {
		if errors.Is(err, ErrObjectDigest) {
			abandonStagingFinalize(context.WithoutCancel(ctx), s.js, s.bucket, parts[2], fence)
			// A lost acknowledgement can make a valid delivery look new on a
			// later attempt. Re-read before deleting anything: only a staging
			// set proven not to be current is safe to discard.
			published, currentErr := s.stagedIsCurrent(context.WithoutCancel(ctx), staged.Name, staged.Staging)
			if currentErr != nil {
				return err
			}
			if published {
				return s.cleanupSuperseded(ctx, staged.Staging)
			}
			s.discardStaged(context.WithoutCancel(ctx), staged.Staging, s.bucket, parts[2])
		}
		return err
	}
	session := stagingSessionTag(thread, generation)
	if _, err := updateStagingUsage(ctx, s.js, s.bucket, session, parts[2], staged.CipherBytes, s.staging, true); err != nil {
		abandonStagingFinalize(context.WithoutCancel(ctx), s.js, s.bucket, parts[2], fence)
		return err
	}
	if err := s.publishStaged(ctx, thread, staged, parts[2]); err != nil {
		return err
	}
	if err := finishStagingFinalize(ctx, s.js, s.bucket, parts[2], fence); err != nil {
		return fmt.Errorf("natsx: finish staged finalization: %w", err)
	}
	return nil
}

// stagedIsCurrent reports whether name already points at a metadata-bearing
// staging body. A false answer is returned with an error only when the server
// could not be inspected, so callers never infer "unreferenced" from an outage.
func (s *SealedStore) stagedIsCurrent(ctx context.Context, name, staging string) (bool, error) {
	current, err := s.store.GetInfo(ctx, name)
	if errors.Is(err, jetstream.ErrObjectNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if current.Deleted || current.Opts == nil || current.Opts.Link == nil ||
		current.Opts.Link.Bucket != s.bucket || current.Opts.Link.Name != staging {
		return false, nil
	}
	body, err := s.store.GetInfo(ctx, staging)
	if errors.Is(err, jetstream.ErrObjectNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return !body.Deleted, nil
}

func (s *SealedStore) verifyChunks(ctx context.Context, bucket, id string, staged *StagedObject) error {
	ctx, cancel := context.WithTimeout(ctx, stagedVerifyTimeout)
	defer cancel()
	h := sha256.New()
	var size uint64
	stream, err := s.js.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		return fmt.Errorf("natsx: open staged stream: %w", err)
	}
	sequence := uint64(1)
	subject := "$O." + bucket + ".C." + id
	for range staged.Chunks {
		msg, err := stream.GetMsg(ctx, sequence, jetstream.WithGetMsgSubject(subject))
		if errors.Is(err, jetstream.ErrMsgNotFound) {
			return ErrObjectDigest
		}
		if err != nil {
			return fmt.Errorf("natsx: read staged chunk: %w", err)
		}
		sequence = msg.Sequence + 1
		_, _ = h.Write(msg.Data)
		size += uint64(len(msg.Data))
	}
	if _, err := stream.GetMsg(ctx, sequence, jetstream.WithGetMsgSubject(subject)); err == nil {
		return ErrObjectDigest
	} else if !errors.Is(err, jetstream.ErrMsgNotFound) {
		return fmt.Errorf("natsx: finish staged chunks: %w", err)
	}
	if size != staged.CipherBytes {
		return ErrObjectDigest
	}
	got := objectDigest(h)
	if subtle.ConstantTimeCompare([]byte(got), []byte(staged.Digest)) != 1 {
		return ErrObjectDigest
	}
	return nil
}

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
	info     *jetstream.ObjectInfo
	closed   bool
}

func newDirectObjectReader(ctx context.Context, store *SealedStore, info *jetstream.ObjectInfo) (*directObjectReader, error) {
	if info.NUID == "" {
		return nil, jetstream.ErrBadObjectMeta
	}
	r := &directObjectReader{
		ctx: ctx, sequence: 1, subject: "$O." + store.bucket + ".C." + info.NUID,
		hash: sha256.New(), info: info,
	}
	if info.Size > 0 {
		stream, err := store.js.Stream(ctx, "OBJ_"+store.bucket)
		if err != nil {
			return nil, fmt.Errorf("natsx: open workspace chunks: %w", err)
		}
		r.stream = stream
	}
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
		if r.stream == nil {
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
		r.buf = msg.Data
		_, _ = r.hash.Write(msg.Data)
		r.size += uint64(len(msg.Data))
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *directObjectReader) finish() error {
	if r.size != r.info.Size {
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

func (s *SealedStore) publishStaged(ctx context.Context, thread string, staged *StagedObject, id string) error {
	key, err := s.ensureThreadKey(ctx, thread)
	if err != nil {
		return err
	}
	wrapped, err := encodeWrapped(key.wrapped)
	if err != nil {
		return err
	}
	var previous, previousNUID string
	legacy := false
	if old, err := s.store.GetInfo(ctx, staged.Name, jetstream.GetObjectInfoShowDeleted()); err == nil {
		if old.Opts != nil && old.Opts.Link != nil {
			previous = old.Opts.Link.Name
			body, bodyErr := s.store.GetInfo(ctx, previous, jetstream.GetObjectInfoShowDeleted())
			if bodyErr == nil {
				previousNUID = body.NUID
			} else if !errors.Is(bodyErr, jetstream.ErrObjectNotFound) {
				return fmt.Errorf("natsx: read previous workspace body: %w", bodyErr)
			}
		} else {
			previous, previousNUID, legacy = old.Name, old.NUID, true
		}
	} else if !errors.Is(err, jetstream.ErrObjectNotFound) {
		return fmt.Errorf("natsx: read current workspace object: %w", err)
	}
	metadata := map[string]string{
		metadataWrappedDEK: wrapped, metadataPlaintextSize: fmt.Sprintf("%d", staged.PlaintextBytes),
		metadataStaged: "1",
	}
	if !legacy && previous != "" && previous != staged.Staging {
		metadata[metadataSuperseded] = previous
	}
	if previousNUID != "" && previousNUID != id {
		metadata[metadataSupersededNUID] = previousNUID
	}
	meta := &jetstream.ObjectInfo{
		ObjectMeta: jetstream.ObjectMeta{Name: staged.Staging, Metadata: metadata},
		Bucket:     s.bucket, NUID: id, Size: staged.CipherBytes, Chunks: staged.Chunks, Digest: staged.Digest,
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("natsx: encode staged metadata: %w", err)
	}
	msg := nats.NewMsg("$O." + s.bucket + ".M." + base64.URLEncoding.EncodeToString([]byte(staged.Staging)))
	msg.Header.Set(jetstream.MsgRollup, jetstream.MsgRollupSubject)
	msg.Data = raw
	ack, err := s.js.PublishMsg(ctx, msg)
	if err != nil {
		return fmt.Errorf("natsx: publish staged metadata: %w", err)
	}
	info, err := s.store.GetInfo(ctx, staged.Staging)
	if err != nil {
		return fmt.Errorf("natsx: read staged metadata: %w", err)
	}
	if err := SetStagingReference(ctx, s.js, s.bucket, id, ack.Sequence, true); err != nil {
		return fmt.Errorf("natsx: index staged metadata: %w", err)
	}
	// Legacy ordinary objects stay readable until the pointer publish is
	// acknowledged or reconciled. Their chunks are purged afterward by NUID.
	if err := s.addCurrentLink(ctx, staged.Name, info, legacy); err != nil {
		published, currentErr := s.stagedIsCurrent(context.WithoutCancel(ctx), staged.Name, staged.Staging)
		if currentErr != nil {
			return fmt.Errorf("natsx: publish workspace pointer: %w", errors.Join(err, currentErr))
		}
		if !published {
			// Verified staging remains intact for the retry even when the server
			// definitively says no pointer exists. Only failed digest checks may
			// clean a staging set, and those also prove it is not current first.
			return fmt.Errorf("natsx: publish workspace pointer: %w", err)
		}
	}
	return s.cleanupSuperseded(ctx, staged.Staging)
}

func (s *SealedStore) addCurrentLink(ctx context.Context, name string, body *jetstream.ObjectInfo, replaceLegacy bool) error {
	if !replaceLegacy {
		_, err := s.store.AddLink(ctx, name, body)
		return err
	}
	link := &jetstream.ObjectInfo{
		ObjectMeta: jetstream.ObjectMeta{Name: name, Opts: &jetstream.ObjectMetaOptions{
			Link: &jetstream.ObjectLink{Bucket: s.bucket, Name: body.Name},
		}},
		Bucket: s.bucket, NUID: nuid.Next(),
	}
	raw, err := json.Marshal(link)
	if err != nil {
		return err
	}
	msg := nats.NewMsg("$O." + s.bucket + ".M." + base64.URLEncoding.EncodeToString([]byte(name)))
	msg.Header.Set(jetstream.MsgRollup, jetstream.MsgRollupSubject)
	msg.Data = raw
	_, err = s.js.PublishMsg(ctx, msg)
	return err
}

// cleanupSuperseded is stored with the new body so an acknowledged or uncertain
// publish can be retried without forgetting the body it replaced.
func (s *SealedStore) cleanupSuperseded(ctx context.Context, staging string) error {
	info, err := s.store.GetInfo(ctx, staging)
	if err != nil {
		return fmt.Errorf("natsx: inspect superseded body: %w", err)
	}
	previous := info.Metadata[metadataSuperseded]
	if previous != "" && previous != staging {
		old, err := s.store.GetInfo(ctx, previous, jetstream.GetObjectInfoShowDeleted())
		if err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
			return fmt.Errorf("natsx: inspect previous workspace body: %w", err)
		}
		if err == nil && !old.Deleted {
			if err := s.store.Delete(ctx, previous); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
				return fmt.Errorf("natsx: delete superseded workspace body: %w", err)
			}
		}
	}
	previousNUID := info.Metadata[metadataSupersededNUID]
	if previousNUID == "" {
		return nil
	}
	stream, err := s.js.Stream(ctx, "OBJ_"+s.bucket)
	if err != nil {
		return fmt.Errorf("natsx: open superseded chunks: %w", err)
	}
	if err := stream.Purge(ctx, jetstream.WithPurgeSubject("$O."+s.bucket+".C."+previousNUID)); err != nil {
		return fmt.Errorf("natsx: purge superseded workspace chunks: %w", err)
	}
	if err := ReleaseRetiredStaging(ctx, s.js, s.bucket, previous, previousNUID); err != nil {
		return fmt.Errorf("natsx: release superseded staging: %w", err)
	}
	return nil
}

func (s *SealedStore) discardStaged(ctx context.Context, name, bucket, id string) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.store.Delete(ctx, name); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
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
	if err := ReleaseRetiredStaging(ctx, s.js, bucket, name, id); err != nil {
		slog.Warn("natsx: staged usage cleanup failed; sweep will reconcile", "reason", "nats")
	}
}
