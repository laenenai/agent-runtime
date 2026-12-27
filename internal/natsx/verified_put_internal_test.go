package natsx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// This file pins natsx.VerifiedPut itself: the checked-ack chunk publisher,
// the stored-count verification, the compare-and-set meta commit and the
// retire-after-commit ordering. Every test here drives the writer directly
// against the raw nats.go object store so the assertions never depend on the
// runtime paths that route through it.

// armVerifiedAckWait shortens the publisher's per-drain ack wait so a
// missing-ack failure surfaces in milliseconds instead of the production
// bound. The previous value is restored on cleanup.
func armVerifiedAckWait(t *testing.T, wait time.Duration) {
	t.Helper()
	previous := verifiedAckWait
	verifiedAckWait = wait
	t.Cleanup(func() { verifiedAckWait = previous })
}

// armVerifiedReplyDrop installs a reply-path drop: the second chunk publish
// of the next VerifiedPut goes out without its reply subject, so the server
// ingests the chunk but no acknowledgement can ever come back — a publish
// the caller cannot prove was accepted. It returns the disarm function and
// the subject whose reply was dropped, so the test can also assert the
// refused write purged its own chunks.
func armVerifiedReplyDrop(t *testing.T) (disarm func(), dropped *string) {
	t.Helper()
	previous := verifiedPublishTestHook
	chunks := 0
	subject := ""
	verifiedPublishTestHook = func(m *nats.Msg) {
		if !isChunkSubject(m.Subject) {
			return
		}
		chunks++
		if chunks == 2 {
			m.Reply = ""
			subject = m.Subject
		}
	}
	disarm = func() { verifiedPublishTestHook = previous }
	t.Cleanup(disarm)
	return disarm, &subject
}

// isChunkSubject reports whether subject is one object version's chunk
// subject, "$O.<bucket>.C.<nuid>", rather than a meta subject.
func isChunkSubject(subject string) bool {
	return strings.HasPrefix(subject, "$O.") && strings.Contains(subject, ".C.")
}

// chunkSubjectID returns the NUID of a chunk subject, or "" for any other
// shape.
func chunkSubjectID(subject string) string {
	if !isChunkSubject(subject) {
		return ""
	}
	_, id, found := strings.Cut(subject, ".C.")
	if !found || strings.Contains(id, ".") {
		return ""
	}
	return id
}

// verifiedPayload builds a deterministic payload of exactly n bytes.
func verifiedPayload(seed string, n int) []byte {
	payload := bytes.Repeat([]byte(seed), n/len(seed)+1)
	return payload[:n]
}

// objectDigestOf is the digest the object format records for payload.
func objectDigestOf(payload []byte) string {
	h := sha256.New()
	_, _ = h.Write(payload)
	return objectDigest(h)
}

// TestVerifiedAckPublisherDrainsAfterRefusal proves that a refused publish
// does not make drain return while another publish is still in flight. The
// caller purges a refused write's chunks as soon as drain returns, so an early
// return can purge first and leave the later acknowledged chunk orphaned.
func TestVerifiedAckPublisherDrainsAfterRefusal(t *testing.T) {
	p := &verifiedAckPublisher{acks: make(chan *nats.Msg, 2), inflight: 2}
	p.acks <- &nats.Msg{Data: []byte(`{"error":{"code":429,"err_code":10167,"description":"too many requests"}}`)}
	p.acks <- &nats.Msg{Data: []byte(`{"stream":"OBJ_workspace","seq":2}`)}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	_, err := p.drain(ctx)
	var apiErr *jetstream.APIError
	if !errors.As(err, &apiErr) || apiErr.ErrorCode != 10167 {
		t.Fatalf("drain error = %v, want the server's 10167 refusal", err)
	}
	if got := p.outstanding(); got != 0 {
		t.Fatalf("drain returned with %d publishes still in flight", got)
	}
	if got := len(p.acks); got != 0 {
		t.Fatalf("drain left %d acknowledgements unconsumed", got)
	}
}

// TestVerifiedPutMissingChunkAckFails is the missing-ack contract: a chunk
// publish whose acknowledgement never arrives — even though the chunk itself
// reached the stream — must fail the whole write, publish no meta, and leave
// the previous version intact and readable. The mutation "skip the ack
// check" lets this write succeed and turns this test red.
func TestVerifiedPutMissingChunkAckFails(t *testing.T) {
	env := newPutVerifyEnv(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	armVerifiedAckWait(t, 250*time.Millisecond)
	bucket := env.wsBucketName()
	const name = "uploads/missing-ack"

	previous := verifiedPayload("previous-version", 40<<10)
	if _, _, err := VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(previous)); err != nil {
		t.Fatalf("write previous version: %v", err)
	}

	_, dropped := armVerifiedReplyDrop(t)
	payload := verifiedPayload("missing-ack", 300<<10)
	info, _, err := VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(payload))
	if !errors.Is(err, ErrPutUnacknowledged) {
		t.Fatalf("write with a missing chunk ack = %v, want ErrPutUnacknowledged", err)
	}
	if info != nil {
		t.Fatalf("failed write returned object info: %+v", info)
	}

	// No meta was published: the current meta is still the previous
	// version's, and it reads back whole — the raw store's Get verifies the
	// digest itself at end of stream.
	raw := env.rawStore(t, bucket)
	current, gerr := raw.GetInfo(ctx, name)
	if gerr != nil {
		t.Fatalf("the failed write removed the object: %v", gerr)
	}
	if current.Size != uint64(len(previous)) || current.Chunks == 0 || current.Digest == "" {
		t.Fatalf("the failed write replaced the object: %d bytes, %d chunks", current.Size, current.Chunks)
	}
	got, rerr := raw.GetBytes(ctx, name)
	if rerr != nil {
		t.Fatalf("read previous version after the failed write: %v", rerr)
	}
	if !bytes.Equal(got, previous) {
		t.Fatalf("previous version = %d bytes, want the stored %d", len(got), len(previous))
	}

	// The refused write purged only its own chunks.
	id := chunkSubjectID(*dropped)
	if id == "" {
		t.Fatal("test bug: the reply drop named no chunk subject")
	}
	if held := env.storedChunkMessages(t, bucket, id); held != 0 {
		t.Fatalf("the refused write left %d of its own chunk messages behind", held)
	}
}

// TestVerifiedPutOverwriteFailureKeepsPrevious is the overwrite contract
// behind the review's data-loss finding: a new write that fails mid-way —
// here a copy whose chunks the stream does not hold — must leave the
// previous version readable with the right digest, because nothing retires
// it before the new meta commits. The mutation "purge the previous version
// before the meta commit" turns this test red.
func TestVerifiedPutOverwriteFailureKeepsPrevious(t *testing.T) {
	env := newPutVerifyEnv(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bucket := env.wsBucketName()
	const name = "uploads/overwrite-failure"

	previous := verifiedPayload("previous-version", 300<<10)
	prevInfo, _, err := VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(previous))
	if err != nil {
		t.Fatalf("write previous version: %v", err)
	}

	// The new write's chunks vanish between publish and the count check:
	// the hollow object the lab's dropped publishes left behind.
	disarm := armPutVerifyHook(t, bucket)
	payload := verifiedPayload("hollow-overwrite", 300<<10)
	_, _, err = VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(payload))
	if !errors.Is(err, ErrPutIncomplete) {
		t.Fatalf("hollow overwrite = %v, want ErrPutIncomplete", err)
	}
	disarm()

	raw := env.rawStore(t, bucket)
	current, gerr := raw.GetInfo(ctx, name)
	if gerr != nil {
		t.Fatalf("the failed overwrite removed the object: %v", gerr)
	}
	if current.NUID != prevInfo.NUID {
		t.Fatalf("the failed overwrite replaced the meta: nuid %q, want the previous %q", current.NUID, prevInfo.NUID)
	}
	if current.Digest != prevInfo.Digest {
		t.Fatalf("the previous version's digest changed: %q, want %q", current.Digest, prevInfo.Digest)
	}
	got, rerr := raw.GetBytes(ctx, name)
	if rerr != nil {
		t.Fatalf("read previous version after the failed overwrite: %v", rerr)
	}
	if !bytes.Equal(got, previous) {
		t.Fatalf("previous version = %d bytes, want the stored %d", len(got), len(previous))
	}
}

// TestVerifiedPutConcurrentWriters is the missing concurrent-writer test: two
// VerifiedPuts on one name with the same baseline must produce exactly one
// committed winner; the loser learns a conflict, purges only its own chunks,
// and the winner reads back intact through nats.go. The barrier holds each
// writer's first chunk publish until both have read the same baseline, so
// the CAS — not timing — decides. The mutation "drop the CAS header" lets
// both writes commit and turns this test red.
func TestVerifiedPutConcurrentWriters(t *testing.T) {
	env := newPutVerifyEnv(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bucket := env.wsBucketName()
	const name = "uploads/concurrent"

	previous := verifiedPublishTestHook
	var barrier sync.WaitGroup
	barrier.Add(2)
	var mu sync.Mutex
	seen := make(map[string]bool)
	verifiedPublishTestHook = func(m *nats.Msg) {
		if !isChunkSubject(m.Subject) {
			return
		}
		mu.Lock()
		first := !seen[m.Subject]
		seen[m.Subject] = true
		mu.Unlock()
		if first {
			barrier.Done()
			barrier.Wait()
		}
	}
	t.Cleanup(func() { verifiedPublishTestHook = previous })

	first := verifiedPayload("writer-one", 300<<10)
	second := verifiedPayload("writer-two", 300<<10)
	type result struct {
		info *jetstream.ObjectInfo
		err  error
	}
	out := make(chan result, 2)
	for _, payload := range [][]byte{first, second} {
		go func(payload []byte) {
			info, _, err := VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(payload))
			out <- result{info: info, err: err}
		}(payload)
	}

	var winner *jetstream.ObjectInfo
	var winnerPayload []byte
	conflicts := 0
	for range 2 {
		res := <-out
		switch {
		case res.err == nil:
			if winner != nil {
				t.Fatal("both concurrent writes committed; the CAS did not guard the meta")
			}
			winner = res.info
			winnerPayload = second
			if res.info.Digest == objectDigestOf(first) {
				winnerPayload = first
			}
		case errors.Is(res.err, ErrPutConflict):
			conflicts++
		default:
			t.Fatalf("concurrent write failed with a non-conflict error: %v", res.err)
		}
	}
	if winner == nil || conflicts != 1 {
		t.Fatalf("concurrent writes: %d winners, %d conflicts; want exactly one of each", len([]*jetstream.ObjectInfo{winner}), conflicts)
	}

	// The winner reads back whole through nats.go's own reader, which
	// verifies the digest at end of stream, and the meta names it.
	raw := env.rawStore(t, bucket)
	got, rerr := raw.GetBytes(ctx, name)
	if rerr != nil {
		t.Fatalf("read the winning object: %v", rerr)
	}
	if !bytes.Equal(got, winnerPayload) {
		t.Fatalf("the winning object = %d bytes, want the winner's %d bytes", len(got), len(winnerPayload))
	}
	current, gerr := raw.GetInfo(ctx, name)
	if gerr != nil || current.NUID != winner.NUID {
		t.Fatalf("the winning meta = %+v (%v), want nuid %q", current, gerr, winner.NUID)
	}
	// The name holds exactly one meta message: the rollup replaced nothing,
	// because the loser never published a meta.
	if held := env.storedMetaMessages(t, bucket, name); held != 1 {
		t.Fatalf("the object name holds %d meta messages, want 1", held)
	}
}

// storedMetaMessages counts the meta messages the stream holds for one
// object name.
func (e *putVerifyEnv) storedMetaMessages(t *testing.T, bucket, name string) uint64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := e.js.Stream(ctx, "OBJ_"+bucket)
	if err != nil {
		t.Fatal(err)
	}
	subject := objectMetaSubject(bucket, name)
	info, err := stream.Info(ctx, jetstream.WithSubjectFilter(subject))
	if err != nil {
		t.Fatal(err)
	}
	return info.State.Subjects[subject]
}

// TestVerifiedPutRetireFailureStillSucceeds pins the post-commit retire
// tolerance (put_verify.go, step 5): the retire step runs only after the new
// meta committed, so its failure must never fail the write — the new object
// is committed and whole either way, the replaced version's chunks stay as
// garbage for the sweep, and the failure is recorded as a WARN for the
// operator. The mutation "make retireCommitted return its error" turns this
// test red.
func TestVerifiedPutRetireFailureStillSucceeds(t *testing.T) {
	env := newPutVerifyEnv(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bucket := env.wsBucketName()
	const name = "uploads/retire-failure"

	// Capture the WARN the tolerance records; the reason label only, never
	// a chunk subject or object name.
	var logs bytes.Buffer
	previousLog := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLog) })

	previous := verifiedPayload("previous-version", 300<<10)
	prevInfo, _, err := VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(previous))
	if err != nil {
		t.Fatalf("write previous version: %v", err)
	}

	retired := ""
	retire := func(_ context.Context, previousNUID string) error {
		retired = previousNUID
		return errors.New("injected retire failure")
	}
	payload := verifiedPayload("retire-failure", 300<<10)
	info, _, err := VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(payload), WithVerifiedRetire(retire))
	if err != nil {
		t.Fatalf("VerifiedPut = %v, want success despite the failed retire", err)
	}

	// The retire step ran, with the replaced version's NUID.
	if retired != prevInfo.NUID {
		t.Fatalf("the retire step ran for %q, want the previous version's NUID %q", retired, prevInfo.NUID)
	}
	// The committed object reads back intact through nats.go's own reader,
	// which verifies the digest at end of stream.
	raw := env.rawStore(t, bucket)
	got, rerr := raw.GetBytes(ctx, name)
	if rerr != nil {
		t.Fatalf("read the committed object: %v", rerr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("committed object = %d bytes, want the written %d", len(got), len(payload))
	}
	current, gerr := raw.GetInfo(ctx, name)
	if gerr != nil || current.NUID != info.NUID {
		t.Fatalf("committed meta = %+v (%v), want nuid %q", current, gerr, info.NUID)
	}
	// The replaced version's chunks stay as garbage for the sweep: the
	// failed retire purged nothing of them.
	if held := env.storedChunkMessages(t, bucket, prevInfo.NUID); held != uint64(prevInfo.Chunks) {
		t.Fatalf("the failed retire left %d of the replaced version's %d chunks", held, prevInfo.Chunks)
	}

	// The failure was recorded once, as a WARN with the reason label only.
	log := logs.String()
	if strings.Count(log, "natsx: retired object chunk cleanup failed; sweep will retry") != 1 {
		t.Fatalf("the failed retire recorded %d WARN lines, want exactly one:\n%s", strings.Count(log, "natsx: retired object chunk cleanup failed; sweep will retry"), log)
	}
	if !strings.Contains(log, "reason=nats") {
		t.Fatalf("the WARN did not carry its reason label:\n%s", log)
	}
}

// TestVerifiedPutFormatMatchesNatsGo pins the wire format: an object
// VerifiedPut writes must be readable by nats.go's own Get and GetInfo with
// a matching digest, and an object nats.go wrote must be readable by this
// package's direct reader — the rolling-upgrade contract, because objects
// written before this writer exists keep being read after it ships.
func TestVerifiedPutFormatMatchesNatsGo(t *testing.T) {
	env := newPutVerifyEnv(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bucket := env.wsBucketName()

	// VerifiedPut → nats.go's reader.
	const name = "uploads/format"
	payload := verifiedPayload("format-compat", 300<<10)
	info, _, err := VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{
		Name: name, Metadata: map[string]string{"ar-wrapped-dek": "test"},
	}, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("write with VerifiedPut: %v", err)
	}
	raw := env.rawStore(t, bucket)
	got, rerr := raw.GetBytes(ctx, name)
	if rerr != nil {
		t.Fatalf("nats.go read of a VerifiedPut object: %v", rerr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("nats.go read = %d bytes, want %d", len(got), len(payload))
	}
	stored, gerr := raw.GetInfo(ctx, name)
	if gerr != nil {
		t.Fatalf("nats.go GetInfo of a VerifiedPut object: %v", gerr)
	}
	if stored.NUID != info.NUID || stored.Size != uint64(len(payload)) ||
		stored.Chunks != info.Chunks || stored.Digest != info.Digest {
		t.Fatalf("nats.go GetInfo = nuid %q size %d chunks %d, writer said nuid %q size %d chunks %d",
			stored.NUID, stored.Size, stored.Chunks, info.NUID, info.Size, info.Chunks)
	}

	// nats.go's writer → this package's direct reader.
	const legacy = "uploads/legacy"
	legacyPayload := verifiedPayload("legacy-object", 200<<10)
	if _, err := raw.Put(ctx, jetstream.ObjectMeta{Name: legacy}, bytes.NewReader(legacyPayload)); err != nil {
		t.Fatalf("write with nats.go: %v", err)
	}
	legacyInfo, lerr := raw.GetInfo(ctx, legacy)
	if lerr != nil {
		t.Fatal(lerr)
	}
	reader, derr := newDirectObjectReaderBucket(ctx, env.core, bucket, legacyInfo)
	if derr != nil {
		t.Fatalf("open the direct reader on a nats.go object: %v", derr)
	}
	read, rerr := io.ReadAll(reader)
	if cerr := reader.Close(); rerr == nil {
		rerr = cerr
	}
	if rerr != nil {
		t.Fatalf("direct read of a nats.go object: %v", rerr)
	}
	if !bytes.Equal(read, legacyPayload) {
		t.Fatalf("direct read of a nats.go object = %d bytes, want %d", len(read), len(legacyPayload))
	}
}
