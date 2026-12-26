package natsx

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// This file pins the resolve of an ambiguous meta commit (put_verify.go,
// step 4): an error or a missing reply on the meta publish can hide a
// commit the server already made, so the writer must decide from the stream
// before anything is purged. Purging on the failure alone is how a
// committed object's only chunks were destroyed — the hollow object the lab
// incident (2026-12-25, pn55) left behind.

// isMetaPublishSubject reports whether subject is one object name's meta
// subject ("$O.<bucket>.M.<name>"), the commit publish of a verified write.
func isMetaPublishSubject(subject string) bool {
	return strings.HasPrefix(subject, "$O.") && strings.Contains(subject, ".M.")
}

// armVerifiedMetaReplyDrop drops the reply subject of the next verified
// write's meta publish: the server ingests and commits the meta while its
// writer can never see the acknowledgement — the lost-commit-ack class. It
// records the NUID whose chunks that write published, so the test can assert
// what the writer did to them.
func armVerifiedMetaReplyDrop(t *testing.T) (disarm func(), ownNUID *string) {
	t.Helper()
	previous := verifiedPublishTestHook
	armed := true
	id := ""
	verifiedPublishTestHook = func(m *nats.Msg) {
		if isChunkSubject(m.Subject) {
			if seen := chunkSubjectID(m.Subject); seen != "" {
				id = seen
			}
			return
		}
		if !armed || !isMetaPublishSubject(m.Subject) {
			return
		}
		armed = false
		m.Reply = ""
	}
	disarm = func() {
		armed = false
		verifiedPublishTestHook = previous
	}
	t.Cleanup(disarm)
	return disarm, &id
}

// armVerifiedMetaRejection makes the next verified write's meta publish
// carry a compare-and-set sequence no stream state can satisfy, so the
// server itself rejects the commit with its wrong-last-sequence refusal —
// the error a concurrent writer that wins the race produces — while the
// reply subject stays intact for the refusal to arrive on. It records the
// NUID whose chunks that write published.
func armVerifiedMetaRejection(t *testing.T) (disarm func(), ownNUID *string) {
	t.Helper()
	previous := verifiedPublishTestHook
	armed := true
	id := ""
	verifiedPublishTestHook = func(m *nats.Msg) {
		if isChunkSubject(m.Subject) {
			if seen := chunkSubjectID(m.Subject); seen != "" {
				id = seen
			}
			return
		}
		if !armed || !isMetaPublishSubject(m.Subject) {
			return
		}
		armed = false
		m.Header.Set(jetstream.ExpectedLastSubjSeqHeader, "4294967290")
	}
	disarm = func() {
		armed = false
		verifiedPublishTestHook = previous
	}
	t.Cleanup(disarm)
	return disarm, &id
}

// resolveFaultJS wraps one JetStream context so the meta-commit resolve's
// stream read can fail on demand: every stream the wrapper hands out fails
// GetLastMsgForSubject on a meta subject once, after the publish hook arms
// it — the read that would otherwise decide whether the commit happened.
// The fault and the hook run in the verified writer's own goroutine, so
// the flag needs no lock.
type resolveFaultJS struct {
	jetstream.JetStream
	failMetaRead bool
}

func (j *resolveFaultJS) Stream(ctx context.Context, name string) (jetstream.Stream, error) {
	stream, err := j.JetStream.Stream(ctx, name)
	if err != nil {
		return nil, err
	}
	return &resolveFaultStream{Stream: stream, owner: j}, nil
}

type resolveFaultStream struct {
	jetstream.Stream
	owner *resolveFaultJS
}

func (s *resolveFaultStream) GetLastMsgForSubject(ctx context.Context, subject string) (*jetstream.RawStreamMsg, error) {
	if s.owner.failMetaRead && isMetaPublishSubject(subject) {
		s.owner.failMetaRead = false
		return nil, errors.New("injected meta read failure")
	}
	return s.Stream.GetLastMsgForSubject(ctx, subject)
}

// armVerifiedMetaDropUnreadableResolve drops the next verified write's meta
// reply AND makes the resolve's read of the current meta fail: the writer
// lost the commit's acknowledgement and cannot read the stream to decide
// whether the commit happened. It records the NUID whose chunks that write
// published.
func armVerifiedMetaDropUnreadableResolve(t *testing.T, faults *resolveFaultJS) (disarm func(), ownNUID *string) {
	t.Helper()
	previous := verifiedPublishTestHook
	armed := true
	id := ""
	verifiedPublishTestHook = func(m *nats.Msg) {
		if isChunkSubject(m.Subject) {
			if seen := chunkSubjectID(m.Subject); seen != "" {
				id = seen
			}
			return
		}
		if !armed || !isMetaPublishSubject(m.Subject) {
			return
		}
		armed = false
		m.Reply = ""
		faults.failMetaRead = true
	}
	disarm = func() {
		armed = false
		verifiedPublishTestHook = previous
	}
	t.Cleanup(disarm)
	return disarm, &id
}

// TestVerifiedPutLostMetaAckResolvesCommit is the committed-object guard: a
// meta publish whose acknowledgement is lost while the server commits it
// must resolve to success — the object reads back intact, the reported
// sequence is the committed meta's, and the previous version is retired.
// The mutation "purge on any meta error" — the behavior this writer had
// before the resolve — destroys the committed object's only chunks and
// turns this test red.
func TestVerifiedPutLostMetaAckResolvesCommit(t *testing.T) {
	env := newPutVerifyEnv(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	armVerifiedAckWait(t, 250*time.Millisecond)
	bucket := env.wsBucketName()
	const name = "uploads/lost-meta-ack"

	previous := verifiedPayload("previous-version", 300<<10)
	prevInfo, _, err := VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(previous))
	if err != nil {
		t.Fatalf("write previous version: %v", err)
	}

	disarm, _ := armVerifiedMetaReplyDrop(t)
	payload := verifiedPayload("lost-meta-ack", 300<<10)
	info, seq, err := VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(payload))
	disarm()
	if err != nil {
		t.Fatalf("write whose meta acknowledgement was lost: %v", err)
	}

	// The committed object reads back intact through nats.go's own reader,
	// which verifies the digest at end of stream, and the meta names this
	// write.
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

	// The reported sequence is the committed meta's stream sequence.
	stream, serr := env.js.Stream(ctx, "OBJ_"+bucket)
	if serr != nil {
		t.Fatal(serr)
	}
	msg, merr := stream.GetLastMsgForSubject(ctx, objectMetaSubject(bucket, name))
	if merr != nil {
		t.Fatal(merr)
	}
	if seq != msg.Sequence {
		t.Fatalf("reported sequence = %d, want the committed meta's %d", seq, msg.Sequence)
	}

	// The previous version was retired once the commit proved durable.
	if held := env.storedChunkMessages(t, bucket, prevInfo.NUID); held != 0 {
		t.Fatalf("the resolved commit left %d retired chunk messages behind", held)
	}
}

// TestVerifiedPutRejectedMetaPurgesOwnChunks pins the other side of the
// resolve: a meta the server itself rejects — the wrong-last-sequence
// refusal of a lost compare-and-set race — did not commit, so only the
// refused write's own chunks are purged and the previous version stays
// intact. The mutation "skip the purge of a refused write's own chunks"
// turns this test red.
func TestVerifiedPutRejectedMetaPurgesOwnChunks(t *testing.T) {
	env := newPutVerifyEnv(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bucket := env.wsBucketName()
	const name = "uploads/rejected-meta"

	previous := verifiedPayload("previous-version", 300<<10)
	prevInfo, _, err := VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(previous))
	if err != nil {
		t.Fatalf("write previous version: %v", err)
	}

	disarm, own := armVerifiedMetaRejection(t)
	payload := verifiedPayload("rejected-meta", 300<<10)
	info, _, err := VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(payload))
	disarm()
	if !errors.Is(err, ErrPutConflict) {
		t.Fatalf("rejected meta = %v, want ErrPutConflict", err)
	}
	if info != nil {
		t.Fatalf("refused write returned object info: %+v", info)
	}
	if *own == "" {
		t.Fatal("test bug: the rejected write named no chunk id")
	}
	if held := env.storedChunkMessages(t, bucket, *own); held != 0 {
		t.Fatalf("the refused write left %d of its own chunk messages behind", held)
	}

	// The previous version is intact and reads back whole.
	raw := env.rawStore(t, bucket)
	current, gerr := raw.GetInfo(ctx, name)
	if gerr != nil || current.NUID != prevInfo.NUID {
		t.Fatalf("rejected meta replaced the object: %+v (%v), want nuid %q", current, gerr, prevInfo.NUID)
	}
	got, rerr := raw.GetBytes(ctx, name)
	if rerr != nil {
		t.Fatalf("read previous version: %v", rerr)
	}
	if !bytes.Equal(got, previous) {
		t.Fatalf("previous version = %d bytes, want the stored %d", len(got), len(previous))
	}
}

// TestVerifiedPutUnresolvedMetaPurgesNothing is the resolve's fail-safe:
// when the meta's acknowledgement is lost AND the stream cannot be read to
// decide whether the commit happened, nothing is purged — the chunks stay
// as garbage bounded by the bucket's TTL and the sweeps — and the error
// stays transient so the redelivery retries.
func TestVerifiedPutUnresolvedMetaPurgesNothing(t *testing.T) {
	env := newPutVerifyEnv(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	armVerifiedAckWait(t, 250*time.Millisecond)
	bucket := env.wsBucketName()
	const name = "uploads/unresolved-meta"

	previous := verifiedPayload("previous-version", 300<<10)
	prevInfo, _, err := VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(previous))
	if err != nil {
		t.Fatalf("write previous version: %v", err)
	}

	faults := &resolveFaultJS{JetStream: env.js}
	disarm, own := armVerifiedMetaDropUnreadableResolve(t, faults)
	payload := verifiedPayload("unresolved-meta", 300<<10)
	info, _, err := VerifiedPut(ctx, faults, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(payload))
	disarm()
	if !errors.Is(err, ErrPutUnacknowledged) {
		t.Fatalf("unresolved meta commit = %v, want the transient ErrPutUnacknowledged", err)
	}
	if info != nil {
		t.Fatalf("unresolved write returned object info: %+v", info)
	}
	if *own == "" {
		t.Fatal("test bug: the unresolved write named no chunk id")
	}

	// Nothing was purged: every chunk this write published is still in the
	// stream — garbage if the commit never happened, the committed object
	// itself if it did — and the previous version is untouched.
	wantChunks := uint64((len(payload) + workspaceChunkSize - 1) / workspaceChunkSize)
	if held := env.storedChunkMessages(t, bucket, *own); held != wantChunks {
		t.Fatalf("the unresolved write's chunks: %d remain, want all %d", held, wantChunks)
	}
	if held := env.storedChunkMessages(t, bucket, prevInfo.NUID); held != uint64(prevInfo.Chunks) {
		t.Fatalf("the unresolved write touched the previous version: %d of %d chunks remain", held, prevInfo.Chunks)
	}
}
