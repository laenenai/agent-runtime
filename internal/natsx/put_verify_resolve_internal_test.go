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
//
// The deciding read must also be leader-handled. nats.go serves
// Stream.GetLastMsgForSubject through $JS.API.DIRECT.GET on every object
// stream (they are all created with AllowDirect), and on a replicated
// stream any replica may answer that path from its own state: an R3
// follower that has not seen the just-committed meta answers with the
// replaced version's record, or with none at all — indistinguishable from
// "the commit never happened", and exactly the answer whose purge destroys
// the committed object's only chunks. The resolve therefore reads through
// $JS.API.STREAM.MSG.GET.<stream>, which the stream's leader alone answers.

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

// armVerifiedResolveRecorder records every JetStream API subject the
// resolve's deciding read requests, so a test can prove the resolve used
// the leader-handled $JS.API.STREAM.MSG.GET.<stream> and never the
// replica-answered $JS.API.DIRECT.GET. The previous seam is restored on
// cleanup; the recorder itself changes no behaviour.
func armVerifiedResolveRecorder(t *testing.T) (disarm func(), requested func() []string) {
	t.Helper()
	previous := verifiedResolveRequest
	var subjects []string
	verifiedResolveRequest = func(ctx context.Context, nc *nats.Conn, subj string, data []byte) (*nats.Msg, error) {
		subjects = append(subjects, subj)
		return previous(ctx, nc, subj, data)
	}
	var once bool
	disarm = func() {
		if !once {
			once = true
			verifiedResolveRequest = previous
		}
	}
	t.Cleanup(disarm)
	return disarm, func() []string { return subjects }
}

// directFaultJS wraps one JetStream context so its streams answer
// GetLastMsgForSubject — the read nats.go serves through
// $JS.API.DIRECT.GET on every object stream — with the answer a lagging
// replica holds once the new version's meta has committed: the replaced
// version's record, or none at all. The fault is armed by the meta publish
// itself, so the writer's earlier baseline read still sees the truth. Every
// other operation passes through to the real server. The resolve must never
// consult this path; the hook, the fault flag and the resolve all run in the
// verified writer's own goroutine, so the state needs no lock.
type directFaultJS struct {
	jetstream.JetStream
	armed bool
	// empty selects which stale answer the replica gives: no record at all
	// (true) or the replaced version's record (false).
	empty bool
	stale *jetstream.RawStreamMsg
}

func (j *directFaultJS) Stream(ctx context.Context, name string) (jetstream.Stream, error) {
	stream, err := j.JetStream.Stream(ctx, name)
	if err != nil {
		return nil, err
	}
	return &directFaultStream{Stream: stream, owner: j}, nil
}

type directFaultStream struct {
	jetstream.Stream
	owner *directFaultJS
}

func (s *directFaultStream) GetLastMsgForSubject(ctx context.Context, subject string) (*jetstream.RawStreamMsg, error) {
	if s.owner.armed && isMetaPublishSubject(subject) {
		if s.owner.empty {
			return nil, jetstream.ErrMsgNotFound
		}
		return s.owner.stale, nil
	}
	return s.Stream.GetLastMsgForSubject(ctx, subject)
}

// armVerifiedMetaReplyDropStaleDirect drops the next verified write's meta
// reply and, at that same moment, freezes the wrapper's direct-path answer
// at its pre-commit state. It records the NUID whose chunks that write
// published.
func armVerifiedMetaReplyDropStaleDirect(t *testing.T, faults *directFaultJS) (disarm func(), ownNUID *string) {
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
		faults.armed = true
	}
	disarm = func() {
		armed = false
		faults.armed = false
		verifiedPublishTestHook = previous
	}
	t.Cleanup(disarm)
	return disarm, &id
}

// armVerifiedMetaDropUnreadableResolve drops the next verified write's meta
// reply AND makes the resolve's leader-handled read fail: the writer lost
// the commit's acknowledgement and cannot read the stream to decide whether
// the commit happened. It records the NUID whose chunks that write
// published. The hook and the fault run in the verified writer's own
// goroutine, so the flag needs no lock.
func armVerifiedMetaDropUnreadableResolve(t *testing.T) (disarm func(), ownNUID *string) {
	t.Helper()
	previousRequest := verifiedResolveRequest
	previousHook := verifiedPublishTestHook
	failRead := false
	armed := true
	id := ""
	verifiedResolveRequest = func(ctx context.Context, nc *nats.Conn, subj string, data []byte) (*nats.Msg, error) {
		if failRead {
			failRead = false
			return nil, errors.New("injected leader read failure")
		}
		return previousRequest(ctx, nc, subj, data)
	}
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
		failRead = true
	}
	disarm = func() {
		armed = false
		failRead = false
		verifiedPublishTestHook = previousHook
		verifiedResolveRequest = previousRequest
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

// TestVerifiedPutResolveReadsThroughTheLeader is the review's
// critical fix: the resolve must decide from a leader-handled read, never
// from the direct path a lagging replica can answer. The meta reply is
// dropped after the server committed it, and the direct path is frozen at
// its pre-commit answer — the replaced version's record, or no record at
// all. Switching the resolve back to Stream.GetLastMsgForSubject makes the
// frozen answer decide, purges the committed object's only chunks, and
// turns this test red; the recorder proves no $JS.API.DIRECT.GET request
// was made at all.
func TestVerifiedPutResolveReadsThroughTheLeader(t *testing.T) {
	for _, fault := range []struct {
		name  string
		empty bool
	}{
		{name: "stale meta record", empty: false},
		{name: "no meta record", empty: true},
	} {
		t.Run(fault.name, func(t *testing.T) {
			env := newPutVerifyEnv(t, 0)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			armVerifiedAckWait(t, 250*time.Millisecond)
			bucket := env.wsBucketName()
			const name = "uploads/leader-resolve"

			previous := verifiedPayload("previous-version", 300<<10)
			prevInfo, _, err := VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(previous))
			if err != nil {
				t.Fatalf("write previous version: %v", err)
			}
			// Freeze what a lagging replica still holds once the new
			// version's meta commits: the replaced version's record.
			stream, serr := env.js.Stream(ctx, "OBJ_"+bucket)
			if serr != nil {
				t.Fatal(serr)
			}
			stale, merr := stream.GetLastMsgForSubject(ctx, objectMetaSubject(bucket, name))
			if merr != nil {
				t.Fatal(merr)
			}

			faults := &directFaultJS{JetStream: env.js, empty: fault.empty, stale: stale}
			stopRecord, requested := armVerifiedResolveRecorder(t)
			disarm, _ := armVerifiedMetaReplyDropStaleDirect(t, faults)
			payload := verifiedPayload("leader-resolve", 300<<10)
			info, seq, err := VerifiedPut(ctx, faults, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(payload))
			disarm()
			stopRecord()
			if err != nil {
				t.Fatalf("write resolved through the direct read: %v", err)
			}

			// The committed object reads back intact through nats.go's own
			// reader, which verifies the digest at end of stream.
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
			committed, merr := stream.GetLastMsgForSubject(ctx, objectMetaSubject(bucket, name))
			if merr != nil {
				t.Fatal(merr)
			}
			if seq != committed.Sequence {
				t.Fatalf("reported sequence = %d, want the committed meta's %d", seq, committed.Sequence)
			}
			// The previous version was retired once the commit proved durable.
			if held := env.storedChunkMessages(t, bucket, prevInfo.NUID); held != 0 {
				t.Fatalf("the resolved commit left %d retired chunk messages behind", held)
			}

			// The resolve read the leader-handled form — exactly one request
			// to $JS.API.STREAM.MSG.GET.<stream> — and no direct-get at all.
			subjects := requested()
			want := "$JS.API.STREAM.MSG.GET.OBJ_" + bucket
			if len(subjects) != 1 || subjects[0] != want {
				t.Fatalf("the resolve requested %v, want exactly [%s]", subjects, want)
			}
			for _, subject := range subjects {
				if strings.Contains(subject, "DIRECT.GET") {
					t.Fatalf("the resolve used the direct get subject %q", subject)
				}
			}
		})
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

	disarm, own := armVerifiedMetaDropUnreadableResolve(t)
	payload := verifiedPayload("unresolved-meta", 300<<10)
	info, _, err := VerifiedPut(ctx, env.js, bucket, jetstream.ObjectMeta{Name: name}, bytes.NewReader(payload))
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
