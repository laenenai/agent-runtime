package heldstate_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// hollowHeldJS simulates the hollow held-state write: the held bucket's
// stream answers the stored-count verification with no chunk messages at
// all, which is the state the lab incident produced — a meta that claims
// chunks the stream does not hold. The lie is one-shot: only the next
// verified write is refused, and no actual data is destroyed, so the
// continuation the refused write was replacing stays readable.
type hollowHeldJS struct {
	jetstream.JetStream
	armed atomic.Bool
}

type hollowHeldStream struct {
	jetstream.Stream
	owner *hollowHeldJS
}

func (j *hollowHeldJS) Stream(ctx context.Context, name string) (jetstream.Stream, error) {
	stream, err := j.JetStream.Stream(ctx, name)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(name, "OBJ_held-") {
		return &hollowHeldStream{Stream: stream, owner: j}, nil
	}
	return stream, nil
}

// Info answers the verified write's stored-count verification with an empty
// bucket once: every chunk subject holds no messages, so the object the
// write is about to commit would be hollow.
func (s *hollowHeldStream) Info(ctx context.Context, opts ...jetstream.StreamInfoOpt) (*jetstream.StreamInfo, error) {
	info, err := s.Stream.Info(ctx, opts...)
	if err != nil {
		return nil, err
	}
	if s.owner.armed.CompareAndSwap(true, false) {
		subjects := make(map[string]uint64, len(info.State.Subjects))
		for subject, count := range info.State.Subjects {
			if strings.Contains(subject, ".C.") {
				continue
			}
			subjects[subject] = count
		}
		info.State.Subjects = subjects
	}
	return info, nil
}

// TestPutHollowWriteFailsAndKeepsContinuation: a held-state write that would
// commit a hollow object must fail and leave the continuation it was
// overwriting claimable — never lost to a half-written replacement.
func TestPutHollowWriteFailsAndKeepsContinuation(t *testing.T) {
	_, js := testenv.NATS(t)
	faults := &hollowHeldJS{JetStream: js}
	f := newFixtureOn(t, faults, testenv.Keys(t), "iss-a", "tenant-1")
	now := time.Unix(1_800_000_000, 0)
	at := threadID("iss-a", "thread-a")
	run := "run-hollow"

	first := sampleState(now)
	if err := f.store.Put(f.ctx, at, run, first); err != nil {
		t.Fatalf("put the held continuation: %v", err)
	}

	faults.armed.Store(true)
	second := sampleState(now)
	second.PrevRunID = "run-hollow-new"
	if err := f.store.Put(f.ctx, at, run, second); !errors.Is(err, natsx.ErrPutIncomplete) {
		t.Fatalf("hollow held-state write = %v, want natsx.ErrPutIncomplete", err)
	}

	// The continuation is not lost: the state the hollow write tried to
	// replace still claims and reads back unchanged.
	got, err := f.store.Claim(f.ctx, at, run, "cont-1", now)
	if err != nil {
		t.Fatalf("claim the continuation after the refused write: %v", err)
	}
	if got.PrevRunID != first.PrevRunID {
		t.Fatalf("the continuation changed: prev run %q, want %q", got.PrevRunID, first.PrevRunID)
	}
}
