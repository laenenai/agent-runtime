package events

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
)

type jsPublisher struct{ js jetstream.JetStream }

// NewPublisher returns a Publisher writing to the RUN_EVENTS stream.
func NewPublisher(js jetstream.JetStream) Publisher { return &jsPublisher{js: js} }

func (p *jsPublisher) Publish(ctx context.Context, e Event) error {
	if !natsx.ValidID(e.RunID) {
		return fmt.Errorf("events: publish: run id: %w", natsx.ErrInvalidID)
	}
	if e.TS.IsZero() {
		e.TS = time.Now().UTC()
	}
	e.Seq = 0 // assigned by the stream, never by the publisher
	b, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("events: encode: %w", err)
	}
	if _, err := p.js.Publish(ctx, Subject(e.RunID), b); err != nil {
		return fmt.Errorf("events: publish: %w", err)
	}
	return nil
}

// Replay streams a run's events with stream sequence greater than afterSeq,
// then follows new ones live. The channel closes after a terminal event
// (RUN_FINISHED or RUN_ERROR) or when ctx ends.
func Replay(ctx context.Context, js jetstream.JetStream, runID string, afterSeq uint64) (<-chan Event, error) {
	if !natsx.ValidID(runID) {
		return nil, fmt.Errorf("events: replay: run id: %w", natsx.ErrInvalidID)
	}
	cfg := jetstream.OrderedConsumerConfig{
		FilterSubjects: []string{Subject(runID)},
		DeliverPolicy:  jetstream.DeliverAllPolicy,
	}
	if afterSeq > 0 {
		cfg.DeliverPolicy = jetstream.DeliverByStartSequencePolicy
		cfg.OptStartSeq = afterSeq + 1
	}
	cons, err := js.OrderedConsumer(ctx, natsx.StreamRunEvents, cfg)
	if err != nil {
		return nil, fmt.Errorf("events: replay: consumer: %w", err)
	}
	it, err := cons.Messages()
	if err != nil {
		return nil, fmt.Errorf("events: replay: messages: %w", err)
	}

	out := make(chan Event)
	go func() {
		<-ctx.Done()
		it.Stop() // unblocks Next
	}()
	go func() {
		defer close(out)
		defer it.Stop()
		for {
			msg, err := it.Next()
			if err != nil {
				// Iterator closed (ctx ended) or transport failure: end the
				// stream either way; a client resumes from its last Seq.
				return
			}
			var e Event
			if json.Unmarshal(msg.Data(), &e) != nil {
				continue // not an envelope; never forwarded
			}
			if md, err := msg.Metadata(); err == nil {
				e.Seq = md.Sequence.Stream
			}
			select {
			case out <- e:
			case <-ctx.Done():
				return
			}
			if e.Terminal() {
				return
			}
		}
	}()
	return out, nil
}
