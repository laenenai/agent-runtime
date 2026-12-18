package events

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/otel/trace"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

type jsPublisher struct{ js jetstream.JetStream }

// NewPublisher returns a Publisher writing to the RUN_EVENTS stream.
func NewPublisher(js jetstream.JetStream) Publisher { return &jsPublisher{js: js} }

func (p *jsPublisher) Publish(ctx context.Context, e Event) error {
	if !natsx.ValidID(e.RunID) {
		return fmt.Errorf("events: publish: run id: %w", natsx.ErrInvalidID)
	}
	// An event names its owner by tenant key only. A missing or malformed key
	// would make the event unreadable and the run unowned, so it is refused.
	if _, err := tenancy.ParseKey(e.TenantKey.String()); err != nil {
		return fmt.Errorf("events: publish: tenant key: %w", err)
	}
	if e.TS.IsZero() {
		e.TS = time.Now().UTC()
	}
	e.Seq = 0 // assigned by the stream, never by the publisher
	if e.CorrelationID == "" {
		e.CorrelationID = telemetry.CorrelationFrom(ctx)
	}
	if e.TraceID == "" && ctx != nil {
		if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
			e.TraceID = sc.TraceID().String()
		}
	}
	b, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("events: encode: %w", err)
	}
	msg := nats.NewMsg(Subject(e.RunID))
	msg.Data = b
	if e.MsgID != "" {
		msg.Header.Set("Nats-Msg-Id", e.MsgID)
	}
	natsx.InjectTrace(ctx, msg.Header)
	if _, err := p.js.PublishMsg(ctx, msg); err != nil {
		return fmt.Errorf("events: publish: %w", err)
	}
	return nil
}

// History returns the events a run has published so far, in stream order. It
// does not follow the run: unlike Replay it returns once the existing messages
// are exhausted. The API gateway uses it to read a pending approval's phrase
// and its mismatch count without waiting for the run to finish.
func History(ctx context.Context, js jetstream.JetStream, runID string) ([]Event, error) {
	if !natsx.ValidID(runID) {
		return nil, fmt.Errorf("events: history: run id: %w", natsx.ErrInvalidID)
	}
	cons, err := js.OrderedConsumer(ctx, natsx.StreamRunEvents, jetstream.OrderedConsumerConfig{
		FilterSubjects: []string{Subject(runID)},
		DeliverPolicy:  jetstream.DeliverAllPolicy,
	})
	if err != nil {
		return nil, fmt.Errorf("events: history: consumer: %w", err)
	}

	var out []Event
	for {
		batch, err := cons.FetchNoWait(256)
		if err != nil {
			return nil, fmt.Errorf("events: history: fetch: %w", err)
		}
		got := 0
		for msg := range batch.Messages() {
			got++
			var e Event
			if json.Unmarshal(msg.Data(), &e) != nil {
				continue // not an envelope; never returned
			}
			if md, err := msg.Metadata(); err == nil {
				e.Seq = md.Sequence.Stream
			}
			out = append(out, e)
		}
		if err := batch.Error(); err != nil {
			return nil, fmt.Errorf("events: history: %w", err)
		}
		if got == 0 {
			return out, nil
		}
	}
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
