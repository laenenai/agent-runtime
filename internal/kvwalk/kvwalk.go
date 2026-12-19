// Package kvwalk walks a NATS KV bucket's current values from a point in its
// stream, in stream order, with a bound on how many it reads.
//
// A KV watch always starts at the oldest value, so a bounded walk of a large
// bucket never reaches the newest. Walk starts an ordered consumer on the
// bucket's stream at a start time, or just after a stream sequence a previous
// walk stopped at, so a caller can begin with recent values and resume an
// older range across passes.
package kvwalk

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

// fetchBatch bounds one fetch from the consumer, fetchWait how long it waits
// for messages, and inactiveThreshold how long the server keeps an abandoned
// walk's consumer.
const (
	fetchBatch        = 256
	inactiveThreshold = 30 * time.Second
)

var fetchWait = 300 * time.Millisecond

// From is where a walk starts: just after AfterSeq when it is set, otherwise
// at Since.
type From struct {
	Since    time.Time
	AfterSeq uint64
}

// Progress is where a walk stopped: the last stream sequence it read, how
// many values it read, and whether it reached the end of the stream.
type Progress struct {
	LastSeq uint64
	Read    int
	Done    bool
}

// Walk calls fn with the key, value and write time of every current value of
// bucket from from, skipping delete and purge markers, until it reaches the
// end of the stream, has read limit values (0 is no limit), or ctx ends.
func Walk(ctx context.Context, js jetstream.JetStream, bucket string, from From, limit int, fn func(key string, value []byte, written time.Time)) (Progress, error) {
	prefix := "$KV." + bucket + "."
	cfg := jetstream.OrderedConsumerConfig{FilterSubjects: []string{prefix + ">"}, InactiveThreshold: inactiveThreshold}
	if from.AfterSeq > 0 {
		cfg.DeliverPolicy = jetstream.DeliverByStartSequencePolicy
		cfg.OptStartSeq = from.AfterSeq + 1
	} else {
		since := from.Since
		cfg.DeliverPolicy = jetstream.DeliverByStartTimePolicy
		cfg.OptStartTime = &since
	}
	cons, err := js.OrderedConsumer(ctx, "KV_"+bucket, cfg)
	if err != nil {
		return Progress{LastSeq: from.AfterSeq}, fmt.Errorf("kvwalk: consumer on %s: %w", bucket, err)
	}
	p := Progress{LastSeq: from.AfterSeq}
	for {
		if err := ctx.Err(); err != nil {
			return p, err
		}
		batch, err := cons.Fetch(fetchBatch, jetstream.FetchMaxWait(fetchWait))
		if err != nil {
			return p, fmt.Errorf("kvwalk: fetch from %s: %w", bucket, err)
		}
		got := 0
		var pending uint64
		for msg := range batch.Messages() {
			got++
			meta, err := msg.Metadata()
			if err != nil {
				continue
			}
			p.LastSeq = meta.Sequence.Stream
			pending = meta.NumPending
			p.Read++
			if op := msg.Headers().Get("KV-Operation"); op == "" {
				fn(strings.TrimPrefix(msg.Subject(), prefix), msg.Data(), meta.Timestamp)
			}
			if limit > 0 && p.Read >= limit {
				p.Done = meta.NumPending == 0
				return p, nil
			}
		}
		if err := batch.Error(); err != nil && !errors.Is(err, jetstream.ErrNoMessages) && !errors.Is(err, context.DeadlineExceeded) {
			return p, fmt.Errorf("kvwalk: fetch from %s: %w", bucket, err)
		}
		if got > 0 && pending == 0 {
			p.Done = true
			return p, nil
		}
		if got == 0 {
			// Nothing arrived in time. Only an empty remainder is the end: a
			// slow server mid-range stops the walk not done, at its sequence,
			// so the caller resumes instead of starting over.
			info, err := cons.Info(ctx)
			p.Done = err == nil && info.NumPending == 0
			return p, nil
		}
	}
}
