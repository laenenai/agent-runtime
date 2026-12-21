package runsignals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// BucketBacklog is the KV bucket of the per-run signal backlog index: for each
// run with pending signals, its app name, each pending seq with the time it
// was first pending, the run's maximum end, when a delivery chain last wrote
// the entry and how long a live chain may go without writing it. The ops
// scanner reads it for agentruntime.signals.backlog, .oldest_age and
// .stalled.
const BucketBacklog = "signal_backlog"

// BacklogMaxAge is the bucket's MaxAge, a backstop only: it never expires an
// entry whose signals are still deliverable. An entry is written at or after
// its run's start, and its signal cutoff, max(max end, held_until) + 24 h, is
// at most the run records' retention (7 d run + 7 d hold + 1 d) after that
// start. Entries whose chain stopped stay, counted as stalled, until the
// scanner removes them past their cutoff (Kin review 1).
const BacklogMaxAge = runrecord.Retention

// backlogTimeout bounds one index read and write inside a handler, so a slow
// NATS never holds the object's lock for long.
const backlogTimeout = 250 * time.Millisecond

// backlogReadTimeout bounds one scanner-side call (a delete, a status read).
const backlogReadTimeout = 2 * time.Second

// afterBacklogReadForTest runs inside Note between the read and the guarded
// write, so a test can land a newer write in between. Test binary only.
var afterBacklogReadForTest func()

// BacklogStore is the signal backlog index. Its entries hold only metadata
// (an app name, seqs and times), never a signal body or id.
type BacklogStore struct {
	kv jetstream.KeyValue
}

// backlogItem is one pending signal: its seq and when it was first noted.
type backlogItem struct {
	Seq   uint64 `json:"seq"`
	Since int64  `json:"since"` // Unix milliseconds
}

// backlogEntry is the stored value of one run's index entry.
type backlogEntry struct {
	App        string        `json:"app"`
	Items      []backlogItem `json:"items"`
	MaxEnd     int64         `json:"max_end,omitempty"` // Unix seconds; 0 unknown
	Written    int64         `json:"written"`           // Unix milliseconds
	StallAfter int64         `json:"stall_after"`       // milliseconds
}

// BacklogNote is what one handler records: the run's app, its maximum end
// from the binding, the outbox's stall bound and its queue after the change.
type BacklogNote struct {
	App        telemetry.AppName
	MaxEnd     int64
	StallAfter time.Duration
	Queue      []Queued
}

// BacklogEntry is one run's pending signals as the scanner reads them. App is
// the stored app name, checked for nothing here; the scanner labels it only
// when it is a loaded registry name, and unknown otherwise.
type BacklogEntry struct {
	TenantKey  tenancy.Key
	Run        string
	App        string
	Count      int
	Oldest     time.Time
	MaxEnd     int64
	Written    time.Time
	StallAfter time.Duration
	Revision   uint64
}

// OpenBacklog opens (creating on first use) the backlog index bucket.
func OpenBacklog(ctx context.Context, js jetstream.JetStream) (*BacklogStore, error) {
	if js == nil {
		return nil, errors.New("run signals: jetstream is required")
	}
	kv, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   BucketBacklog,
		TTL:      BacklogMaxAge,
		History:  1,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("run signals: open %s: %w", BucketBacklog, err)
	}
	return &BacklogStore{kv: kv}, nil
}

// Status reports the bucket's configuration.
func (b *BacklogStore) Status(ctx context.Context) (jetstream.KeyValueStatus, error) {
	c, cancel := context.WithTimeout(ctx, backlogReadTimeout)
	defer cancel()
	st, err := b.kv.Status(c)
	if err != nil {
		return nil, fmt.Errorf("run signals: backlog status: %w", err)
	}
	return st, nil
}

func backlogKey(tk tenancy.Key, run string) (string, error) {
	if tk.IsZero() {
		return "", errors.New("run signals: tenant key is invalid")
	}
	if _, err := tenancy.ParseKey(tk.String()); err != nil {
		return "", errors.New("run signals: tenant key is invalid")
	}
	if !natsx.ValidID(run) {
		return "", errors.New("run signals: run id is invalid")
	}
	return tk.String() + "." + run, nil
}

// revisionConflict reports a revision-guarded write that lost: another
// write landed after this one's read.
func revisionConflict(err error) bool {
	if errors.Is(err, jetstream.ErrKeyExists) {
		return true
	}
	var apiErr *jetstream.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode == jetstream.JSErrCodeStreamWrongLastSequence
}

// noteAttempts bounds Note's read-and-write tries, all within the caller's
// deadline (backlogTimeout in the handler).
const noteAttempts = 3

// errNoteConflict is Note's answer when every try lost to another write.
var errNoteConflict = errors.New("run signals: backlog write kept losing to stale writes")

// Note writes the run's current queue to the index as an absolute value: the
// same queue writes the same items, so a replayed handler that notes again
// changes nothing but the entry's write time. A seq already in the entry keeps
// its first time; a new one takes now. An empty queue deletes the entry, and
// writes nothing when there is none.
//
// The handler is the authority (Kin review 2): Restate serializes a run's
// handlers, so a write that lands between this read and this write can only
// be a delayed, stale write of an earlier handler. Every write is guarded by
// the revision just read (Update, Create, Delete with LastRevision); on a
// conflict Note reads again and writes again, at most three times within the
// caller's deadline, so the stale write never stays.
func (b *BacklogStore) Note(ctx context.Context, tk tenancy.Key, run string, n BacklogNote) error {
	key, err := backlogKey(tk, run)
	if err != nil {
		return err
	}
	for range noteAttempts {
		err := b.noteOnce(ctx, key, n)
		if err == nil {
			return nil
		}
		if !revisionConflict(err) {
			return err
		}
	}
	return errNoteConflict
}

// noteOnce is one read and one revision-guarded write. A conflict is returned
// as is, so Note can try again.
func (b *BacklogStore) noteOnce(ctx context.Context, key string, n BacklogNote) error {
	var rev uint64
	since := map[uint64]int64{}
	prev, err := b.kv.Get(ctx, key)
	switch {
	case err == nil:
		rev = prev.Revision()
		var old backlogEntry
		if json.Unmarshal(prev.Value(), &old) == nil {
			for _, it := range old.Items {
				since[it.Seq] = it.Since
			}
		}
	case errors.Is(err, jetstream.ErrKeyNotFound), errors.Is(err, jetstream.ErrKeyDeleted):
	default:
		return fmt.Errorf("run signals: read backlog: %w", err)
	}
	if afterBacklogReadForTest != nil {
		afterBacklogReadForTest()
	}
	if len(n.Queue) == 0 {
		if rev == 0 {
			return nil
		}
		err := b.kv.Delete(ctx, key, jetstream.LastRevision(rev))
		if err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
			return err
		}
		return nil
	}
	now := time.Now()
	entry := backlogEntry{
		App:        n.App.String(),
		Items:      make([]backlogItem, 0, len(n.Queue)),
		MaxEnd:     n.MaxEnd,
		Written:    now.UnixMilli(),
		StallAfter: n.StallAfter.Milliseconds(),
	}
	for _, q := range n.Queue {
		at, ok := since[q.Seq]
		if !ok {
			at = now.UnixMilli()
		}
		entry.Items = append(entry.Items, backlogItem{Seq: q.Seq, Since: at})
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("run signals: encode backlog: %w", err)
	}
	if rev == 0 {
		_, err = b.kv.Create(ctx, key, raw)
	} else {
		_, err = b.kv.Update(ctx, key, raw, rev)
	}
	return err
}

// Scan reads every run's backlog entry in one pass over the bucket. An entry
// whose key or value does not decode is skipped.
func (b *BacklogStore) Scan(ctx context.Context) ([]BacklogEntry, error) {
	w, err := b.kv.WatchAll(ctx, jetstream.IgnoreDeletes())
	if err != nil {
		return nil, fmt.Errorf("run signals: scan backlog: %w", err)
	}
	defer func() { _ = w.Stop() }()
	var out []BacklogEntry
	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("run signals: scan backlog: %w", ctx.Err())
		case kv, ok := <-w.Updates():
			if !ok {
				return nil, errors.New("run signals: scan backlog: watch closed")
			}
			if kv == nil {
				return out, nil
			}
			rawTK, run, found := strings.Cut(kv.Key(), ".")
			if !found || !natsx.ValidID(run) {
				continue
			}
			tk, err := tenancy.ParseKey(rawTK)
			if err != nil {
				continue
			}
			var e backlogEntry
			if json.Unmarshal(kv.Value(), &e) != nil || len(e.Items) == 0 {
				continue
			}
			oldest := e.Items[0].Since
			for _, it := range e.Items {
				oldest = min(oldest, it.Since)
			}
			out = append(out, BacklogEntry{
				TenantKey: tk, Run: run, App: e.App, Count: len(e.Items),
				Oldest: time.UnixMilli(oldest), MaxEnd: e.MaxEnd,
				Written: time.UnixMilli(e.Written), StallAfter: time.Duration(e.StallAfter) * time.Millisecond,
				Revision: kv.Revision(),
			})
		}
	}
}

// Delete removes an entry the scanner found past its cutoff, only if it is
// still the revision the scan read: a newer write wins.
func (b *BacklogStore) Delete(ctx context.Context, tk tenancy.Key, run string, revision uint64) error {
	key, err := backlogKey(tk, run)
	if err != nil {
		return err
	}
	c, cancel := context.WithTimeout(ctx, backlogReadTimeout)
	defer cancel()
	if err := b.kv.Delete(c, key, jetstream.LastRevision(revision)); err != nil && !revisionConflict(err) && !errors.Is(err, jetstream.ErrKeyNotFound) {
		return fmt.Errorf("run signals: delete backlog: %w", err)
	}
	return nil
}

// StallAfter is how long a live delivery chain may go without writing its
// run's backlog entry: three times the maximum backoff, since every attempt
// ends in an Ack, Fail or Drop that writes it.
func (o *Object) StallAfter() time.Duration {
	maxDelay := o.MaxBackoff
	if maxDelay <= 0 {
		maxDelay = DefaultMaxBackoff
	}
	return 3 * maxDelay
}

// Validate refuses a backoff schedule the backlog index cannot follow: a
// negative or inverted one, or a stall bound beyond the bucket's MaxAge.
func (o *Object) Validate() error {
	if o.InitialBackoff < 0 || o.MaxBackoff < 0 {
		return errors.New("run signals: backoff must not be negative")
	}
	if o.MaxBackoff > 0 && o.InitialBackoff > o.MaxBackoff {
		return errors.New("run signals: initial backoff exceeds the maximum backoff")
	}
	if o.StallAfter() >= BacklogMaxAge {
		return errors.New("run signals: maximum backoff is too long for the backlog index")
	}
	return nil
}

// noteBacklog records the run's queue in the backlog index. It runs in the
// handler, outside any journaled step: it writes an absolute value, so a
// replay that writes it again is harmless, and it never changes the journal.
// An app without the signals capability queues nothing and writes nothing,
// and a queue empty before and after writes nothing (Kin review 4). A failure
// is counted and logged with a fixed message (no key or id); the chain's next
// Ack, Fail or Drop rewrites the entry.
func (o *Object) noteBacklog(ctx context.Context, tk tenancy.Key, run string, st *outbox) {
	if o.Backlog == nil || !st.Binding.HasSignals() {
		return
	}
	if len(st.Queue) == 0 && !st.hadQueue {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, backlogTimeout)
	defer cancel()
	if err := o.Backlog.Note(cctx, tk, run, BacklogNote{
		App:        st.Binding.appName(),
		MaxEnd:     st.Binding.MaxEnd,
		StallAfter: o.StallAfter(),
		Queue:      st.Queue,
	}); err != nil {
		telemetry.Metrics().DependencyErrors.Add(cctx, telemetry.DependencyNATS)
		slog.Warn("run signals: backlog index write failed")
	}
}

// queueStateTimeout bounds one RunSignals/QueueState read.
const queueStateTimeout = 2 * time.Second

// Caller is the ingress call the queue reader needs (restatex.Ingress).
type Caller interface {
	Call(ctx context.Context, service, key, handler string, in, out any) error
}

// Heads reads the authority on a run's queue, the RunSignals object, through
// the signed RunSignalsGate/QueueState (caller runtime-internal), which reads
// the object's shared QueueState handler: read-only and metadata only
// (presence and length), so it never takes the object's lock and never
// returns a binding, id or body to its caller.
type Heads struct {
	Ingress Caller
}

// QueuePresent reports whether the run's outbox still holds a signal. The
// ops scanner asks before it counts a backlog entry stalled: an entry whose
// queue is gone is a phantom left by a lost write.
func (h Heads) QueuePresent(ctx context.Context, tk tenancy.Key, run string) (bool, error) {
	if h.Ingress == nil {
		return false, errors.New("run signals: no ingress to read the queue")
	}
	key, err := ObjectKey(tk, run)
	if err != nil {
		return false, err
	}
	c, cancel := context.WithTimeout(ctx, queueStateTimeout)
	defer cancel()
	var qs QueueState
	if err := CallQueueState(c, h.Ingress, key, &qs); err != nil {
		return false, fmt.Errorf("run signals: read queue state: %w", err)
	}
	return qs.Present, nil
}
