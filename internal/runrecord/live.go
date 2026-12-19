package runrecord

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/kvwalk"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// BucketRunsLive is the live set of run records: one entry per run that is
// running or held, written with the record and deleted when the record moves
// to a terminal state. The stuck-work scan reads it instead of every record of
// the retention window. Its MaxAge is the runs' retention, a backstop only.
const BucketRunsLive = "runs_live"

// MaxRunLife is the contract's ceiling on max_run_seconds (§2.3): no run can
// run longer, so a record still running past its start plus this is dead.
const MaxRunLife = 604800 * time.Second

// Dead-entry bounds: a run cannot run past its maximum end, and the hold
// sweeper ends a held run within an hour of its held_until.
const (
	deadRunningAfter = time.Hour
	deadHeldAfter    = 3 * time.Hour
)

// Live-set write and read bounds: each attempt has its own short deadline, so
// a slow NATS never holds a caller (or the RunSignals lock) for long.
const (
	liveAttempts       = 3
	liveAttemptTimeout = 200 * time.Millisecond
	liveRetryDelay     = 25 * time.Millisecond
	liveReadTimeout    = 2 * time.Second
)

// liveWriteFailForTest, when set, makes a live write attempt fail before it
// reaches NATS when it returns true. Test binary only.
var liveWriteFailForTest func() bool

// liveRun is the stored value of one live entry: metadata only.
type liveRun struct {
	IssuerKey string `json:"issuer_key"`
	State     string `json:"state"`
	Since     int64  `json:"since"`
	Started   int64  `json:"started,omitempty"`
	MaxEnd    int64  `json:"max_end,omitempty"`
	HeldUntil int64  `json:"held_until,omitempty"`
}

// LiveRun is one live run as the stuck-work scan reads it. Since is the run's
// start (running) or the start of its hold (held).
type LiveRun struct {
	TenantKey tenancy.Key
	Run       string
	IssuerKey tenancy.IssuerKey
	State     string
	Since     time.Time
	Started   time.Time
	MaxEnd    int64
	HeldUntil int64
	// Revision is the entry's KV revision, for DeleteLive.
	Revision uint64
}

// Dead reports whether a run in this state can no longer be live at now: a
// running run an hour past its maximum end (or, with no recorded end, past its
// start plus MaxRunLife), or a held run three hours past its held_until. Such
// an entry is left by a killed invocation or a lost write.
func Dead(state string, started time.Time, maxEnd, heldUntil int64, now time.Time) bool {
	switch state {
	case StateRunning:
		end := time.Unix(maxEnd, 0)
		if maxEnd <= 0 {
			if started.IsZero() {
				return false
			}
			end = started.Add(MaxRunLife)
		}
		return now.After(end.Add(deadRunningAfter))
	case StateHeld:
		return heldUntil > 0 && now.After(time.Unix(heldUntil, 0).Add(deadHeldAfter))
	}
	return false
}

// Dead reports whether the live entry can no longer be live at now.
func (l LiveRun) Dead(now time.Time) bool {
	return Dead(l.State, l.Started, l.MaxEnd, l.HeldUntil, now)
}

// liveState reports whether a run in state belongs in the live set.
func liveState(state string) bool { return state == StateRunning || state == StateHeld }

// syncLive makes the live set agree with rec, the record as just written (or
// as found): an absolute put for a running or held run, a delete otherwise.
// Both are idempotent, so a retried step that writes again changes nothing.
// It makes up to three attempts, each with its own short deadline. It is best
// effort: the record is the truth and its write already succeeded, so a final
// failure is counted and logged with a fixed message (no key or id) and never
// turns the record's write into an error. The scan confirms entries against
// the record and the repair pass re-adds a missing one (opsgauges).
func (s *Store) syncLive(ctx context.Context, key string, rec Record) {
	if s.live == nil {
		return
	}
	write := func(c context.Context) error {
		if !liveState(rec.State) {
			if err := s.live.Delete(c, key); err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
				return err
			}
			return nil
		}
		since := rec.Started
		if rec.State == StateHeld && rec.HeldSince > 0 {
			since = rec.HeldSince
		}
		if since <= 0 {
			since = time.Now().Unix()
		}
		raw, err := json.Marshal(liveRun{
			IssuerKey: rec.IssuerKey.String(), State: rec.State, Since: since, Started: rec.Started,
			MaxEnd: rec.MaxEnd, HeldUntil: rec.HeldUntil,
		})
		if err != nil {
			return err
		}
		_, err = s.live.Put(c, key, raw)
		return err
	}
	if err := retryLive(ctx, write); err != nil {
		telemetry.Metrics().DependencyErrors.Add(ctx, telemetry.DependencyNATS)
		slog.Warn("runrecord: live set write failed")
	}
}

// retryLive runs write up to liveAttempts times, each under its own
// liveAttemptTimeout.
func retryLive(ctx context.Context, write func(context.Context) error) error {
	var err error
	for attempt := range liveAttempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(liveRetryDelay):
			}
		}
		if liveWriteFailForTest != nil && liveWriteFailForTest() {
			err = errors.New("runrecord: injected live write failure")
			continue
		}
		c, cancel := context.WithTimeout(ctx, liveAttemptTimeout)
		err = write(c)
		cancel()
		if err == nil {
			return nil
		}
	}
	return err
}

// ResyncLive re-reads the run's record and makes its live entry agree with it:
// re-added when the record is running or held, removed when it is terminal or
// gone. The scan calls it when an entry disagrees with its record.
func (s *Store) ResyncLive(ctx context.Context, tk tenancy.Key, run string) error {
	key, err := Key(tk, run)
	if err != nil {
		return err
	}
	c, cancel := context.WithTimeout(ctx, liveReadTimeout)
	defer cancel()
	rec, err := s.Get(c, tk, run)
	switch {
	case errors.Is(err, ErrNotFound):
		rec = Record{State: StateFinished}
	case err != nil:
		return err
	}
	s.syncLive(ctx, key, rec)
	return nil
}

// ScanLive reads the live set in one watch pass. Entries that do not decode
// are skipped. A bucket read failure is returned.
func (s *Store) ScanLive(ctx context.Context) ([]LiveRun, error) {
	w, err := s.live.WatchAll(ctx, jetstream.IgnoreDeletes())
	if err != nil {
		return nil, fmt.Errorf("runrecord: scan live runs: %w", err)
	}
	defer func() { _ = w.Stop() }()
	var out []LiveRun
	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("runrecord: scan live runs: %w", ctx.Err())
		case entry, ok := <-w.Updates():
			if !ok {
				return nil, errors.New("runrecord: scan live runs: watch closed")
			}
			if entry == nil {
				return out, nil
			}
			rawTK, run, found := strings.Cut(entry.Key(), ".")
			if !found || !natsx.ValidID(run) {
				continue
			}
			tk, err := tenancy.ParseKey(rawTK)
			if err != nil {
				continue
			}
			var v liveRun
			if json.Unmarshal(entry.Value(), &v) != nil || !liveState(v.State) {
				continue
			}
			ik, err := tenancy.ParseIssuerKey(v.IssuerKey)
			if err != nil {
				continue
			}
			l := LiveRun{
				TenantKey: tk, Run: run, IssuerKey: ik, State: v.State,
				Since: time.Unix(v.Since, 0), MaxEnd: v.MaxEnd, HeldUntil: v.HeldUntil,
				Revision: entry.Revision(),
			}
			if v.Started > 0 {
				l.Started = time.Unix(v.Started, 0)
			}
			out = append(out, l)
		}
	}
}

// DeleteLive removes a live entry the scan found dead, only if it is still the
// revision the scan read: a newer write wins.
func (s *Store) DeleteLive(ctx context.Context, tk tenancy.Key, run string, revision uint64) error {
	key, err := Key(tk, run)
	if err != nil {
		return err
	}
	c, cancel := context.WithTimeout(ctx, liveReadTimeout)
	defer cancel()
	if err := s.live.Delete(c, key, jetstream.LastRevision(revision)); err != nil &&
		!errors.Is(err, jetstream.ErrKeyNotFound) && !isRevisionConflict(err) && !isWrongLastSequence(err) {
		return fmt.Errorf("runrecord: delete live run: %w", err)
	}
	return nil
}

// LiveWindow bounds how long ago a live run's record can last have been
// written: a running run is dead an hour past its maximum end (at most
// MaxRunLife after its start, its first write), and a held run three hours
// past its held_until (at most the 7-day maximum hold after its move to held).
// A repair walk starts no earlier than now minus this.
const LiveWindow = MaxRunLife + deadHeldAfter

// Repair is where a repair walk stopped and how many entries it re-added.
type Repair = kvwalk.Progress

// RepairLive re-adds every running or held run missing from the live set
// within the whole live window, with no limit. Tests and small deployments use
// it; the repair pass uses RepairLiveFrom.
func (s *Store) RepairLive(ctx context.Context, now time.Time) (int, error) {
	n, _, err := s.RepairLiveFrom(ctx, now, kvwalk.From{Since: now.Add(-LiveWindow)}, 0)
	return n, err
}

// RepairLiveFrom walks run records from from (a start time, or just after a
// stream sequence an earlier walk stopped at), reading at most limit records
// (0 is no limit), and re-adds to the live set each running or held run that
// is missing from it and not dead at now (a dead running run with a maximum
// end is re-added too, for the abandon sweep), as a live write that failed at the
// run's own transition would have left it. It reads record metadata only, and
// returns how many entries it re-added and where it stopped. The caller runs
// it on one instance at a time (opsgauges).
func (s *Store) RepairLiveFrom(ctx context.Context, now time.Time, from kvwalk.From, limit int) (int, Repair, error) {
	live, err := s.ScanLive(ctx)
	if err != nil {
		return 0, Repair{LastSeq: from.AfterSeq}, err
	}
	have := make(map[string]bool, len(live))
	for _, l := range live {
		have[l.TenantKey.String()+"."+l.Run] = true
	}
	repaired := 0
	p, err := kvwalk.Walk(ctx, s.js, BucketRuns, from, limit, func(key string, value []byte, _ time.Time) {
		if strings.HasPrefix(key, mjtiPrefix) || have[key] {
			return
		}
		rec, err := decodeRecord(value)
		if err != nil || validateRecord(rec) != nil || !liveState(rec.State) {
			return
		}
		started := time.Time{}
		if rec.Started > 0 {
			started = time.Unix(rec.Started, 0)
		}
		// A dead held run is gone for good. A dead running run with a maximum
		// end is re-added: the abandon sweep reads the live set to end it.
		if Dead(rec.State, started, rec.MaxEnd, rec.HeldUntil, now) && (rec.State != StateRunning || rec.MaxEnd <= 0) {
			return
		}
		s.syncLive(ctx, key, rec)
		have[key] = true
		repaired++
	})
	if err != nil {
		return repaired, p, fmt.Errorf("runrecord: repair live runs: %w", err)
	}
	return repaired, p, nil
}

// isWrongLastSequence reports the JetStream error of a revision-guarded write
// that lost to a newer one.
func isWrongLastSequence(err error) bool {
	var apiErr *jetstream.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode == jetstream.JSErrCodeStreamWrongLastSequence
}
