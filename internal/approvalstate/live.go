package approvalstate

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
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// BucketApprovalsLive is the live set of approval records: one entry per
// pending approval, written at creation and deleted when the record leaves
// pending. The stuck-work scan reads it instead of every record of the
// retention window. Its MaxAge is the approvals' retention, a backstop only.
const BucketApprovalsLive = "approvals_live"

// liveApproval is the stored value of one live entry: when it was created.
type liveApproval struct {
	Since int64 `json:"since"`
}

// LiveApproval is one pending approval as the stuck-work scan reads it.
type LiveApproval struct {
	Key       string
	TenantKey tenancy.Key
	Run       string
	Since     time.Time
	// Revision is the entry's KV revision, for DeleteLive.
	Revision uint64
}

// Live-set write and read bounds. A live write runs under the RunSignals
// object's lock (Create and Transition are called from its handlers), so it
// makes at most two attempts of 150 ms each: about 325 ms of lock time.
const (
	liveAttempts       = 2
	liveAttemptTimeout = 150 * time.Millisecond
	liveRetryDelay     = 25 * time.Millisecond
	liveReadTimeout    = 2 * time.Second
)

// liveWriteFailForTest, when set, makes a live write attempt fail before it
// reaches NATS when it returns true. Test binary only.
var liveWriteFailForTest func() bool

// syncLive makes the live set agree with an approval in state: a create for
// a pending approval (an existing entry keeps its time), a delete otherwise.
// Both are idempotent. It makes up to two attempts, each with its own short
// deadline. It is best effort: a final failure is counted and logged with a
// fixed message and never fails the record's write; the scan confirms entries
// against the record and the repair pass re-adds a missing one (opsgauges).
func (s *Store) syncLive(ctx context.Context, key, state string) {
	s.syncLiveSince(ctx, key, state, time.Now())
}

func (s *Store) syncLiveSince(ctx context.Context, key, state string, since time.Time) {
	if s.live == nil {
		return
	}
	write := func(c context.Context) error {
		if state != StatePending {
			if err := s.live.Delete(c, key); err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
				return err
			}
			return nil
		}
		raw, err := json.Marshal(liveApproval{Since: since.Unix()})
		if err != nil {
			return err
		}
		if _, err := s.live.Create(c, key, raw); err != nil && !isRevisionConflict(err) {
			return err
		}
		return nil
	}
	for attempt := range liveAttempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(liveRetryDelay):
			}
			if ctx.Err() != nil {
				break
			}
		}
		if liveWriteFailForTest != nil && liveWriteFailForTest() {
			continue
		}
		c, cancel := context.WithTimeout(ctx, liveAttemptTimeout)
		err := write(c)
		cancel()
		if err == nil {
			return
		}
	}
	telemetry.Metrics().DependencyErrors.Add(ctx, telemetry.DependencyNATS)
	slog.Warn("approvalstate: live set write failed")
}

// ScanLive reads the live set in one watch pass. Entries whose key or value
// does not decode are skipped. A bucket read failure is returned.
func (s *Store) ScanLive(ctx context.Context) ([]LiveApproval, error) {
	w, err := s.live.WatchAll(ctx, jetstream.IgnoreDeletes())
	if err != nil {
		return nil, fmt.Errorf("approvalstate: scan live: %w", err)
	}
	defer func() { _ = w.Stop() }()
	var out []LiveApproval
	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("approvalstate: scan live: %w", ctx.Err())
		case entry, ok := <-w.Updates():
			if !ok {
				return nil, errors.New("approvalstate: scan live: watch closed")
			}
			if entry == nil {
				return out, nil
			}
			key := entry.Key()
			if ValidateKey(key) != nil {
				continue
			}
			parts := strings.SplitN(key, ".", 3)
			tk, err := tenancy.ParseKey(parts[0])
			if err != nil {
				continue
			}
			var v liveApproval
			if json.Unmarshal(entry.Value(), &v) != nil {
				continue
			}
			out = append(out, LiveApproval{Key: key, TenantKey: tk, Run: parts[1], Since: time.Unix(v.Since, 0), Revision: entry.Revision()})
		}
	}
}

// DeleteLive removes a live entry the scan found dead, only if it is still the
// revision the scan read: a newer write wins.
func (s *Store) DeleteLive(ctx context.Context, key string, revision uint64) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	c, cancel := context.WithTimeout(ctx, liveReadTimeout)
	defer cancel()
	err := s.live.Delete(c, key, jetstream.LastRevision(revision))
	var apiErr *jetstream.APIError
	switch {
	case err == nil, errors.Is(err, jetstream.ErrKeyNotFound), isRevisionConflict(err):
		return nil
	case errors.As(err, &apiErr) && apiErr.ErrorCode == jetstream.JSErrCodeStreamWrongLastSequence:
		return nil
	}
	return fmt.Errorf("approvalstate: delete live: %w", err)
}

// RepairLive re-adds every pending approval missing from the live set within
// the given window, with no limit. Tests use it; the repair pass uses
// RepairLiveFrom.
func (s *Store) RepairLive(ctx context.Context) (int, error) {
	n, _, err := s.RepairLiveFrom(ctx, kvwalk.From{Since: time.Now().Add(-Retention)}, 0)
	return n, err
}

// RepairLiveFrom walks approval records from from (a start time, or just after
// a stream sequence an earlier walk stopped at), reading at most limit records
// (0 is no limit), and re-adds to the live set each pending approval missing
// from it, with its record's write time as its age. It reads record state
// only, and returns how many entries it re-added and where it stopped. The
// caller runs it on one instance at a time (opsgauges).
func (s *Store) RepairLiveFrom(ctx context.Context, from kvwalk.From, limit int) (int, kvwalk.Progress, error) {
	live, err := s.ScanLive(ctx)
	if err != nil {
		return 0, kvwalk.Progress{LastSeq: from.AfterSeq}, err
	}
	have := make(map[string]bool, len(live))
	for _, l := range live {
		have[l.Key] = true
	}
	repaired := 0
	p, err := kvwalk.Walk(ctx, s.js, BucketApprovals, from, limit, func(key string, value []byte, written time.Time) {
		if have[key] || ValidateKey(key) != nil {
			return
		}
		rec, err := decode(value)
		if err != nil || rec.State != StatePending {
			return
		}
		s.syncLiveSince(ctx, key, StatePending, written)
		have[key] = true
		repaired++
	})
	if err != nil {
		return repaired, p, fmt.Errorf("approvalstate: repair live: %w", err)
	}
	return repaired, p, nil
}
