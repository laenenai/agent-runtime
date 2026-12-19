package opsgauges

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/kvwalk"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// BucketLeases holds the ops leases: one key per singleton job. An entry's
// MaxAge (LeaseTTL) is its lease: a holder renews it on every pass, a holder
// that stops gracefully deletes it, and one that dies loses it when the entry
// ages out.
const BucketLeases = "ops_leases"

// Repair defaults. One pass every RepairInterval for the whole deployment; a
// lease that outlives two missed renewals; a pass bounded by RepairTimeout,
// split between the recent phase and the window phase.
const (
	RepairInterval = 5 * time.Minute
	LeaseTTL       = 3 * RepairInterval
	RepairTimeout  = time.Minute
	// RecentWindow is how far back the recent phase starts: three passes, so
	// a pass that failed or was skipped is covered by the next.
	RecentWindow = 3 * RepairInterval
	// DefaultMaxPerPhase bounds the records one phase reads in one pass.
	DefaultMaxPerPhase = 50000
	recentShare        = RepairTimeout / 3
	leaseKey           = "live-repair"
	leaseTimeout       = 2 * time.Second
)

// RunRepairer re-adds live run entries (runrecord.Store).
type RunRepairer interface {
	RepairLiveFrom(ctx context.Context, now time.Time, from kvwalk.From, limit int) (int, kvwalk.Progress, error)
}

// ApprovalRepairer re-adds live approval entries (approvalstate.Store).
type ApprovalRepairer interface {
	RepairLiveFrom(ctx context.Context, from kvwalk.From, limit int) (int, kvwalk.Progress, error)
}

// LeaseCursors is where the window phase of each walk stopped, kept with the
// lease so the next holder resumes there; 0 starts at the window's start.
type LeaseCursors struct {
	Runs      uint64 `json:"runs,omitempty"`
	Approvals uint64 `json:"approvals,omitempty"`
}

// leaseValue is the lease's stored value: its holder and the cursors.
type leaseValue struct {
	Holder  string       `json:"holder"`
	Cursors LeaseCursors `json:"cursors"`
}

// Repairer is the low-frequency pass that re-adds to the live sets every
// running or held run and every pending approval whose live writes all failed
// (a NATS episode at the run's own transition), so stuck work never becomes
// invisible.
//
// One instance at a time: the holder of the "live-repair" lease in the
// ops_leases bucket, taken with a KV Create and renewed with a
// revision-guarded Update on every pass. The holder is also the instance whose
// ops scanner confirms live entries against their records (Holding).
//
// Each pass has two phases per bucket, both reading the bucket's stream from
// a point rather than oldest first (a KV watch would spend every pass among
// old terminal records at scale):
//   - recent: from now minus RecentWindow, so a live write that failed in the
//     last passes is repaired on the next one, however large the bucket;
//   - window: resumes from the cursor kept with the lease (or starts at now
//     minus runrecord.LiveWindow, the oldest a live record can be), reads at
//     most MaxPerPhase records, and stores where it stopped; when it reaches
//     the end the cursor resets. So the whole window is covered over passes
//     at a bounded cost per pass.
type Repairer struct {
	Runs      RunRepairer
	Approvals ApprovalRepairer
	Leases    jetstream.KeyValue
	// Interval is the pass period; zero is RepairInterval.
	Interval time.Duration
	// MaxPerPhase bounds the records one phase reads; zero is
	// DefaultMaxPerPhase.
	MaxPerPhase int
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	id      string
	holding atomic.Bool
}

// OpenLeases opens (creating on first use) the leases bucket.
func OpenLeases(ctx context.Context, js jetstream.JetStream) (jetstream.KeyValue, error) {
	kv, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   BucketLeases,
		TTL:      LeaseTTL,
		History:  1,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("opsgauges: open %s: %w", BucketLeases, err)
	}
	return kv, nil
}

// Holding reports whether this instance held the lease at its last attempt.
func (r *Repairer) Holding() bool { return r != nil && r.holding.Load() }

func (r *Repairer) holderID() string {
	if r.id == "" {
		b := make([]byte, 12)
		_, _ = rand.Read(b)
		r.id = hex.EncodeToString(b)
	}
	return r.id
}

func (r *Repairer) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// readLease reads the lease and its revision; a missing lease is the zero
// value and revision 0.
func (r *Repairer) readLease(ctx context.Context) (leaseValue, uint64, error) {
	c, cancel := context.WithTimeout(ctx, leaseTimeout)
	defer cancel()
	entry, err := r.Leases.Get(c, leaseKey)
	if errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted) {
		return leaseValue{}, 0, nil
	}
	if err != nil {
		return leaseValue{}, 0, fmt.Errorf("opsgauges: read lease: %w", err)
	}
	var v leaseValue
	if json.Unmarshal(entry.Value(), &v) != nil {
		v = leaseValue{}
	}
	return v, entry.Revision(), nil
}

// writeLease creates the lease (revision 0) or updates it at revision; false
// means another instance wrote it first.
func (r *Repairer) writeLease(ctx context.Context, v leaseValue, revision uint64) (uint64, bool, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return 0, false, err
	}
	c, cancel := context.WithTimeout(ctx, leaseTimeout)
	defer cancel()
	var rev uint64
	if revision == 0 {
		rev, err = r.Leases.Create(c, leaseKey, raw)
	} else {
		rev, err = r.Leases.Update(c, leaseKey, raw, revision)
	}
	if err != nil {
		if isRevisionLoss(err) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("opsgauges: write lease: %w", err)
	}
	return rev, true, nil
}

func isRevisionLoss(err error) bool {
	if errors.Is(err, jetstream.ErrKeyExists) {
		return true
	}
	var apiErr *jetstream.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode == jetstream.JSErrCodeStreamWrongLastSequence
}

// acquire takes or renews the lease and returns its cursors and revision.
func (r *Repairer) acquire(ctx context.Context) (LeaseCursors, uint64, bool, error) {
	v, rev, err := r.readLease(ctx)
	if err != nil {
		return LeaseCursors{}, 0, false, err
	}
	if rev != 0 && v.Holder != r.holderID() {
		return LeaseCursors{}, 0, false, nil
	}
	v.Holder = r.holderID()
	newRev, ok, err := r.writeLease(ctx, v, rev)
	if err != nil || !ok {
		return LeaseCursors{}, 0, false, err
	}
	return v.Cursors, newRev, true, nil
}

// RunOnce makes one pass if this instance holds the lease. It reports whether
// it ran and how many entries it re-added.
func (r *Repairer) RunOnce(ctx context.Context) (bool, int, error) {
	cursors, rev, held, err := r.acquire(ctx)
	r.holding.Store(held)
	if err != nil || !held {
		return false, 0, err
	}
	now := r.now()
	limit := r.MaxPerPhase
	if limit <= 0 {
		limit = DefaultMaxPerPhase
	}
	recent := kvwalk.From{Since: now.Add(-RecentWindow)}
	window := func(cursor uint64) kvwalk.From {
		if cursor > 0 {
			return kvwalk.From{AfterSeq: cursor}
		}
		return kvwalk.From{Since: now.Add(-runrecord.LiveWindow)}
	}
	next := func(p kvwalk.Progress) uint64 {
		if p.Done {
			return 0
		}
		return p.LastSeq
	}
	total := 0
	var errs []error
	// The recent phase of both buckets first, so a fresh failure is repaired
	// even when the window phase runs out of time.
	rc, cancel := context.WithTimeout(ctx, recentShare)
	if r.Runs != nil {
		n, _, err := r.Runs.RepairLiveFrom(rc, now, recent, limit)
		total += n
		errs = append(errs, err)
	}
	if r.Approvals != nil {
		n, _, err := r.Approvals.RepairLiveFrom(rc, recent, limit)
		total += n
		errs = append(errs, err)
	}
	cancel()
	wc, cancel := context.WithTimeout(ctx, RepairTimeout-recentShare)
	defer cancel()
	if r.Runs != nil {
		n, p, err := r.Runs.RepairLiveFrom(wc, now, window(cursors.Runs), limit)
		total += n
		cursors.Runs = next(p)
		errs = append(errs, err)
	}
	if r.Approvals != nil {
		n, p, err := r.Approvals.RepairLiveFrom(wc, window(cursors.Approvals), limit)
		total += n
		cursors.Approvals = next(p)
		errs = append(errs, err)
	}
	if _, ok, err := r.writeLease(ctx, leaseValue{Holder: r.holderID(), Cursors: cursors}, rev); err != nil || !ok {
		r.holding.Store(false)
		errs = append(errs, err)
	}
	return true, total, errors.Join(errs...)
}

// Release gives the lease back if this instance holds it: a delete at the
// revision read, so a lease another instance took since is never removed.
func (r *Repairer) Release(ctx context.Context) error {
	defer r.holding.Store(false)
	v, rev, err := r.readLease(ctx)
	if err != nil || rev == 0 || v.Holder != r.holderID() {
		return err
	}
	c, cancel := context.WithTimeout(ctx, leaseTimeout)
	defer cancel()
	if err := r.Leases.Delete(c, leaseKey, jetstream.LastRevision(rev)); err != nil && !isRevisionLoss(err) {
		return fmt.Errorf("opsgauges: release lease: %w", err)
	}
	return nil
}

// Run makes a pass every Interval until ctx ends, then releases the lease. A
// failed pass is counted and logged with a fixed message.
func (r *Repairer) Run(ctx context.Context) {
	interval := r.Interval
	if interval <= 0 {
		interval = RepairInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	defer func() {
		// Shutdown: give the lease back so the next instance does not wait
		// for it to age out.
		rc, cancel := context.WithTimeout(context.WithoutCancel(ctx), leaseTimeout)
		defer cancel()
		if err := r.Release(rc); err != nil {
			slog.Warn("opsgauges: lease release failed")
		}
	}()
	for {
		ran, n, err := r.RunOnce(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			telemetry.Metrics().DependencyErrors.Add(ctx, telemetry.DependencyNATS)
			slog.Warn("opsgauges: live set repair failed")
		case ran && n > 0:
			slog.Warn("opsgauges: live set repair re-added missing entries")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
