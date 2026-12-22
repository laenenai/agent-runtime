package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// Backstop sweep defaults (R3 Task 16g, item 6).
const (
	// BackstopSweepInterval is how often the leader sweeps.
	BackstopSweepInterval = time.Hour
	// BackstopSweepMaxDeletes bounds the archives one pass deletes.
	BackstopSweepMaxDeletes = 500
	// BackstopSweepMaxBuckets bounds the tenant workspaces one pass lists.
	BackstopSweepMaxBuckets = 2000
	// BackstopSweepMaxObjectsPerBucket bounds one bucket's object batch. The
	// JetStream version in use has no prefix-filtered object List operation.
	BackstopSweepMaxObjectsPerBucket = 10000
	// BackstopSweepBudget bounds one pass's wall time.
	BackstopSweepBudget = time.Minute
	// backstopRestoreWindow is how long after it was written a backstop
	// archive may still be restored: the thread's coordination state lives
	// 24 h idle (agent threadStateTTL), which is also the default workspace
	// retention (natsx.DefaultWorkspaceTTL).
	backstopRestoreWindow = 24 * time.Hour
)

// BackstopMaxAge is the age past which a backstop archive is deleted:
// the sandbox maximum lifetime plus one day.
//
// Why this number: sandboxd's backstop writes threads/<t>/backstop/<claim>.tar.gz
// when a sandbox outlives its idle or maximum lifetime and the session did not
// archive it. The session restores the archive on the thread's next Ensure,
// and deletes it then (dropBackstopArchive); an archive of an earlier claim (an
// orphaned sandbox) is never restored at all. A thread idle for a day loses
// its coordination state (threadStateTTL, 24 h) and, with the default
// retention, its workspace too, so an archive a day old is past any turn that
// would still restore it. The maximum lifetime is added as margin: a turn that
// began just inside that day can run a sandbox for up to its full lifetime
// before the next Ensure. With a WORKSPACE_TTL longer than this age, a thread
// resumed after more than this age restores from its workspace archive
// instead of a newer backstop.
func BackstopMaxAge() time.Duration {
	_, maximum := Lifecycle()
	return maximum + backstopRestoreWindow
}

// BackstopSweeper deletes backstop archives older than MaxAge from every
// tenant's workspace bucket. It runs on one runtime replica at a time: the
// holder of the ops lease (Leader), like the ops scanner's record reads; a
// pass on a replica that is not the leader does nothing. Each pass is bounded
// by MaxDeletes, MaxBuckets and Budget; what it does not reach waits for the
// next pass. It logs fixed messages and counts only, never a thread, claim or
// tenant.
type BackstopSweeper struct {
	JS jetstream.JetStream
	// Leader reports whether this replica holds the ops lease. Nil never
	// sweeps (fail closed: two replicas sweeping is harmless, but a sweeper
	// with no lease wiring is a mistake).
	Leader func() bool
	// MaxAge is the archive age past which it is deleted; zero is
	// BackstopMaxAge().
	MaxAge time.Duration
	// MaxDeletes, MaxBuckets, MaxObjectsPerBucket, Budget and Interval bound
	// and pace the passes; zero is the package default.
	MaxDeletes          int
	MaxBuckets          int
	MaxObjectsPerBucket int
	Budget              time.Duration
	Interval            time.Duration
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// Errors counts failed per-bucket operations. Its zero value discards them.
	Errors telemetry.BackstopSweepErrorsCounter

	cursorMu     sync.Mutex
	bucketCursor string
}

// IsBackstopArchive reports whether name is a backstop archive's object
// name, threads/<thread>/backstop/<claim>.tar.gz with valid ids.
func IsBackstopArchive(name string) bool {
	parts := strings.Split(name, "/")
	if len(parts) != 4 || parts[0] != "threads" || parts[2] != "backstop" || !strings.HasSuffix(parts[3], ".tar.gz") {
		return false
	}
	claim := strings.TrimSuffix(parts[3], ".tar.gz")
	return proto.BackstopArchiveKey(parts[1], claim) == name
}

// Sweep runs one pass and returns how many archives it deleted.
func (s *BackstopSweeper) Sweep(ctx context.Context) (int, error) {
	if s.JS == nil || s.Leader == nil || !s.Leader() {
		return 0, nil
	}
	s.cursorMu.Lock()
	defer s.cursorMu.Unlock()
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	maxAge := s.MaxAge
	if maxAge <= 0 {
		maxAge = BackstopMaxAge()
	}
	cutoff := now().Add(-maxAge)
	maxDeletes := orDefaultInt(s.MaxDeletes, BackstopSweepMaxDeletes)
	maxBuckets := orDefaultInt(s.MaxBuckets, BackstopSweepMaxBuckets)
	maxObjects := orDefaultInt(s.MaxObjectsPerBucket, BackstopSweepMaxObjectsPerBucket)
	budget := s.Budget
	if budget <= 0 {
		budget = BackstopSweepBudget
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	var buckets []string
	names := s.JS.ObjectStoreNames(ctx)
	for name := range names.Name() {
		if natsx.IsWorkspaceBucket(name) {
			buckets = append(buckets, name)
		}
	}
	if err := names.Error(); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return 0, fmt.Errorf("session: backstop sweep: list buckets: %w", err)
	}
	sort.Strings(buckets)
	if len(buckets) > 0 {
		start := 0
		if s.bucketCursor != "" {
			start = sort.SearchStrings(buckets, s.bucketCursor)
			if start == len(buckets) {
				start = 0
			}
		}
		count := min(maxBuckets, len(buckets))
		selected := make([]string, count)
		for i := range selected {
			selected[i] = buckets[(start+i)%len(buckets)]
		}
		s.bucketCursor = buckets[(start+count)%len(buckets)]
		buckets = selected
	}
	deleted := 0
	for _, bucket := range buckets {
		if deleted >= maxDeletes || ctx.Err() != nil {
			break
		}
		store, err := s.JS.ObjectStore(ctx, bucket)
		if err != nil {
			s.Errors.Add(ctx, telemetry.BackstopSweepOpenBucket)
			continue
		}
		infos, err := store.List(ctx)
		if err != nil {
			if !errors.Is(err, jetstream.ErrNoObjectsFound) {
				s.Errors.Add(ctx, telemetry.BackstopSweepListObjects)
			}
			continue
		}
		if len(infos) > maxObjects {
			infos = infos[:maxObjects]
		}
		for _, info := range infos {
			if deleted >= maxDeletes || ctx.Err() != nil {
				break
			}
			if info == nil || !IsBackstopArchive(info.Name) || !info.ModTime.Before(cutoff) {
				continue
			}
			if err := store.Delete(ctx, info.Name); err != nil {
				if !errors.Is(err, jetstream.ErrObjectNotFound) {
					s.Errors.Add(ctx, telemetry.BackstopSweepDeleteObject)
					continue
				}
			}
			deleted++
		}
	}
	if deleted > 0 {
		slog.Info("sandbox: backstop sweep deleted orphaned archives", "count", deleted)
	}
	return deleted, nil
}

// Run sweeps every Interval until ctx ends.
func (s *BackstopSweeper) Run(ctx context.Context) {
	interval := s.Interval
	if interval <= 0 {
		interval = BackstopSweepInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.Sweep(ctx); err != nil {
				slog.Warn("sandbox: backstop sweep failed")
			}
		}
	}
}

func orDefaultInt(v, d int) int {
	if v > 0 {
		return v
	}
	return d
}
