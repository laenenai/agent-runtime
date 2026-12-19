// Package opsgauges computes the runtime's stuck-work, signal backlog and
// control gauges (Task 14b) and exports them as observable gauges.
//
// A Scanner reads, every 30 s, three small live sets: the running and held
// runs (runrecord's live set), the pending approvals (approvalstate's live
// set) and the signal backlog index. It never reads the retention window of
// records, a signal body or any content, never decrypts anything and holds no
// lock while it reads; it swaps a finished snapshot in, and the gauges'
// callback reads that snapshot (plus the controls watcher's in-memory count).
// Each source has its own deadline, so a slow one never freezes the others. A
// failed read keeps the previous values of that part, is counted and logged
// with a fixed message that names no key or id, and shows as a growing
// agentruntime.ops.scan_age for its source.
//
// Every instance counts. Only the lease holder (Leader, the Repairer's lease)
// also reconciles what a lost or reordered write left behind, always against
// the authority and only at the revision it read (a newer write wins):
//   - live run and approval entries are confirmed against their records,
//     never-seen and rewritten entries first, then those last confirmed more
//     than ten minutes ago, within a per-source read budget and a wall-time
//     cap; what is due but unread shows on agentruntime.ops.confirm_backlog.
//     An entry whose record is gone or terminal, or no longer pending, is
//     removed, and one whose state disagrees is rewritten from the record;
//   - a pending approval whose run is missing from the live set is removed
//     only when the run's record is gone or terminal;
//   - a backlog entry not rewritten within its stall bound is counted stalled
//     only when RunSignals/QueueState (metadata only) confirms a queue, cached
//     per entry revision for five minutes; with no queue it is a phantom of a
//     lost final write and is removed; unconfirmed (unreachable or out of
//     budget) it counts on agentruntime.signals.stalled_unconfirmed; past its
//     signal cutoff it is removed.
//
// On every instance, a running run an hour past its maximum end (or its start
// plus the maximum run life) and a held run three hours past its held_until
// are not counted; the holder removes them. A Repairer re-adds live entries
// whose every write failed (repair.go).
//
// Every label is bounded: the app's registry name (or unknown), an age bucket,
// a §10 control kind or a scan source. A run, thread, tenant, approval or
// signal id never becomes a label.
package opsgauges

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// DefaultInterval is the scan period.
const DefaultInterval = 30 * time.Second

// scanTimeout bounds one whole scan; sourceTimeout each source's read of its
// live set or index.
const (
	scanTimeout   = 20 * time.Second
	sourceTimeout = 5 * time.Second
)

// Reconciliation bounds.
const (
	reconcileTimeout = 2 * time.Second
	// confirmEvery is how often a live entry is checked against its record
	// again.
	confirmEvery = 10 * time.Minute
	// headCacheTTL is how long a confirmed queue is trusted for the same
	// backlog entry revision.
	headCacheTTL = 5 * time.Minute
	// orphanCacheTTL is how long the run-record answer for an approval whose
	// run is missing from the live set is trusted for the same revision.
	orphanCacheTTL = time.Minute
	// Defaults of the per-scan budgets: record reads per source, queue reads,
	// and the wall time all of them share (2/5 runs, 2/5 approvals, 1/5
	// queue reads).
	DefaultRunConfirmBudget      = 100
	DefaultApprovalConfirmBudget = 100
	DefaultHeadBudget            = 50
	DefaultConfirmWallTime       = 5 * time.Second
)

// RunSource reads and reconciles the live run set (runrecord.Store).
type RunSource interface {
	ScanLive(ctx context.Context) ([]runrecord.LiveRun, error)
	DeleteLive(ctx context.Context, tk tenancy.Key, run string, revision uint64) error
	ResyncLive(ctx context.Context, tk tenancy.Key, run string) error
}

// RecordSource reads one run record (runrecord.Store).
type RecordSource interface {
	Get(ctx context.Context, tk tenancy.Key, run string) (runrecord.Record, error)
}

// ApprovalSource reads and reconciles the live approval set
// (approvalstate.Store).
type ApprovalSource interface {
	ScanLive(ctx context.Context) ([]approvalstate.LiveApproval, error)
	DeleteLive(ctx context.Context, key string, revision uint64) error
	Get(ctx context.Context, key string) (approvalstate.Record, error)
}

// HeadSource asks the RunSignals object whether a run still has a queue
// (runsignals.Heads, through the metadata-only QueueState handler).
type HeadSource interface {
	QueuePresent(ctx context.Context, tk tenancy.Key, run string) (bool, error)
}

// BacklogSource reads and reconciles the signal backlog index
// (runsignals.BacklogStore).
type BacklogSource interface {
	Scan(ctx context.Context) ([]runsignals.BacklogEntry, error)
	Delete(ctx context.Context, tk tenancy.Key, run string, revision uint64) error
}

// ControlSource counts the app stops in force (controls.Watcher).
type ControlSource interface {
	ControlsActive(now time.Time) map[telemetry.ControlKind]int64
}

// AppSource lists the loaded issuer entries (appauth.Registry).
type AppSource interface {
	Issuers() []appauth.Issuer
}

// Scanner computes the ops snapshot. Any source may be nil; its gauges are
// then not reported.
type Scanner struct {
	Runs      RunSource
	Records   RecordSource
	Approvals ApprovalSource
	Backlog   BacklogSource
	Heads     HeadSource
	Controls  ControlSource
	Apps      AppSource
	// Leader reports whether this instance holds the repair lease; only the
	// holder reads records or queues to reconcile. Nil means always.
	Leader func() bool
	// Now is the clock ages are measured against; nil is time.Now.
	Now func() time.Time
	// Interval is the scan period; zero is DefaultInterval.
	Interval time.Duration
	// Budgets; zero is the default.
	RunConfirmBudget      int
	ApprovalConfirmBudget int
	HeadBudget            int
	ConfirmWallTime       time.Duration

	mu      sync.RWMutex
	snap    telemetry.OpsSnapshot
	runApp  map[string]telemetry.AppName // "<tenant key>.<run>" -> app, from the last run scan
	started time.Time
	lastOK  map[telemetry.ScanSource]time.Time
	// confirmed is when each live entry (by key) was last confirmed against
	// its record, at which revision; heads when each backlog entry's queue was
	// last confirmed. Only the scan goroutine uses them.
	confirmed map[string]confirmMark
	heads     map[string]confirmMark
	// orphans caches the run-record answer for an approval whose run is
	// missing from the live set, per approval revision, for orphanCacheTTL.
	orphans map[string]orphanMark
}

// orphanMark is one cached orphan answer: drop the approval, or count it
// under app.
type orphanMark struct {
	revision uint64
	at       time.Time
	drop     bool
	app      telemetry.AppName
}

// confirmMark is one entry's last confirmation.
type confirmMark struct {
	revision uint64
	at       time.Time
	// past caches a confirmed queue's cutoff answer with it.
	past bool
}

func (s *Scanner) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func orDefault(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

// Snapshot returns the last scan's values with the controls counted and the
// scan ages measured now.
func (s *Scanner) Snapshot() telemetry.OpsSnapshot {
	now := s.now()
	s.mu.RLock()
	snap := s.snap
	ages := map[telemetry.ScanSource]float64{}
	for src, on := range map[telemetry.ScanSource]bool{
		telemetry.ScanSourceRuns:      s.Runs != nil,
		telemetry.ScanSourceApprovals: s.Approvals != nil,
		telemetry.ScanSourceBacklog:   s.Backlog != nil,
	} {
		if !on {
			continue
		}
		last, ok := s.lastOK[src]
		if !ok {
			last = s.started
		}
		if !last.IsZero() {
			ages[src] = max(now.Sub(last).Seconds(), 0)
		}
	}
	s.mu.RUnlock()
	snap.ScanAge = ages
	snap.Leader = telemetry.OpsLeader(s.Leader == nil || s.Leader())
	if s.Controls != nil {
		snap.ControlsActive = s.Controls.ControlsActive(now)
	}
	return snap
}

// Register registers the observable gauges over Snapshot. The returned
// function unregisters them.
func (s *Scanner) Register() (func(), error) {
	return telemetry.RegisterOpsGauges(s.Snapshot)
}

// Run registers the gauges, scans at once and then every Interval until ctx
// ends.
func (s *Scanner) Run(ctx context.Context) error {
	unregister, err := s.Register()
	if err != nil {
		return err
	}
	defer unregister()
	interval := s.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		sctx, cancel := context.WithTimeout(ctx, scanTimeout)
		_ = s.Scan(sctx)
		cancel()
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// apps is the registry view one scan uses.
type apps struct {
	byKey map[string]telemetry.AppName
	names map[string]telemetry.AppName
	all   []telemetry.AppName // the registry's apps and unknown, for zero-fill
}

func (s *Scanner) loadApps() apps {
	a := apps{byKey: map[string]telemetry.AppName{}, names: map[string]telemetry.AppName{}}
	if s.Apps != nil {
		for _, iss := range s.Apps.Issuers() {
			app := iss.AppName()
			if app.IsZero() {
				continue
			}
			a.byKey[tenancy.IssuerKeyFor(iss.Iss).String()] = app
			a.names[app.String()] = app
			a.all = append(a.all, app)
		}
	}
	a.all = append(a.all, telemetry.UnknownAppName())
	return a
}

// ofKey is the registry app of an issuer key, unknown when it is not loaded.
func (a apps) ofKey(k tenancy.IssuerKey) telemetry.AppName {
	if app, ok := a.byKey[k.String()]; ok {
		return app
	}
	return telemetry.UnknownAppName()
}

// ofName is the registry app of a stored name: only a loaded registry name
// is a label, anything else is unknown (Kin review 6).
func (a apps) ofName(name string) telemetry.AppName {
	if app, ok := a.names[name]; ok {
		return app
	}
	return telemetry.UnknownAppName()
}

// readBudget is one phase's record or queue reads: a count and a wall-time
// deadline (real time, not the scan clock).
type readBudget struct {
	left     int
	deadline time.Time
	missed   int
}

func newBudget(n int, wall time.Duration) *readBudget {
	return &readBudget{left: n, deadline: time.Now().Add(wall)}
}

// take spends one read; false (and one more missed) when the count or the
// time is spent.
func (b *readBudget) take() bool {
	if b.left <= 0 || !time.Now().Before(b.deadline) {
		b.missed++
		return false
	}
	b.left--
	return true
}

// readCtx is one read's context: the read timeout, cut to the phase deadline.
func (b *readBudget) readCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	d := min(reconcileTimeout, time.Until(b.deadline))
	return context.WithTimeout(ctx, max(d, time.Millisecond))
}

// Scan reads every source once and swaps the new snapshot in. A source that
// fails keeps its previous values; the approvals keep theirs too when the run
// scan fails, since their app comes from it. The first failure is returned
// after the other sources were read.
func (s *Scanner) Scan(ctx context.Context) error {
	now := s.now()
	a := s.loadApps()
	leader := s.Leader == nil || s.Leader()
	wall := s.ConfirmWallTime
	if wall <= 0 {
		wall = DefaultConfirmWallTime
	}

	s.mu.Lock()
	if s.started.IsZero() {
		s.started = now
	}
	next := s.snap
	s.mu.Unlock()
	if s.confirmed == nil {
		s.confirmed = map[string]confirmMark{}
		s.heads = map[string]confirmMark{}
		s.orphans = map[string]orphanMark{}
	}

	var firstErr error
	// msg is a fixed message: no key, id or error text is logged.
	fail := func(msg string, err error) {
		telemetry.Metrics().DependencyErrors.Add(ctx, telemetry.DependencyNATS)
		slog.Warn(msg)
		if firstErr == nil {
			firstErr = err
		}
	}
	ok := map[telemetry.ScanSource]bool{}
	seen := map[string]bool{}
	confirmBacklog := map[telemetry.ScanSource]int64{}

	var runApp map[string]telemetry.AppName
	if s.Runs != nil {
		sc, cancel := context.WithTimeout(ctx, sourceTimeout)
		runs, err := s.Runs.ScanLive(sc)
		cancel()
		if err != nil {
			fail("opsgauges: live run scan failed", err)
		} else {
			ok[telemetry.ScanSourceRuns] = true
			budget := newBudget(orDefault(s.RunConfirmBudget, DefaultRunConfirmBudget), wall*2/5)
			decided := s.confirmRuns(ctx, now, runs, leader, budget, seen)
			confirmBacklog[telemetry.ScanSourceRuns] = int64(budget.missed)
			runApp = map[string]telemetry.AppName{}
			inProgress, held := zeroAppAge(a.all), zeroAppAge(a.all)
			for i, r := range runs {
				d, has := decided[i]
				if r.Dead(now) || (has && d.drop) {
					continue
				}
				state, since := r.State, r.Since
				if has && d.state != "" {
					state, since = d.state, d.since
				}
				app := a.ofKey(r.IssuerKey)
				runApp[r.TenantKey.String()+"."+r.Run] = app
				k := telemetry.AppAge{App: app, Age: telemetry.AgeBucketOf(now.Sub(since))}
				if state == runrecord.StateHeld {
					held[k]++
				} else {
					inProgress[k]++
				}
			}
			next.RunsInProgress, next.RunsHeld = inProgress, held
		}
	}
	if s.Approvals != nil && (s.Runs == nil || runApp != nil) {
		sc, cancel := context.WithTimeout(ctx, sourceTimeout)
		approvals, err := s.Approvals.ScanLive(sc)
		cancel()
		if err != nil {
			fail("opsgauges: live approval scan failed", err)
		} else {
			ok[telemetry.ScanSourceApprovals] = true
			budget := newBudget(orDefault(s.ApprovalConfirmBudget, DefaultApprovalConfirmBudget), wall*2/5)
			decided := s.confirmApprovals(ctx, now, approvals, runApp, a, leader, budget, seen)
			confirmBacklog[telemetry.ScanSourceApprovals] = int64(budget.missed)
			pending := zeroAppAge(a.all)
			for i, ap := range approvals {
				d := decided[i]
				if d.drop {
					continue
				}
				app := d.app
				if app.IsZero() {
					if known, live := runApp[ap.TenantKey.String()+"."+ap.Run]; live {
						app = known
					} else {
						app = telemetry.UnknownAppName()
					}
				}
				pending[telemetry.AppAge{App: app, Age: telemetry.AgeBucketOf(now.Sub(ap.Since))}]++
			}
			next.ApprovalsPending = pending
		}
	}
	if s.Backlog != nil {
		sc, cancel := context.WithTimeout(ctx, sourceTimeout)
		entries, err := s.Backlog.Scan(sc)
		cancel()
		if err != nil {
			fail("opsgauges: signal backlog scan failed", err)
		} else {
			ok[telemetry.ScanSourceBacklog] = true
			s.countBacklog(ctx, now, entries, a, leader, newBudget(orDefault(s.HeadBudget, DefaultHeadBudget), wall/5), &next)
		}
	}
	if leader {
		next.ConfirmBacklog = confirmBacklog
	} else {
		next.ConfirmBacklog, next.SignalStalled, next.SignalStalledUnconfirmed = nil, nil, nil
	}

	s.mu.Lock()
	s.snap = next
	if runApp != nil {
		s.runApp = runApp
	}
	if s.lastOK == nil {
		s.lastOK = map[telemetry.ScanSource]time.Time{}
	}
	for src := range ok {
		s.lastOK[src] = now
	}
	s.mu.Unlock()
	if ok[telemetry.ScanSourceRuns] && ok[telemetry.ScanSourceApprovals] {
		for key := range s.confirmed {
			if !seen[key] {
				delete(s.confirmed, key)
			}
		}
		for key := range s.orphans {
			if !seen[key] {
				delete(s.orphans, key)
			}
		}
	}
	return firstErr
}

// due reports whether an entry needs confirming, and whether it is a first
// confirmation (never seen, or written again since): those go first.
func due(marks map[string]confirmMark, key string, revision uint64, now time.Time, every time.Duration) (needed, first bool) {
	m, ok := marks[key]
	if !ok || m.revision != revision {
		return true, true
	}
	return now.Sub(m.at) > every, false
}

// candidate is one entry due for a read, with its priority.
type candidate struct {
	i     int
	first bool
	at    time.Time
}

// byPriority orders first confirmations before periodic ones, and periodic
// ones oldest-confirmed first.
func byPriority(c []candidate) {
	sort.SliceStable(c, func(a, b int) bool {
		if c[a].first != c[b].first {
			return c[a].first
		}
		return c[a].at.Before(c[b].at)
	})
}

// runDecision is what confirming one live run decided: drop it, or count it
// with the record's state and age when they disagree with the entry.
type runDecision struct {
	drop  bool
	state string
	since time.Time
}

// confirmRuns removes dead entries and, on the lease holder, confirms due
// entries against their records in priority order within the budget.
func (s *Scanner) confirmRuns(ctx context.Context, now time.Time, runs []runrecord.LiveRun, leader bool, budget *readBudget, seen map[string]bool) map[int]runDecision {
	out := map[int]runDecision{}
	var cands []candidate
	for i, r := range runs {
		key := "run." + r.TenantKey.String() + "." + r.Run
		seen[key] = true
		if r.Dead(now) {
			// Not counted. The holder removes a dead held entry and a dead
			// running entry with no maximum end, each removal charged to the
			// read budget. A dead running entry with a maximum end is the
			// abandon sweep's to end, but only while its record still runs:
			// the holder reads the record (charged to the budget) and removes
			// the entry when the record is gone or terminal, so phantoms never
			// pile up ahead of real stuck runs in the sweep.
			if !leader || !budget.take() {
				continue
			}
			if r.State == runrecord.StateRunning && r.MaxEnd > 0 {
				if s.Records == nil {
					continue
				}
				rc, cancel := budget.readCtx(ctx)
				rec, err := s.Records.Get(rc, r.TenantKey, r.Run)
				cancel()
				if !errors.Is(err, runrecord.ErrNotFound) && (err != nil || rec.State == runrecord.StateRunning || rec.State == runrecord.StateHeld) {
					continue // still running (or unreadable): the sweep's
				}
			}
			s.reconcileIn(ctx, budget, func(c context.Context) error { return s.Runs.DeleteLive(c, r.TenantKey, r.Run, r.Revision) })
			continue
		}
		if !leader || s.Records == nil {
			continue
		}
		if needed, first := due(s.confirmed, key, r.Revision, now, confirmEvery); needed {
			cands = append(cands, candidate{i: i, first: first, at: s.confirmed[key].at})
		}
	}
	byPriority(cands)
	for _, c := range cands {
		r := runs[c.i]
		if !budget.take() {
			continue
		}
		rc, cancel := budget.readCtx(ctx)
		rec, err := s.Records.Get(rc, r.TenantKey, r.Run)
		cancel()
		switch {
		case errors.Is(err, runrecord.ErrNotFound) || (err == nil && rec.State != runrecord.StateRunning && rec.State != runrecord.StateHeld):
			s.reconcileIn(ctx, budget, func(c context.Context) error { return s.Runs.DeleteLive(c, r.TenantKey, r.Run, r.Revision) })
			out[c.i] = runDecision{drop: true}
			continue
		case err != nil:
			budget.missed++ // read, but not confirmed: still due
			continue
		}
		s.confirmed["run."+r.TenantKey.String()+"."+r.Run] = confirmMark{revision: r.Revision, at: now}
		if rec.State != r.State {
			s.reconcileIn(ctx, budget, func(c context.Context) error { return s.Runs.ResyncLive(c, r.TenantKey, r.Run) })
			since := time.Unix(rec.Started, 0)
			if rec.State == runrecord.StateHeld && rec.HeldSince > 0 {
				since = time.Unix(rec.HeldSince, 0)
			}
			out[c.i] = runDecision{state: rec.State, since: since}
		}
	}
	return out
}

// approvalDecision is what confirming one live approval decided: drop it, or
// count it under app (zero: the app of its live run, or unknown).
type approvalDecision struct {
	drop bool
	app  telemetry.AppName
}

// confirmApprovals, on the lease holder, confirms due approval entries
// against their records and resolves approvals whose run is missing from the
// live set against the run's record, in priority order within the budget. An
// approval of a missing run is removed only when that record is gone or
// terminal.
func (s *Scanner) confirmApprovals(ctx context.Context, now time.Time, approvals []approvalstate.LiveApproval, runApp map[string]telemetry.AppName, a apps, leader bool, budget *readBudget, seen map[string]bool) map[int]approvalDecision {
	out := map[int]approvalDecision{}
	var cands []candidate
	orphan := map[int]bool{}
	for i, ap := range approvals {
		key := "approval." + ap.Key
		seen[key] = true
		if !leader {
			continue
		}
		needed, first := due(s.confirmed, key, ap.Revision, now, confirmEvery)
		if _, live := runApp[ap.TenantKey.String()+"."+ap.Run]; !live && s.Records != nil {
			orphan[i] = true
			needed, first = true, true
		}
		if needed {
			cands = append(cands, candidate{i: i, first: first, at: s.confirmed[key].at})
		}
	}
	byPriority(cands)
	for _, c := range cands {
		ap := approvals[c.i]
		key := "approval." + ap.Key
		if needed, _ := due(s.confirmed, key, ap.Revision, now, confirmEvery); needed {
			if !budget.take() {
				continue
			}
			rc, cancel := budget.readCtx(ctx)
			rec, err := s.Approvals.Get(rc, ap.Key)
			cancel()
			switch {
			case errors.Is(err, approvalstate.ErrNotFound) || (err == nil && rec.State != approvalstate.StatePending):
				s.reconcileIn(ctx, budget, func(c context.Context) error { return s.Approvals.DeleteLive(c, ap.Key, ap.Revision) })
				out[c.i] = approvalDecision{drop: true}
				continue
			case err != nil:
				budget.missed++
				continue
			}
			s.confirmed[key] = confirmMark{revision: ap.Revision, at: now}
		}
		if !orphan[c.i] {
			continue
		}
		if m, ok := s.orphans[key]; ok && m.revision == ap.Revision && now.Sub(m.at) < orphanCacheTTL {
			if m.drop {
				out[c.i] = approvalDecision{drop: true}
			} else {
				out[c.i] = approvalDecision{app: m.app}
			}
			continue
		}
		if !budget.take() {
			continue
		}
		rc, cancel := budget.readCtx(ctx)
		rec, err := s.Records.Get(rc, ap.TenantKey, ap.Run)
		cancel()
		switch {
		case errors.Is(err, runrecord.ErrNotFound) || (err == nil && rec.State != runrecord.StateRunning && rec.State != runrecord.StateHeld):
			s.reconcileIn(ctx, budget, func(c context.Context) error { return s.Approvals.DeleteLive(c, ap.Key, ap.Revision) })
			out[c.i] = approvalDecision{drop: true}
			s.orphans[key] = orphanMark{revision: ap.Revision, at: now, drop: true}
		case err == nil:
			app := a.ofKey(rec.IssuerKey)
			out[c.i] = approvalDecision{app: app}
			s.orphans[key] = orphanMark{revision: ap.Revision, at: now, app: app}
		default:
			budget.missed++
		}
	}
	return out
}

// countBacklog counts the backlog index into next. On the lease holder, an
// entry past its stall bound is counted stalled only once its queue is
// confirmed (QueueState, cached per revision), removed when its queue is gone
// or its cutoff passed, and counted unconfirmed when it could not be read.
func (s *Scanner) countBacklog(ctx context.Context, now time.Time, entries []runsignals.BacklogEntry, a apps, leader bool, budget *readBudget, next *telemetry.OpsSnapshot) {
	backlog := map[telemetry.AppName]int64{}
	oldest := map[telemetry.AppName]float64{}
	stalled := map[telemetry.AppName]int64{}
	unconfirmed := map[telemetry.AppName]int64{}
	for _, app := range a.all {
		backlog[app], oldest[app], stalled[app], unconfirmed[app] = 0, 0, 0, 0
	}
	live := map[string]bool{}
	for _, e := range entries {
		app := a.ofName(e.App)
		key := e.TenantKey.String() + "." + e.Run
		live[key] = true
		if leader && e.StallAfter > 0 && now.Sub(e.Written) > e.StallAfter {
			state, past := s.queueState(ctx, now, key, e, budget)
			switch state {
			case queueGone:
				// A phantom of a lost final write: no queue, nothing to count.
				s.reconcileIn(ctx, budget, func(c context.Context) error { return s.Backlog.Delete(c, e.TenantKey, e.Run, e.Revision) })
				continue
			case queueConfirmed:
				if past {
					s.reconcileIn(ctx, budget, func(c context.Context) error { return s.Backlog.Delete(c, e.TenantKey, e.Run, e.Revision) })
					continue
				}
				stalled[app]++
			default:
				unconfirmed[app]++
			}
		}
		backlog[app] += int64(e.Count)
		oldest[app] = max(oldest[app], max(now.Sub(e.Oldest).Seconds(), 0))
	}
	for key := range s.heads {
		if !live[key] {
			delete(s.heads, key)
		}
	}
	next.SignalBacklog, next.SignalOldestAge = backlog, oldest
	next.SignalStalled, next.SignalStalledUnconfirmed = stalled, unconfirmed
}

// The answers queueState gives about a stalled backlog entry.
const (
	queueUnknown = iota
	queueGone
	queueConfirmed
)

// queueState asks the authority, RunSignals/QueueState, whether the run still
// has a queue and, when it has, whether the entry is past its cutoff; both
// answers are trusted together for headCacheTTL for the same entry revision.
// Every read (the queue's, and the run record's for the cutoff) is charged to
// the budget. Without a reader, out of budget, or when a read fails, the
// answer is unknown.
func (s *Scanner) queueState(ctx context.Context, now time.Time, key string, e runsignals.BacklogEntry, budget *readBudget) (int, bool) {
	if s.Heads == nil {
		return queueUnknown, false
	}
	if m, ok := s.heads[key]; ok && m.revision == e.Revision && now.Sub(m.at) < headCacheTTL {
		return queueConfirmed, m.past
	}
	if !budget.take() {
		return queueUnknown, false
	}
	rc, cancel := budget.readCtx(ctx)
	present, err := s.Heads.QueuePresent(rc, e.TenantKey, e.Run)
	cancel()
	switch {
	case err != nil:
		return queueUnknown, false
	case !present:
		delete(s.heads, key)
		return queueGone, false
	}
	past, known := s.pastCutoff(ctx, now, e, budget)
	if !known {
		return queueUnknown, false
	}
	s.heads[key] = confirmMark{revision: e.Revision, at: now, past: past}
	return queueConfirmed, past
}

// pastCutoff reports whether a stalled entry's signals are past their cutoff,
// max(max end, held_until) + 24 h, and whether that could be decided. The
// entry's own max end decides when it is not yet past; only then is the run
// record read (charged to the budget) for its held_until. An unknown cutoff is
// never past.
func (s *Scanner) pastCutoff(ctx context.Context, now time.Time, e runsignals.BacklogEntry, budget *readBudget) (past, known bool) {
	if e.MaxEnd > 0 && !now.After(time.Unix(e.MaxEnd, 0).Add(runsignals.SignalWindow)) {
		return false, true
	}
	maxEnd, heldUntil := e.MaxEnd, int64(0)
	if s.Records != nil {
		if !budget.take() {
			return false, false
		}
		c, cancel := budget.readCtx(ctx)
		rec, err := s.Records.Get(c, e.TenantKey, e.Run)
		cancel()
		switch {
		case err == nil:
			if rec.MaxEnd > 0 {
				maxEnd = rec.MaxEnd
			}
			heldUntil = rec.HeldUntil
		case errors.Is(err, runrecord.ErrNotFound):
		default:
			return false, false
		}
	}
	end := max(maxEnd, heldUntil)
	return end > 0 && now.After(time.Unix(end, 0).Add(runsignals.SignalWindow)), true
}

// reconcileIn runs one revision-guarded delete under the phase's deadline
// (cut to reconcileTimeout); a failure is counted and logged with a fixed
// message and retried next scan.
func (s *Scanner) reconcileIn(ctx context.Context, budget *readBudget, del func(context.Context) error) {
	cctx, cancel := budget.readCtx(ctx)
	defer cancel()
	if err := del(cctx); err != nil {
		telemetry.Metrics().DependencyErrors.Add(cctx, telemetry.DependencyNATS)
		slog.Warn("opsgauges: reconcile delete failed")
	}
}

// zeroAppAge reports every age bucket of every app (the registry's and
// unknown), at 0 until counted, so a dashboard sees a series fall to 0 rather
// than vanish.
func zeroAppAge(all []telemetry.AppName) map[telemetry.AppAge]int64 {
	out := make(map[telemetry.AppAge]int64, len(all)*len(telemetry.AgeBuckets()))
	for _, app := range all {
		for _, age := range telemetry.AgeBuckets() {
			out[telemetry.AppAge{App: app, Age: age}] = 0
		}
	}
	return out
}
