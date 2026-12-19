package opsgauges_test

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/opsgauges"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

const (
	issA = "https://a.example"
	issB = "https://b.example"
)

// apps is a fixed issuer registry with two apps.
type apps struct{}

func (apps) Issuers() []appauth.Issuer {
	return []appauth.Issuer{{Iss: issA, Name: "app-a"}, {Iss: issB, Name: "app-b"}}
}

// env is the scanner over real run, approval and backlog stores on an
// in-process NATS, with a clock the test moves.
type env struct {
	records   *runrecord.Store
	approvals *approvalstate.Store
	backlog   *runsignals.BacklogStore
	scanner   *opsgauges.Scanner
	runs      *toggleRuns
	heads     *fakeHeads
	js        jetstream.JetStream
	now       time.Time
}

// fakeHeads answers RunSignals/Head: a queue is present unless the run is
// listed as gone; err fails every read.
type fakeHeads struct {
	gone  map[string]bool
	err   error
	calls int
}

func (f *fakeHeads) QueuePresent(_ context.Context, _ tenancy.Key, run string) (bool, error) {
	f.calls++
	if f.err != nil {
		return false, f.err
	}
	return !f.gone[run], nil
}

// toggleRuns is the live run source with a switch that fails its scan.
type toggleRuns struct {
	opsgauges.RunSource
	fail bool
}

func (r *toggleRuns) ScanLive(ctx context.Context) ([]runrecord.LiveRun, error) {
	if r.fail {
		return nil, errors.New("nats down")
	}
	return r.RunSource.ScanLive(ctx)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	backlog, err := runsignals.OpenBacklog(ctx, js)
	if err != nil {
		t.Fatalf("OpenBacklog: %v", err)
	}
	e := &env{records: records, approvals: approvals, backlog: backlog, now: time.Now(), js: js, heads: &fakeHeads{gone: map[string]bool{}}}
	e.runs = &toggleRuns{RunSource: records}
	e.scanner = &opsgauges.Scanner{
		Runs:      e.runs,
		Records:   records,
		Approvals: approvals,
		Backlog:   backlog,
		Heads:     e.heads,
		Apps:      apps{},
		Now:       func() time.Time { return e.now },
	}
	return e
}

// putRun writes a run record as the run does: running at start, then held or
// finished through the store's transitions.
func (e *env) putRun(t *testing.T, iss, tenant, run, state string, started time.Time) tenancy.Key {
	t.Helper()
	ctx := context.Background()
	tk := tenancy.KeyFor(iss, tenant)
	rec := runrecord.Record{
		TenantKey: tk,
		IssuerKey: tenancy.IssuerKeyFor(iss),
		AT:        "at_" + run,
		MJTI:      "mjti-" + run,
		State:     runrecord.StateRunning,
		Started:   started.Unix(),
		MaxEnd:    started.Add(7 * 24 * time.Hour).Unix(),
	}
	if err := e.records.Put(ctx, run, rec); err != nil {
		t.Fatalf("put run: %v", err)
	}
	var won bool
	var err error
	switch state {
	case runrecord.StateRunning:
		return tk
	case runrecord.StateHeld:
		won, err = e.records.SetHeld(ctx, tk, run, time.Now().Add(time.Hour).Unix())
	default:
		won, err = e.records.SetState(ctx, tk, run, runrecord.StateRunning, state)
	}
	if err != nil || !won {
		t.Fatalf("move run to %s: %v %v", state, won, err)
	}
	return tk
}

func (e *env) scan(t *testing.T) telemetry.OpsSnapshot {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.scanner.Scan(ctx); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return e.scanner.Snapshot()
}

func appAge(name string, age telemetry.AgeBucket) telemetry.AppAge {
	return telemetry.AppAge{App: telemetry.AppNameFromRegistry(name), Age: age}
}

// gaugePoints registers the scanner's gauges with a test reader and returns
// the collected ops gauge points by name.
func gaugePoints(t *testing.T, s *opsgauges.Scanner) map[string][]telemetry.TestMetricPoint {
	t.Helper()
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	unregister, err := s.Register()
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	t.Cleanup(unregister)
	out := map[string][]telemetry.TestMetricPoint{}
	for _, p := range collect() {
		out[p.Name] = append(out[p.Name], p)
	}
	return out
}

func pointValue(points []telemetry.TestMetricPoint, labels map[string]string) (int64, bool) {
	for _, p := range points {
		match := len(p.Labels) == len(labels)
		for k, v := range labels {
			if p.Labels[k] != v {
				match = false
			}
		}
		if match {
			return p.Value, true
		}
	}
	return 0, false
}

// TestStuckWorkGaugesByAgeBucket proves a run started 15 minutes ago counts in
// 10m_1h for its app, a run started now in lt_1m, and that a pending approval
// counts by its age for the app of its run; finished runs and decided
// approvals count nowhere; every bucket of every registry app is reported.
func TestStuckWorkGaugesByAgeBucket(t *testing.T) {
	e := newEnv(t)
	start := e.now
	tkA := e.putRun(t, issA, "t1", "run-old", runrecord.StateRunning, start.Add(-15*time.Minute))
	e.putRun(t, issB, "t1", "run-new", runrecord.StateRunning, start)
	e.putRun(t, issA, "t2", "run-old-2", runrecord.StateRunning, start.Add(-2*time.Hour))
	e.putRun(t, issA, "t3", "run-done", runrecord.StateFinished, start.Add(-15*time.Minute))

	ctx := context.Background()
	pendingKey, _ := approvalstate.Key(tkA, "run-old", "aw_1")
	if _, err := e.approvals.Create(ctx, pendingKey, "run:run-old", "sha256:x"); err != nil {
		t.Fatalf("create approval: %v", err)
	}
	decidedKey, _ := approvalstate.Key(tkA, "run-old", "aw_2")
	if _, err := e.approvals.Create(ctx, decidedKey, "run:run-old", "sha256:x"); err != nil {
		t.Fatalf("create approval: %v", err)
	}
	if won, _, err := e.approvals.Transition(ctx, decidedKey,
		approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{State: approvalstate.StateDecided, Author: "approve:j1"}); err != nil || !won {
		t.Fatalf("decide approval: won=%v err=%v", won, err)
	}

	snap := e.scan(t)
	want := map[telemetry.AppAge]int64{
		appAge("app-a", telemetry.Age10mTo1h): 1,
		appAge("app-a", telemetry.AgeGT1h):    1,
		appAge("app-b", telemetry.AgeLT1m):    1,
	}
	for _, app := range []string{"app-a", "app-b"} {
		for _, age := range telemetry.AgeBuckets() {
			k := appAge(app, age)
			got, ok := snap.RunsInProgress[k]
			if !ok {
				t.Errorf("runs.in_progress has no %s/%s point", app, age)
			}
			if got != want[k] {
				t.Errorf("runs.in_progress[%s/%s] = %d, want %d", app, age, got, want[k])
			}
		}
	}
	if got := snap.ApprovalsPending[appAge("app-a", telemetry.AgeLT1m)]; got != 1 {
		t.Errorf("approvals.pending[app-a/lt_1m] = %d, want 1 (all: %v)", got, snap.ApprovalsPending)
	}
	// Fifteen minutes later the same pending approval is in 10m_1h.
	e.now = start.Add(15 * time.Minute)
	snap = e.scan(t)
	if got := snap.ApprovalsPending[appAge("app-a", telemetry.Age10mTo1h)]; got != 1 {
		t.Errorf("approvals.pending[app-a/10m_1h] after 15 min = %d, want 1 (all: %v)", got, snap.ApprovalsPending)
	}
	if got := snap.RunsInProgress[appAge("app-b", telemetry.Age10mTo1h)]; got != 1 {
		t.Errorf("runs.in_progress[app-b/10m_1h] after 15 min = %d, want 1", got)
	}

	// Through the exported gauges (the clock is 15 minutes on: app-a's runs
	// are 30 minutes and 2 h 15 old).
	points := gaugePoints(t, e.scanner)
	for age, want := range map[string]int64{"lt_1m": 0, "1m_10m": 0, "10m_1h": 1, "gt_1h": 1} {
		if v, ok := pointValue(points["agentruntime.runs.in_progress"], map[string]string{"app": "app-a", "age": age}); !ok || v != want {
			t.Errorf("runs.in_progress{app-a, %s} = %d (%v), want %d", age, v, ok, want)
		}
	}
	if v, ok := pointValue(points["agentruntime.approvals.pending"], map[string]string{"app": "app-a", "age": "10m_1h"}); !ok || v != 1 {
		t.Errorf("approvals.pending{app-a, 10m_1h} = %d (%v), want 1", v, ok)
	}
}

// TestHeldRunsGauge proves a held run counts in agentruntime.runs.held for its
// app by the time it has been held, and not in runs.in_progress.
func TestHeldRunsGauge(t *testing.T) {
	e := newEnv(t)
	start := e.now
	e.putRun(t, issA, "t1", "run-held", runrecord.StateHeld, start.Add(-3*time.Hour))
	e.putRun(t, issA, "t1", "run-running", runrecord.StateRunning, start)
	e.putRun(t, issB, "t1", "run-cancelled", runrecord.StateFinished, start)

	snap := e.scan(t)
	if got := snap.RunsHeld[appAge("app-a", telemetry.AgeLT1m)]; got != 1 {
		t.Errorf("runs.held[app-a/lt_1m] = %d, want 1 (held just now; all: %v)", got, snap.RunsHeld)
	}
	var total int64
	for _, n := range snap.RunsHeld {
		total += n
	}
	if total != 1 {
		t.Errorf("runs.held total = %d, want 1", total)
	}
	if got := snap.RunsInProgress[appAge("app-a", telemetry.AgeLT1m)]; got != 1 {
		t.Errorf("runs.in_progress[app-a/lt_1m] = %d, want 1 (the held run is not in progress)", got)
	}
	e.now = start.Add(5 * time.Minute)
	snap = e.scan(t)
	if got := snap.RunsHeld[appAge("app-a", telemetry.Age1mTo10m)]; got != 1 {
		t.Errorf("runs.held[app-a/1m_10m] after 5 min = %d, want 1", got)
	}
	points := gaugePoints(t, e.scanner)
	if v, ok := pointValue(points["agentruntime.runs.held"], map[string]string{"app": "app-a", "age": "1m_10m"}); !ok || v != 1 {
		t.Errorf("runs.held{app-a, 1m_10m} = %d (%v), want 1", v, ok)
	}
	if v, ok := pointValue(points["agentruntime.runs.held"], map[string]string{"app": "app-b", "age": "1m_10m"}); !ok || v != 0 {
		t.Errorf("runs.held{app-b, 1m_10m} = %d (%v), want a 0 point", v, ok)
	}
}

// TestOpsGaugeLabelsBounded proves no ops gauge label value passes LooksLikeID
// and each gauge carries exactly its bounded label keys, with run, tenant and
// approval ids all present in the scanned stores. A run of an issuer that is
// not in the registry counts under app unknown.
func TestOpsGaugeLabelsBounded(t *testing.T) {
	e := newEnv(t)
	start := e.now
	tk := e.putRun(t, issA, "t1", "run_01J9ZQ3W4X5Y6Z7A8B9C0D1E2F", runrecord.StateRunning, start.Add(-20*time.Minute))
	e.putRun(t, issA, "t2", "run_held_0123456789abcdef0123456789abcdef", runrecord.StateHeld, start)
	e.putRun(t, "https://gone.example", "t1", "run_gone", runrecord.StateRunning, start)
	key, _ := approvalstate.Key(tk, "run_01J9ZQ3W4X5Y6Z7A8B9C0D1E2F", "aw_01J9ZQ3W4X5Y6Z7A8B9C0D1E2F")
	if _, err := e.approvals.Create(context.Background(), key, "run:x", "sha256:x"); err != nil {
		t.Fatalf("create approval: %v", err)
	}
	if err := e.backlog.Note(context.Background(), tk, "run_01J9ZQ3W4X5Y6Z7A8B9C0D1E2F", runsignals.BacklogNote{
		App: telemetry.AppNameFromRegistry("app-a"), StallAfter: time.Minute,
		Queue: []runsignals.Queued{{ID: "sg_0123456789abcdef0123456789abcdef", Kind: runsignals.KindRunStopped, Seq: 1}},
	}); err != nil {
		t.Fatalf("backlog Note: %v", err)
	}
	e.scan(t)

	labelKeys := map[string][]string{
		"agentruntime.runs.in_progress":   {"age", "app"},
		"agentruntime.approvals.pending":  {"age", "app"},
		"agentruntime.runs.held":          {"age", "app"},
		"agentruntime.signals.backlog":    {"app"},
		"agentruntime.signals.oldest_age": {"app"},
		"agentruntime.signals.stalled":    {"app"},
		"agentruntime.ops.scan_age":       {"source"},
	}
	points := gaugePoints(t, e.scanner)
	allowedApps := map[string]bool{"app-a": true, "app-b": true, "unknown": true}
	for name, keys := range labelKeys {
		if len(points[name]) == 0 {
			t.Errorf("%s recorded no point", name)
		}
		for _, p := range points[name] {
			if len(p.Labels) != len(keys) {
				t.Errorf("%s labels = %v, want exactly %v", name, p.Labels, keys)
			}
			for _, k := range keys {
				if _, ok := p.Labels[k]; !ok {
					t.Errorf("%s is missing label %s: %v", name, k, p.Labels)
				}
			}
			for k, v := range p.Labels {
				if telemetry.LooksLikeID(v) {
					t.Errorf("%s label %s=%q looks like an id", name, k, v)
				}
			}
			if _, hasApp := p.Labels["app"]; hasApp && !allowedApps[p.Labels["app"]] {
				t.Errorf("%s app label %q is not a registry name or unknown", name, p.Labels["app"])
			}
		}
	}
	if v, ok := pointValue(points["agentruntime.runs.in_progress"], map[string]string{"app": "unknown", "age": "lt_1m"}); !ok || v != 1 {
		t.Errorf("runs.in_progress{unknown, lt_1m} = %d (%v), want 1", v, ok)
	}
	if v, ok := pointValue(points["agentruntime.signals.backlog"], map[string]string{"app": "app-a"}); !ok || v != 1 {
		t.Errorf("signals.backlog{app-a} = %d (%v), want 1", v, ok)
	}
}

func (e *env) note(t *testing.T, tk tenancy.Key, run, app string, maxEnd time.Time, stallAfter time.Duration, seqs ...uint64) {
	t.Helper()
	q := make([]runsignals.Queued, 0, len(seqs))
	for _, s := range seqs {
		q = append(q, runsignals.Queued{Kind: runsignals.KindRunStopped, Seq: s})
	}
	if err := e.backlog.Note(context.Background(), tk, run, runsignals.BacklogNote{
		App: telemetry.AppNameFromRegistry(app), MaxEnd: maxEnd.Unix(), StallAfter: stallAfter, Queue: q,
	}); err != nil {
		t.Fatalf("Note: %v", err)
	}
}

// TestStalledBacklogKeptAndCounted proves a backlog entry whose delivery chain
// stopped stays, keeps its oldest age and counts as stalled, until its signal
// cutoff, max(max end, held_until) + 24 h, passes; then the scan removes it
// (Kin review 1).
func TestStalledBacklogKeptAndCounted(t *testing.T) {
	e := newEnv(t)
	start := e.now
	tk := tenancy.KeyFor(issA, "t1")
	e.note(t, tk, "run-stalled", "app-a", start.Add(time.Hour), time.Second, 1, 2)
	e.note(t, tk, "run-live", "app-a", start.Add(time.Hour), time.Hour, 1)
	app := telemetry.AppNameFromRegistry("app-a")

	snap := e.scan(t)
	if snap.SignalBacklog[app] != 3 || snap.SignalStalled[app] != 0 {
		t.Fatalf("fresh: backlog %d stalled %d, want 3 and 0", snap.SignalBacklog[app], snap.SignalStalled[app])
	}
	// The chain stops: 20 minutes without a write.
	e.now = start.Add(20 * time.Minute)
	snap = e.scan(t)
	if snap.SignalBacklog[app] != 3 || snap.SignalStalled[app] != 1 {
		t.Fatalf("stopped chain: backlog %d stalled %d, want 3 and 1", snap.SignalBacklog[app], snap.SignalStalled[app])
	}
	if got := snap.SignalOldestAge[app]; got < 20*60-1 {
		t.Fatalf("oldest age = %.0fs, want at least 20 minutes", got)
	}
	// A day later the run is still within its cutoff (max end + 24 h).
	e.now = start.Add(24 * time.Hour)
	if snap = e.scan(t); snap.SignalStalled[app] != 2 {
		t.Fatalf("within the cutoff: stalled %d, want 2", snap.SignalStalled[app])
	}
	// Past the cutoff the stalled entries are removed; nothing is counted.
	e.now = start.Add(26 * time.Hour)
	snap = e.scan(t)
	if snap.SignalBacklog[app] != 0 || snap.SignalStalled[app] != 0 {
		t.Fatalf("past the cutoff: backlog %d stalled %d, want 0 and 0", snap.SignalBacklog[app], snap.SignalStalled[app])
	}
	left, err := e.backlog.Scan(context.Background())
	if err != nil || len(left) != 0 {
		t.Fatalf("entries left past the cutoff: %v %v", left, err)
	}
	points := gaugePoints(t, e.scanner)
	if v, ok := pointValue(points["agentruntime.signals.stalled"], map[string]string{"app": "app-a"}); !ok || v != 0 {
		t.Errorf("signals.stalled{app-a} = %d (%v), want a 0 point", v, ok)
	}
}

// TestStalledCutoffFromRunRecord proves a held run's cutoff counts its
// held_until from the run record, not only the entry's max end.
func TestStalledCutoffFromRunRecord(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	start := e.now
	tk := tenancy.KeyFor(issA, "t1")
	if err := e.records.Put(ctx, "run-h", runrecord.Record{
		TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor(issA), AT: "at_1", MJTI: "m-h",
		State: runrecord.StateRunning, Started: start.Unix(), MaxEnd: start.Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	heldUntil := start.Add(48 * time.Hour)
	if won, err := e.records.SetHeld(ctx, tk, "run-h", heldUntil.Unix()); err != nil || !won {
		t.Fatalf("SetHeld: %v %v", won, err)
	}
	e.note(t, tk, "run-h", "app-a", start.Add(time.Hour), time.Second, 1)
	app := telemetry.AppNameFromRegistry("app-a")
	// Past max end + 24 h, but within held_until + 24 h: kept.
	e.now = heldUntil.Add(23 * time.Hour)
	if snap := e.scan(t); snap.SignalStalled[app] != 1 {
		t.Fatalf("held run's stalled entry was removed before held_until + 24 h")
	}
	// Past held_until + 24 h: removed.
	e.now = heldUntil.Add(25 * time.Hour)
	if snap := e.scan(t); snap.SignalStalled[app] != 0 || snap.SignalBacklog[app] != 0 {
		t.Fatalf("held run's stalled entry was kept past held_until + 24 h")
	}
}

// TestBacklogAppNotInRegistryIsUnknown proves a stored app name that is
// well formed but not a loaded registry name is labelled unknown (Kin review 6).
func TestBacklogAppNotInRegistryIsUnknown(t *testing.T) {
	e := newEnv(t)
	e.note(t, tenancy.KeyFor(issA, "t1"), "run-z", "app-z", e.now.Add(time.Hour), time.Minute, 1)
	snap := e.scan(t)
	if got := snap.SignalBacklog[telemetry.UnknownAppName()]; got != 1 {
		t.Fatalf("backlog{unknown} = %d, want 1 (all: %v)", got, snap.SignalBacklog)
	}
	if _, ok := snap.SignalBacklog[telemetry.AppNameFromRegistry("app-z")]; ok {
		t.Fatalf("app-z, no registry name, became a label: %v", snap.SignalBacklog)
	}
}

// TestRunScanFailureKeepsApprovals proves a failed run scan keeps the previous
// approvals snapshot instead of labelling every pending approval unknown, the
// unknown series is zero-filled, and the frozen source shows on scan_age
// (Kin review 3, 8).
func TestRunScanFailureKeepsApprovals(t *testing.T) {
	e := newEnv(t)
	start := e.now
	tk := e.putRun(t, issA, "t1", "run-1", runrecord.StateRunning, start)
	key, _ := approvalstate.Key(tk, "run-1", "aw_1")
	if _, err := e.approvals.Create(context.Background(), key, "run:run-1", "sha256:x"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	snap := e.scan(t)
	if got := snap.ApprovalsPending[appAge("app-a", telemetry.AgeLT1m)]; got != 1 {
		t.Fatalf("approvals.pending{app-a} = %d, want 1", got)
	}
	unknown := telemetry.AppAge{App: telemetry.UnknownAppName(), Age: telemetry.AgeGT1h}
	if v, ok := snap.RunsInProgress[unknown]; !ok || v != 0 {
		t.Fatalf("runs.in_progress{unknown, gt_1h} = %d (%v), want a 0 point", v, ok)
	}
	if got := snap.ScanAge[telemetry.ScanSourceRuns]; got != 0 {
		t.Fatalf("scan_age{runs} right after a scan = %.0f, want 0", got)
	}

	e.runs.fail = true
	e.now = start.Add(2 * time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.scanner.Scan(ctx); err == nil {
		t.Fatal("Scan with a failing run source returned no error")
	}
	snap = e.scanner.Snapshot()
	if got := snap.ApprovalsPending[appAge("app-a", telemetry.AgeLT1m)]; got != 1 {
		t.Fatalf("after a failed run scan approvals.pending{app-a} = %d, want the previous 1 (all: %v)", got, snap.ApprovalsPending)
	}
	for k, v := range snap.ApprovalsPending {
		if k.App == telemetry.UnknownAppName() && v != 0 {
			t.Fatalf("a failed run scan labelled approvals unknown: %v", snap.ApprovalsPending)
		}
	}
	if got := snap.ScanAge[telemetry.ScanSourceRuns]; got < 119 {
		t.Fatalf("scan_age{runs} after a failed scan = %.0f, want about 120", got)
	}
	if got := snap.ScanAge[telemetry.ScanSourceBacklog]; got != 0 {
		t.Fatalf("scan_age{backlog} = %.0f, want 0 (its scan succeeded)", got)
	}
	points := gaugePoints(t, e.scanner)
	if v, ok := pointValue(points["agentruntime.ops.scan_age"], map[string]string{"source": "runs"}); !ok || v < 119 {
		t.Errorf("ops.scan_age{runs} = %d (%v), want about 120", v, ok)
	}
}

// TestDeadLiveEntriesReconciled proves what a lost terminal write left in the
// live sets is never counted: a running run an hour past its maximum end (left
// in the set for the abandon sweep), a held run three hours past its
// held_until (removed), and a pending approval whose run is gone (removed).
func TestDeadLiveEntriesReconciled(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	start := e.now
	tk := tenancy.KeyFor(issA, "t1")
	put := func(run string, maxEnd time.Time) {
		t.Helper()
		if err := e.records.Put(ctx, run, runrecord.Record{
			TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor(issA), AT: "at_1", MJTI: "m-" + run,
			State: runrecord.StateRunning, Started: start.Unix(), MaxEnd: maxEnd.Unix(),
		}); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}
	put("run-dead", start.Add(time.Minute))
	put("run-alive", start.Add(7*24*time.Hour))
	put("run-held", start.Add(7*24*time.Hour))
	if won, err := e.records.SetHeld(ctx, tk, "run-held", start.Add(time.Minute).Unix()); err != nil || !won {
		t.Fatalf("SetHeld: %v %v", won, err)
	}
	orphan, _ := approvalstate.Key(tk, "run-gone", "aw_1")
	if _, err := e.approvals.Create(ctx, orphan, "run:run-gone", "sha256:x"); err != nil {
		t.Fatalf("Create: %v", err)
	}

	e.now = start.Add(4 * time.Hour)
	snap := e.scan(t)
	var inProgress, held, pending int64
	for _, n := range snap.RunsInProgress {
		inProgress += n
	}
	for _, n := range snap.RunsHeld {
		held += n
	}
	for _, n := range snap.ApprovalsPending {
		pending += n
	}
	if inProgress != 1 || held != 0 || pending != 0 {
		t.Fatalf("in progress %d, held %d, pending %d; want only run-alive", inProgress, held, pending)
	}
	// The dead running run is not counted but stays in the live set: Task 9's
	// abandon sweep reads it there and ends it (SetAbandoned clears it). The
	// dead held run is removed.
	live, err := e.records.ScanLive(ctx)
	got := map[string]bool{}
	for _, l := range live {
		got[l.Run] = true
	}
	if err != nil || len(live) != 2 || !got["run-alive"] || !got["run-dead"] {
		t.Fatalf("live runs after reconcile = %+v, %v; want run-alive and run-dead", live, err)
	}
	if left, err := e.approvals.ScanLive(ctx); err != nil || len(left) != 0 {
		t.Fatalf("live approvals after reconcile = %+v, %v; want none", left, err)
	}
}

// TestStalledNeedsHeadConfirmation proves a backlog entry past its stall bound
// counts as stalled only when RunSignals/Head confirms a queue (Kin review
// round 2, item 1): with no queue it is a phantom of a lost final write and is
// removed; when Head cannot be read it stays in the backlog, not stalled.
func TestStalledNeedsHeadConfirmation(t *testing.T) {
	e := newEnv(t)
	start := e.now
	tk := tenancy.KeyFor(issA, "t1")
	app := telemetry.AppNameFromRegistry("app-a")
	e.note(t, tk, "run-phantom", "app-a", start.Add(time.Hour), time.Second, 1)
	e.note(t, tk, "run-unread", "app-a", start.Add(time.Hour), time.Second, 1)
	e.heads.gone["run-phantom"] = true

	e.now = start.Add(20 * time.Minute)
	e.heads.err = errors.New("ingress down")
	snap := e.scan(t)
	if snap.SignalStalled[app] != 0 || snap.SignalBacklog[app] != 2 || snap.SignalStalledUnconfirmed[app] != 2 {
		t.Fatalf("Head unreadable: stalled %d unconfirmed %d backlog %d, want 0, 2 and 2 (an outage never reads as zero stalled)",
			snap.SignalStalled[app], snap.SignalStalledUnconfirmed[app], snap.SignalBacklog[app])
	}
	e.heads.err = nil
	snap = e.scan(t)
	if snap.SignalStalled[app] != 1 || snap.SignalBacklog[app] != 1 {
		t.Fatalf("Head read: stalled %d backlog %d, want 1 (the real queue) and 1", snap.SignalStalled[app], snap.SignalBacklog[app])
	}
	left, err := e.backlog.Scan(context.Background())
	if err != nil || len(left) != 1 || left[0].Run != "run-unread" {
		t.Fatalf("entries left = %+v, %v; want only the confirmed one", left, err)
	}
}

// TestOrphanApprovalKeptWhileRunRecordLive proves a pending approval whose run
// is missing from the live set (its live write failed) is not deleted while
// the run's record is still running, and counts under the run's app; once the
// record is terminal it is removed (Kin review round 2, item 3a).
func TestOrphanApprovalKeptWhileRunRecordLive(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	start := e.now
	tk := e.putRun(t, issA, "t1", "run-1", runrecord.StateRunning, start)
	key, _ := approvalstate.Key(tk, "run-1", "aw_1")
	if _, err := e.approvals.Create(ctx, key, "run:run-1", "sha256:x"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	live, err := e.records.ScanLive(ctx)
	if err != nil || len(live) != 1 {
		t.Fatalf("ScanLive = %v, %v", live, err)
	}
	// The run's live entry is lost.
	if err := e.records.DeleteLive(ctx, tk, "run-1", live[0].Revision); err != nil {
		t.Fatalf("DeleteLive: %v", err)
	}
	e.now = start.Add(30 * time.Minute)
	snap := e.scan(t)
	if got := snap.ApprovalsPending[appAge("app-a", telemetry.Age10mTo1h)]; got != 1 {
		t.Fatalf("approval of a live-but-missing run: pending{app-a, 10m_1h} = %d, want 1 (all: %v)", got, snap.ApprovalsPending)
	}
	if left, _ := e.approvals.ScanLive(ctx); len(left) != 1 {
		t.Fatalf("the approval's live entry was deleted: %v", left)
	}
	if won, err := e.records.SetState(ctx, tk, "run-1", runrecord.StateRunning, runrecord.StateFinished); err != nil || !won {
		t.Fatalf("SetState: %v %v", won, err)
	}
	e.now = e.now.Add(61 * time.Second) // past the cached run-record answer
	snap = e.scan(t)
	var pending int64
	for _, n := range snap.ApprovalsPending {
		pending += n
	}
	if pending != 0 {
		t.Fatalf("approval of a finished run still counted: %v", snap.ApprovalsPending)
	}
	if left, _ := e.approvals.ScanLive(ctx); len(left) != 0 {
		t.Fatalf("the approval of a finished run kept its live entry: %v", left)
	}
}

// putRaw writes a live entry directly, as a delayed write that lost a race
// would leave it.
func (e *env) putRaw(t *testing.T, bucket, key, value string) {
	t.Helper()
	ctx := context.Background()
	kv, err := e.js.KeyValue(ctx, bucket)
	if err != nil {
		t.Fatalf("bucket %s: %v", bucket, err)
	}
	if _, err := kv.Put(ctx, key, []byte(value)); err != nil {
		t.Fatalf("put %s: %v", key, err)
	}
}

// TestPhantomLiveEntriesRemoved proves an entry whose record disagrees is not
// counted: a held entry that a delayed SetHeld write put back after the run
// was cancelled, and a pending approval whose delete failed after it was
// decided, are removed when confirmed against their records (Kin review round
// 2, minors 1 and 2).
func TestPhantomLiveEntriesRemoved(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	start := e.now
	tk := e.putRun(t, issA, "t1", "run-c", runrecord.StateHeld, start)
	if won, err := e.records.SetCancelled(ctx, tk, "run-c", runrecord.StateHeld, "stopped_by_app"); err != nil || !won {
		t.Fatalf("SetCancelled: %v %v", won, err)
	}
	e.putRaw(t, runrecord.BucketRunsLive, tk.String()+".run-c",
		`{"issuer_key":"`+tenancy.IssuerKeyFor(issA).String()+`","state":"held","since":`+itoa(start.Unix())+`,"held_until":`+itoa(start.Add(time.Hour).Unix())+`}`)
	// The approval's run is live, so only the confirmation against the
	// approval record can find the phantom.
	e.putRun(t, issA, "t1", "run-live", runrecord.StateRunning, start)
	key, _ := approvalstate.Key(tk, "run-live", "aw_1")
	if _, err := e.approvals.Create(ctx, key, "run:run-live", "sha256:x"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if won, _, err := e.approvals.Transition(ctx, key, approvalstate.Record{State: approvalstate.StatePending},
		approvalstate.Record{State: approvalstate.StateDecided, Author: "x"}); err != nil || !won {
		t.Fatalf("Transition: %v %v", won, err)
	}
	e.putRaw(t, approvalstate.BucketApprovalsLive, key, `{"since":`+itoa(start.Unix())+`}`)

	snap := e.scan(t)
	var held, pending int64
	for _, n := range snap.RunsHeld {
		held += n
	}
	for _, n := range snap.ApprovalsPending {
		pending += n
	}
	if held != 0 || pending != 0 {
		t.Fatalf("phantoms counted: held %d, pending %d", held, pending)
	}
	if l, _ := e.records.ScanLive(ctx); len(l) != 1 || l[0].Run != "run-live" {
		t.Fatalf("phantom held entry left: %+v", l)
	}
	if l, _ := e.approvals.ScanLive(ctx); len(l) != 0 {
		t.Fatalf("phantom pending entry left: %+v", l)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// TestRunningWithoutMaxEndReconciled proves a running entry with no maximum
// end is removed an hour past its start plus the maximum run life (Kin review
// round 2, minor 5).
func TestRunningWithoutMaxEndReconciled(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	tk := tenancy.KeyFor(issA, "t1")
	if err := e.records.Put(ctx, "run-old", runrecord.Record{
		TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor(issA), AT: "at_1", MJTI: "m-old",
		State: runrecord.StateRunning, Started: e.now.Unix(),
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	e.now = e.now.Add(runrecord.MaxRunLife + 2*time.Hour)
	snap := e.scan(t)
	var n int64
	for _, v := range snap.RunsInProgress {
		n += v
	}
	if n != 0 {
		t.Fatalf("a run past its maximum life is still in progress: %v", snap.RunsInProgress)
	}
}

// countingRecords is the run record source, counting reads and optionally
// slow.
type countingRecords struct {
	opsgauges.RecordSource
	delay time.Duration
	calls int
}

func (c *countingRecords) Get(ctx context.Context, tk tenancy.Key, run string) (runrecord.Record, error) {
	c.calls++
	if c.delay > 0 {
		select {
		case <-time.After(c.delay):
		case <-ctx.Done():
			return runrecord.Record{}, ctx.Err()
		}
	}
	return c.RecordSource.Get(ctx, tk, run)
}

// TestConfirmPrioritizesNewEntries proves the confirm budget goes first to
// never-seen and rewritten entries, then to periodic re-confirms, and that
// agentruntime.ops.confirm_backlog shows what was due and not read (Kin review
// round 3, item 2).
func TestConfirmPrioritizesNewEntries(t *testing.T) {
	e := newEnv(t)
	start := e.now
	for i := range 5 {
		e.putRun(t, issA, "t1", "run-"+itoa(int64(i)), runrecord.StateRunning, start)
	}
	e.scan(t) // confirms all five
	// A phantom appears: a held entry of a cancelled run.
	tk := e.putRun(t, issA, "t1", "run-c", runrecord.StateHeld, start)
	if won, err := e.records.SetCancelled(context.Background(), tk, "run-c", runrecord.StateHeld, "stopped_by_app"); err != nil || !won {
		t.Fatalf("SetCancelled: %v %v", won, err)
	}
	e.putRaw(t, runrecord.BucketRunsLive, tk.String()+".run-c",
		`{"issuer_key":"`+tenancy.IssuerKeyFor(issA).String()+`","state":"held","since":`+itoa(start.Unix())+`,"held_until":`+itoa(start.Add(time.Hour).Unix())+`}`)
	// Eleven minutes on, the five are due again; the budget is one read.
	e.now = start.Add(11 * time.Minute)
	e.scanner.RunConfirmBudget = 1
	snap := e.scan(t)
	var held int64
	for _, n := range snap.RunsHeld {
		held += n
	}
	if held != 0 {
		t.Fatalf("the new phantom was not confirmed first: held %d", held)
	}
	if got := snap.ConfirmBacklog[telemetry.ScanSourceRuns]; got != 5 {
		t.Fatalf("confirm_backlog{runs} = %d, want the 5 periodic re-confirms left", got)
	}
	points := gaugePoints(t, e.scanner)
	if v, ok := pointValue(points["agentruntime.ops.confirm_backlog"], map[string]string{"source": "runs"}); !ok || v != 5 {
		t.Errorf("ops.confirm_backlog{runs} = %d (%v), want 5", v, ok)
	}
}

// TestSlowConfirmDoesNotFreezeLaterSources proves a slow record store spends
// only the confirm loop's wall time: the scan ends quickly, the approval and
// backlog scans still run, and the unread entries show as backlog (Kin review
// round 3, item 2).
func TestSlowConfirmDoesNotFreezeLaterSources(t *testing.T) {
	e := newEnv(t)
	for i := range 20 {
		e.putRun(t, issA, "t1", "run-"+itoa(int64(i)), runrecord.StateRunning, e.now)
	}
	tk := tenancy.KeyFor(issA, "t1")
	e.note(t, tk, "run-0", "app-a", e.now.Add(time.Hour), time.Minute, 1)
	slow := &countingRecords{RecordSource: e.records, delay: 200 * time.Millisecond}
	e.scanner.Records = slow
	e.scanner.ConfirmWallTime = 500 * time.Millisecond
	began := time.Now()
	snap := e.scan(t)
	if took := time.Since(began); took > 2*time.Second {
		t.Fatalf("scan took %s with a slow store, want the confirm loop capped", took)
	}
	if snap.ScanAge[telemetry.ScanSourceBacklog] != 0 || snap.ScanAge[telemetry.ScanSourceApprovals] != 0 {
		t.Fatalf("later sources did not run: scan ages %v", snap.ScanAge)
	}
	if snap.SignalBacklog[telemetry.AppNameFromRegistry("app-a")] != 1 {
		t.Fatalf("backlog not counted: %v", snap.SignalBacklog)
	}
	if got := snap.ConfirmBacklog[telemetry.ScanSourceRuns]; got < 15 {
		t.Fatalf("confirm_backlog{runs} = %d, want the unread entries (at least 15 of 20)", got)
	}
}

// TestConfirmOnlyOnLeaseHolder proves an instance without the lease reads no
// record and no queue and removes nothing; it still counts, and reports no
// stalled or confirm-backlog series (Kin review round 3, item 2).
func TestConfirmOnlyOnLeaseHolder(t *testing.T) {
	e := newEnv(t)
	tk := e.putRun(t, issA, "t1", "run-1", runrecord.StateRunning, e.now)
	e.note(t, tk, "run-1", "app-a", e.now.Add(time.Hour), time.Second, 1)
	counting := &countingRecords{RecordSource: e.records}
	e.scanner.Records = counting
	e.scanner.Leader = func() bool { return false }
	e.now = e.now.Add(10 * time.Minute)
	snap := e.scan(t)
	if counting.calls != 0 || e.heads.calls != 0 {
		t.Fatalf("a non-holder read %d records and %d queues, want none", counting.calls, e.heads.calls)
	}
	if snap.RunsInProgress[appAge("app-a", telemetry.Age10mTo1h)] != 1 || snap.SignalBacklog[telemetry.AppNameFromRegistry("app-a")] != 1 {
		t.Fatalf("a non-holder stopped counting: %v %v", snap.RunsInProgress, snap.SignalBacklog)
	}
	if snap.SignalStalled != nil || snap.SignalStalledUnconfirmed != nil || snap.ConfirmBacklog != nil {
		t.Fatalf("a non-holder reported holder-only gauges: %v %v %v", snap.SignalStalled, snap.SignalStalledUnconfirmed, snap.ConfirmBacklog)
	}
	e.scanner.Leader = func() bool { return true }
	e.scan(t)
	if counting.calls == 0 || e.heads.calls == 0 {
		t.Fatal("the holder read no record or queue")
	}
}

// TestHeadReadsCachedAndBudgeted proves queue reads are budgeted per scan
// (the rest count as stalled_unconfirmed) and a confirmed queue is not read
// again for the same entry revision within the cache time (Kin review round
// 3, minor 1).
func TestHeadReadsCachedAndBudgeted(t *testing.T) {
	e := newEnv(t)
	tk := tenancy.KeyFor(issA, "t1")
	for i := range 3 {
		e.note(t, tk, "run-"+itoa(int64(i)), "app-a", e.now.Add(time.Hour), time.Second, 1)
	}
	app := telemetry.AppNameFromRegistry("app-a")
	e.scanner.HeadBudget = 2
	e.now = e.now.Add(10 * time.Minute)
	snap := e.scan(t)
	if e.heads.calls != 2 || snap.SignalStalled[app] != 2 || snap.SignalStalledUnconfirmed[app] != 1 {
		t.Fatalf("first scan: %d reads, stalled %d, unconfirmed %d; want 2, 2, 1", e.heads.calls, snap.SignalStalled[app], snap.SignalStalledUnconfirmed[app])
	}
	snap = e.scan(t)
	if e.heads.calls != 3 || snap.SignalStalled[app] != 3 || snap.SignalStalledUnconfirmed[app] != 0 {
		t.Fatalf("second scan: %d reads in all, stalled %d, unconfirmed %d; want 3 (two cached), 3, 0", e.heads.calls, snap.SignalStalled[app], snap.SignalStalledUnconfirmed[app])
	}
}

// TestOrphanAnswerCached proves the run-record answer for an approval whose
// run is missing from the live set is cached per approval revision for about
// a minute (Kin's approval item 2).
func TestOrphanAnswerCached(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	tk := e.putRun(t, issA, "t1", "run-1", runrecord.StateRunning, e.now)
	key, _ := approvalstate.Key(tk, "run-1", "aw_1")
	if _, err := e.approvals.Create(ctx, key, "run:run-1", "sha256:x"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	live, _ := e.records.ScanLive(ctx)
	if err := e.records.DeleteLive(ctx, tk, "run-1", live[0].Revision); err != nil {
		t.Fatalf("DeleteLive: %v", err)
	}
	counting := &countingRecords{RecordSource: e.records}
	e.scanner.Records = counting
	e.scan(t)
	e.scan(t)
	if counting.calls != 1 {
		t.Fatalf("two scans within a minute read the run record %d times, want 1", counting.calls)
	}
	e.now = e.now.Add(61 * time.Second)
	snap := e.scan(t)
	if counting.calls != 2 {
		t.Fatalf("a scan after the cache time read the run record %d times in all, want 2", counting.calls)
	}
	if snap.ApprovalsPending[appAge("app-a", telemetry.Age1mTo10m)] != 1 {
		t.Fatalf("the cached answer lost the run's app: %v", snap.ApprovalsPending)
	}
}

// TestCutoffCachedAndDeletesBudgeted proves the cutoff answer of a confirmed
// stalled entry is cached with its queue answer, and that removing dead
// entries is charged to the read budget, so a slow NATS cannot stretch the
// scan (Kin's approval item 3).
func TestCutoffCachedAndDeletesBudgeted(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	start := e.now
	// A held run whose entry's own max end has passed: the cutoff needs the
	// run record's held_until.
	tk := tenancy.KeyFor(issA, "t1")
	if err := e.records.Put(ctx, "run-h", runrecord.Record{
		TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor(issA), AT: "at_1", MJTI: "m-h",
		State: runrecord.StateRunning, Started: start.Unix(), MaxEnd: start.Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if won, err := e.records.SetHeld(ctx, tk, "run-h", start.Add(72*time.Hour).Unix()); err != nil || !won {
		t.Fatalf("SetHeld: %v %v", won, err)
	}
	e.note(t, tk, "run-h", "app-a", start.Add(time.Hour), time.Second, 1)
	counting := &countingRecords{RecordSource: e.records}
	e.scanner.Records = counting
	e.scanner.Runs = nil // only the backlog reads the record here
	e.scanner.Approvals = nil
	e.now = start.Add(30 * time.Hour)
	e.scan(t)
	e.scan(t)
	if counting.calls != 1 || e.heads.calls != 1 {
		t.Fatalf("two scans read the record %d and the queue %d times, want 1 and 1 (cached)", counting.calls, e.heads.calls)
	}

	// Five dead held entries, a budget of two reads: two are removed per scan.
	e2 := newEnv(t)
	for i := range 5 {
		tk2 := e2.putRun(t, issA, "t1", "run-d"+itoa(int64(i)), runrecord.StateHeld, e2.now)
		_ = tk2
	}
	e2.scanner.RunConfirmBudget = 2
	e2.now = e2.now.Add(5 * time.Hour)
	e2.scan(t)
	if l, _ := e2.records.ScanLive(ctx); len(l) != 3 {
		t.Fatalf("live entries after one scan with a budget of 2 = %d, want 3 left", len(l))
	}
}

// TestLeaderGauge proves agentruntime.ops.leader is 1 on the lease holder and
// 0 elsewhere (Kin's approval item 4).
func TestLeaderGauge(t *testing.T) {
	e := newEnv(t)
	holding := false
	e.scanner.Leader = func() bool { return holding }
	e.scan(t)
	points := gaugePoints(t, e.scanner)
	if v, ok := pointValue(points["agentruntime.ops.leader"], map[string]string{}); !ok || v != 0 {
		t.Fatalf("ops.leader on a non-holder = %d (%v), want 0", v, ok)
	}
	holding = true
	points = gaugePoints(t, e.scanner)
	if v, ok := pointValue(points["agentruntime.ops.leader"], map[string]string{}); !ok || v != 1 {
		t.Fatalf("ops.leader on the holder = %d (%v), want 1", v, ok)
	}
}

// TestDeadRunningPhantomRemoved proves a dead running entry with a maximum end
// is checked against its record by the holder: when the record is finished or
// missing, the entry is removed in one scan, so phantoms never pile up ahead
// of real stuck runs in the abandon sweep (Kin review of 7b8c803).
func TestDeadRunningPhantomRemoved(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	start := e.now
	tk := e.putRun(t, issA, "t1", "run-finished", runrecord.StateFinished, start)
	past := start.Add(-3 * time.Hour).Unix()
	phantom := `{"issuer_key":"` + tenancy.IssuerKeyFor(issA).String() + `","state":"running","since":` + itoa(past) + `,"started":` + itoa(past) + `,"max_end":` + itoa(past) + `}`
	e.putRaw(t, runrecord.BucketRunsLive, tk.String()+".run-finished", phantom)
	e.putRaw(t, runrecord.BucketRunsLive, tk.String()+".run-missing", phantom)
	// A real stuck run stays for the sweep.
	if err := e.records.Put(ctx, "run-stuck", runrecord.Record{
		TenantKey: tk, IssuerKey: tenancy.IssuerKeyFor(issA), AT: "at_1", MJTI: "m-stuck",
		State: runrecord.StateRunning, Started: past, MaxEnd: past,
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	e.scan(t)
	live, err := e.records.ScanLive(ctx)
	if err != nil || len(live) != 1 || live[0].Run != "run-stuck" {
		t.Fatalf("live set after one scan = %+v, %v; want only the real stuck run", live, err)
	}
}
