package telemetry

import (
	"context"
	"errors"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// AgeBucket is the bounded age label of the stuck-work gauges.
type AgeBucket string

// The age buckets: under a minute, one to ten minutes, ten minutes to an hour,
// and over an hour.
const (
	AgeLT1m    AgeBucket = "lt_1m"
	Age1mTo10m AgeBucket = "1m_10m"
	Age10mTo1h AgeBucket = "10m_1h"
	AgeGT1h    AgeBucket = "gt_1h"
)

// AgeBuckets returns every age label value, youngest first.
func AgeBuckets() []AgeBucket { return []AgeBucket{AgeLT1m, Age1mTo10m, Age10mTo1h, AgeGT1h} }

// AgeBucketOf returns the bucket of an age. A negative age (clock skew) is the
// youngest bucket.
func AgeBucketOf(d time.Duration) AgeBucket {
	switch {
	case d < time.Minute:
		return AgeLT1m
	case d < 10*time.Minute:
		return Age1mTo10m
	case d < time.Hour:
		return Age10mTo1h
	default:
		return AgeGT1h
	}
}

func knownAgeBucket(a AgeBucket) bool {
	for _, k := range AgeBuckets() {
		if a == k {
			return true
		}
	}
	return false
}

// SignalKind is a run signal's kind (§17), the kind label of
// agentruntime.signals.attempts.
type SignalKind string

// The signal kinds.
const (
	SignalKindApprovalRequested SignalKind = "approval_requested"
	SignalKindApprovalResolved  SignalKind = "approval_resolved"
	SignalKindRunStopped        SignalKind = "run_stopped"
)

// SignalKinds returns every signal kind label value.
func SignalKinds() []SignalKind {
	return []SignalKind{SignalKindApprovalRequested, SignalKindApprovalResolved, SignalKindRunStopped}
}

// SignalAttemptOutcome is the outcome of one delivery attempt that made a
// call: the app's ACCEPTED (applied), DUPLICATE or STALE, or a failed call.
type SignalAttemptOutcome string

// The attempt outcomes.
const (
	SignalAttemptApplied   SignalAttemptOutcome = "applied"
	SignalAttemptDuplicate SignalAttemptOutcome = "duplicate"
	SignalAttemptStale     SignalAttemptOutcome = "stale"
	SignalAttemptFailed    SignalAttemptOutcome = "failed"
)

// SignalAttemptOutcomes returns every attempt outcome label value.
func SignalAttemptOutcomes() []SignalAttemptOutcome {
	return []SignalAttemptOutcome{SignalAttemptApplied, SignalAttemptDuplicate, SignalAttemptStale, SignalAttemptFailed}
}

// SignalAttemptsCounter records agentruntime.signals.attempts.
type SignalAttemptsCounter struct{ c metric.Int64Counter }

// Add records one delivery attempt. A kind outside SignalKinds() records
// nothing; an outcome outside the set is recorded as failed. It carries no
// run, signal or approval id.
func (m SignalAttemptsCounter) Add(ctx context.Context, app AppName, kind SignalKind, outcome SignalAttemptOutcome) {
	if m.c == nil || app.IsZero() {
		return
	}
	knownKind := false
	for _, k := range SignalKinds() {
		if k == kind {
			knownKind = true
		}
	}
	if !knownKind {
		return
	}
	knownOutcome := false
	for _, o := range SignalAttemptOutcomes() {
		if o == outcome {
			knownOutcome = true
		}
	}
	if !knownOutcome {
		outcome = SignalAttemptFailed
	}
	m.c.Add(ctx, 1, metric.WithAttributes(
		attribute.String("app", app.String()),
		attribute.String("kind", string(kind)),
		attribute.String("outcome", string(outcome)),
	))
}

// ControlKind is an app control's target kind (§10), the kind label of
// agentruntime.controls.active.
type ControlKind string

// The control target kinds of §10 that a stop can name.
const (
	ControlKindThread ControlKind = "thread"
	ControlKindRun    ControlKind = "run"
	ControlKindSpace  ControlKind = "space"
	ControlKindSkill  ControlKind = "skill"
	ControlKindTool   ControlKind = "tool"
	ControlKindTenant ControlKind = "tenant"
)

// ControlKinds returns every control kind label value.
func ControlKinds() []ControlKind {
	return []ControlKind{ControlKindThread, ControlKindRun, ControlKindSpace, ControlKindSkill, ControlKindTool, ControlKindTenant}
}

// ControlKindOf returns the label of a stored stop target's kind, and false
// for anything outside §10's set.
func ControlKindOf(kind string) (ControlKind, bool) {
	for _, k := range ControlKinds() {
		if string(k) == kind {
			return k, true
		}
	}
	return "", false
}

// ScanSource is the bounded source label of agentruntime.ops.scan_age: one
// store the ops scanner reads.
type ScanSource string

// The scan sources.
const (
	ScanSourceRuns      ScanSource = "runs"
	ScanSourceApprovals ScanSource = "approvals"
	ScanSourceBacklog   ScanSource = "backlog"
)

// ScanSources returns every scan source label value.
func ScanSources() []ScanSource {
	return []ScanSource{ScanSourceRuns, ScanSourceApprovals, ScanSourceBacklog}
}

// AppAge is the {app, age} label pair of the stuck-work gauges.
type AppAge struct {
	App AppName
	Age AgeBucket
}

// OpsSnapshot is one reading of the observable ops gauges (Task 14b). Every
// key is a typed, bounded label: an app name, an age bucket or a control
// kind; never a run, thread, tenant, approval or signal id.
type OpsSnapshot struct {
	// RunsInProgress, ApprovalsPending and RunsHeld are the stuck-work
	// gauges agentruntime.runs.in_progress, agentruntime.approvals.pending and
	// agentruntime.runs.held.
	RunsInProgress   map[AppAge]int64
	ApprovalsPending map[AppAge]int64
	RunsHeld         map[AppAge]int64
	// SignalBacklog is agentruntime.signals.backlog: pending run signals.
	SignalBacklog map[AppName]int64
	// SignalOldestAge is agentruntime.signals.oldest_age: the age in seconds
	// of the oldest pending run signal.
	SignalOldestAge map[AppName]float64
	// SignalStalled is agentruntime.signals.stalled: runs whose pending
	// signals' backlog entry was not rewritten within its stall bound (three
	// times the outbox's maximum backoff), so no delivery chain is driving it.
	SignalStalled map[AppName]int64
	// SignalStalledUnconfirmed is agentruntime.signals.stalled_unconfirmed:
	// entries past their stall bound whose queue the scan could not confirm
	// (RunSignals unreachable, or the read budget spent), so an outage never
	// reads as zero stalled.
	SignalStalledUnconfirmed map[AppName]int64
	// ControlsActive is agentruntime.controls.active: app stops in force.
	ControlsActive map[ControlKind]int64
	// ScanAge is agentruntime.ops.scan_age: seconds since each source's last
	// successful scan, so a frozen snapshot is visible.
	ScanAge map[ScanSource]float64
	// ConfirmBacklog is agentruntime.ops.confirm_backlog: live entries due for
	// a check against their record that this scan could not read.
	ConfirmBacklog map[ScanSource]int64
	// Leader is agentruntime.ops.leader: 1 on the instance holding the repair
	// lease, 0 elsewhere; nil reports nothing.
	Leader *int64
}

// OpsLeader is the Leader value for an instance that does or does not hold
// the repair lease.
func OpsLeader(holding bool) *int64 {
	v := int64(0)
	if holding {
		v = 1
	}
	return &v
}

// RegisterOpsGauges registers the observable ops gauges on the global meter;
// one callback reads source at each collection. Every control kind is always
// reported (0 when absent). A zero app or an age or kind outside its set is
// never recorded. The returned function unregisters the callback.
func RegisterOpsGauges(source func() OpsSnapshot) (func(), error) {
	if source == nil {
		return nil, errors.New("telemetry: ops gauges need a source")
	}
	m := otel.Meter(metricMeterName)
	inProgress, err1 := m.Int64ObservableGauge("agentruntime.runs.in_progress",
		metric.WithDescription("Runs in progress by app and age."))
	pending, err2 := m.Int64ObservableGauge("agentruntime.approvals.pending",
		metric.WithDescription("Pending approvals by app and age."))
	held, err3 := m.Int64ObservableGauge("agentruntime.runs.held",
		metric.WithDescription("Held runs by app and time held."))
	backlog, err4 := m.Int64ObservableGauge("agentruntime.signals.backlog",
		metric.WithDescription("Pending run signals by app (§17)."))
	oldest, err5 := m.Float64ObservableGauge("agentruntime.signals.oldest_age",
		metric.WithDescription("Age of the oldest pending run signal by app."), metric.WithUnit("s"))
	active, err6 := m.Int64ObservableGauge("agentruntime.controls.active",
		metric.WithDescription("App stops in force by target kind (§10)."))
	stalled, err7 := m.Int64ObservableGauge("agentruntime.signals.stalled",
		metric.WithDescription("Runs with pending signals no delivery chain has touched within its stall bound, by app."))
	scanAge, err8 := m.Float64ObservableGauge("agentruntime.ops.scan_age",
		metric.WithDescription("Seconds since the ops scanner last read each source."), metric.WithUnit("s"))
	unconfirmed, err9 := m.Int64ObservableGauge("agentruntime.signals.stalled_unconfirmed",
		metric.WithDescription("Backlog entries past their stall bound whose queue could not be confirmed, by app."))
	confirmBacklog, err10 := m.Int64ObservableGauge("agentruntime.ops.confirm_backlog",
		metric.WithDescription("Live entries due for a check against their record that the last scan could not read."))
	leader, err11 := m.Int64ObservableGauge("agentruntime.ops.leader",
		metric.WithDescription("1 on the instance holding the ops repair lease, 0 elsewhere."))
	if err := errors.Join(err1, err2, err3, err4, err5, err6, err7, err8, err9, err10, err11); err != nil {
		return nil, err
	}
	reg, err := m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		snap := source()
		observeAppAge(o, inProgress, snap.RunsInProgress)
		observeAppAge(o, pending, snap.ApprovalsPending)
		observeAppAge(o, held, snap.RunsHeld)
		for app, n := range snap.SignalBacklog {
			if !app.IsZero() {
				o.ObserveInt64(backlog, n, metric.WithAttributes(attribute.String("app", app.String())))
			}
		}
		for app, age := range snap.SignalOldestAge {
			if !app.IsZero() {
				o.ObserveFloat64(oldest, age, metric.WithAttributes(attribute.String("app", app.String())))
			}
		}
		for app, n := range snap.SignalStalled {
			if !app.IsZero() {
				o.ObserveInt64(stalled, n, metric.WithAttributes(attribute.String("app", app.String())))
			}
		}
		for app, n := range snap.SignalStalledUnconfirmed {
			if !app.IsZero() {
				o.ObserveInt64(unconfirmed, n, metric.WithAttributes(attribute.String("app", app.String())))
			}
		}
		for src, n := range snap.ConfirmBacklog {
			if knownScanSource(src) {
				o.ObserveInt64(confirmBacklog, n, metric.WithAttributes(attribute.String("source", string(src))))
			}
		}
		if snap.Leader != nil {
			o.ObserveInt64(leader, *snap.Leader)
		}
		for src, age := range snap.ScanAge {
			if knownScanSource(src) {
				o.ObserveFloat64(scanAge, age, metric.WithAttributes(attribute.String("source", string(src))))
			}
		}
		for _, kind := range ControlKinds() {
			o.ObserveInt64(active, snap.ControlsActive[kind], metric.WithAttributes(attribute.String("kind", string(kind))))
		}
		return nil
	}, inProgress, pending, held, backlog, oldest, active, stalled, scanAge, unconfirmed, confirmBacklog, leader)
	if err != nil {
		return nil, err
	}
	return func() { _ = reg.Unregister() }, nil
}

func knownScanSource(s ScanSource) bool {
	for _, k := range ScanSources() {
		if s == k {
			return true
		}
	}
	return false
}

// OpsGaugeNames returns the observable ops gauges: per-store values every
// runtime instance reports alike, so a dashboard takes their max across
// instances, never their sum.
func OpsGaugeNames() []string {
	return []string{
		"agentruntime.runs.in_progress",
		"agentruntime.approvals.pending",
		"agentruntime.runs.held",
		"agentruntime.signals.backlog",
		"agentruntime.signals.oldest_age",
		"agentruntime.signals.stalled",
		"agentruntime.signals.stalled_unconfirmed",
		"agentruntime.ops.confirm_backlog",
		"agentruntime.controls.active",
		"agentruntime.ops.scan_age",
		"agentruntime.ops.leader",
	}
}

func observeAppAge(o metric.Observer, g metric.Int64Observable, values map[AppAge]int64) {
	for k, n := range values {
		if k.App.IsZero() || !knownAgeBucket(k.Age) {
			continue
		}
		o.ObserveInt64(g, n, metric.WithAttributes(
			attribute.String("app", k.App.String()),
			attribute.String("age", string(k.Age)),
		))
	}
}
