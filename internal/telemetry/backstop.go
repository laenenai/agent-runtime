package telemetry

import (
	"context"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// BackstopSweepError is the bounded operation label of
// agentruntime.sandbox.backstop_sweep.errors.
type BackstopSweepError string

// The per-bucket backstop sweep failure operations.
const (
	BackstopSweepOpenBucket   BackstopSweepError = "open_bucket"
	BackstopSweepListObjects  BackstopSweepError = "list_objects"
	BackstopSweepDeleteObject BackstopSweepError = "delete_object"
	BackstopSweepErrorOther   BackstopSweepError = "other"
)

// BackstopSweepErrorsCounter records failed per-bucket backstop operations.
type BackstopSweepErrorsCounter struct{ c metric.Int64Counter }

// NewBackstopSweepErrorsCounter returns the counter on mp (the global meter
// provider when nil).
func NewBackstopSweepErrorsCounter(mp metric.MeterProvider) BackstopSweepErrorsCounter {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	return BackstopSweepErrorsCounter{c: counter(mp.Meter(metricMeterName),
		"agentruntime.sandbox.backstop_sweep.errors",
		"Failed per-bucket backstop sweep operations, by operation.")}
}

// Add records one failed operation. An unknown operation is other, never a
// caller-provided label.
func (m BackstopSweepErrorsCounter) Add(ctx context.Context, reason BackstopSweepError) {
	if m.c == nil {
		return
	}
	switch reason {
	case BackstopSweepOpenBucket, BackstopSweepListObjects, BackstopSweepDeleteObject:
	default:
		reason = BackstopSweepErrorOther
	}
	m.c.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", string(reason))))
}

// BackstopArchiveLostReason is the bounded reason label of
// agentruntime.sandbox.backstop_archive_lost.
type BackstopArchiveLostReason string

// The backstop archive loss reasons.
const (
	// BackstopArchiveLostUnconfirmed: the node destroyed an expired
	// sandbox's VM after its whole retry window passed without the runtime
	// confirming the staged archive's finalization.
	BackstopArchiveLostUnconfirmed BackstopArchiveLostReason = "finalize_unconfirmed"
)

// BackstopArchiveLostCounter records
// agentruntime.sandbox.backstop_archive_lost: backstop expiries that
// destroyed a sandbox before the runtime confirmed its workspace archive
// was durably finalized. The only label is the reason: tenant keys, thread
// ids, session ids and claim ids never become metric label values.
type BackstopArchiveLostCounter struct{ c metric.Int64Counter }

// NewBackstopArchiveLostCounter returns the counter on mp (the global meter
// provider when nil).
func NewBackstopArchiveLostCounter(mp metric.MeterProvider) BackstopArchiveLostCounter {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	return BackstopArchiveLostCounter{c: counter(mp.Meter(metricMeterName),
		"agentruntime.sandbox.backstop_archive_lost",
		"Backstop expiries that destroyed a sandbox before the runtime confirmed its staged archive was finalized, by reason.")}
}

// Add records one lost archive. An unknown reason is recorded as the
// unconfirmed one, never a caller-provided label.
func (m BackstopArchiveLostCounter) Add(ctx context.Context, reason BackstopArchiveLostReason) {
	if m.c == nil {
		return
	}
	if reason != BackstopArchiveLostUnconfirmed {
		reason = BackstopArchiveLostUnconfirmed
	}
	m.c.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", string(reason))))
}

// StagingCeilingSweptReason is the bounded reason label of
// agentruntime.sandbox.staging.ceiling_swept.
type StagingCeilingSweptReason string

// The staging ceiling sweep reasons.
const (
	// StagingCeilingClaimLifetime: the claim record was still live while its
	// absolute StartedAt-plus-lifetime bound passed, so the sweep retired its
	// chunks despite liveness.
	StagingCeilingClaimLifetime StagingCeilingSweptReason = "claim_lifetime"
)

// StagingCeilingSweptCounter records agentruntime.sandbox.staging.ceiling_swept.
// It counts staging chunk sets the backstop sweep retired because their claim
// passed the absolute lifetime ceiling while it still looked live. The only
// label is the reason: tenant keys, thread ids and claim ids never become
// metric label values.
type StagingCeilingSweptCounter struct{ c metric.Int64Counter }

// NewStagingCeilingSweptCounter returns the counter on mp (the global meter
// provider when nil).
func NewStagingCeilingSweptCounter(mp metric.MeterProvider) StagingCeilingSweptCounter {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	return StagingCeilingSweptCounter{c: counter(mp.Meter(metricMeterName),
		"agentruntime.sandbox.staging.ceiling_swept",
		"Staging chunk sets swept by the absolute claim lifetime ceiling while their claim still looked live, by reason.")}
}

// Add records one swept set. An unknown reason is recorded as the claim
// lifetime ceiling, never a caller-provided label.
func (m StagingCeilingSweptCounter) Add(ctx context.Context, reason StagingCeilingSweptReason) {
	if m.c == nil {
		return
	}
	if reason != StagingCeilingClaimLifetime {
		reason = StagingCeilingClaimLifetime
	}
	m.c.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", string(reason))))
}
