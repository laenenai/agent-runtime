package telemetry

import (
	"context"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// PutVerifyReason is the bounded reason label of
// agentruntime.natsx.put_verify_failed.
type PutVerifyReason string

// The put verification failure reasons.
const (
	// PutVerifyChunkCount: the object stream holds a different number of
	// chunk messages under the object's chunk subject than the object's
	// meta claims.
	PutVerifyChunkCount PutVerifyReason = "chunk_count"
)

// PutVerifyFailedCounter records agentruntime.natsx.put_verify_failed: object
// store puts whose stored chunks did not match the published meta. The only
// label is the reason: tenant keys, bucket names, object names, NUIDs and
// sizes never become metric label values.
type PutVerifyFailedCounter struct{ c metric.Int64Counter }

// NewPutVerifyFailedCounter returns the counter on mp (the global meter
// provider when nil).
func NewPutVerifyFailedCounter(mp metric.MeterProvider) PutVerifyFailedCounter {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	return PutVerifyFailedCounter{c: counter(mp.Meter(metricMeterName),
		"agentruntime.natsx.put_verify_failed",
		"Object store puts whose stored chunks did not match the published meta, by reason.")}
}

// Add records one failed verification. An unknown reason is recorded as the
// chunk count, never a caller-provided label.
func (m PutVerifyFailedCounter) Add(ctx context.Context, reason PutVerifyReason) {
	if m.c == nil {
		return
	}
	if reason != PutVerifyChunkCount {
		reason = PutVerifyChunkCount
	}
	m.c.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", string(reason))))
}
