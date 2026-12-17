package telemetry

import (
	"context"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// RecordContextDrop counts n inbound trace-context values dropped before they
// became a span. The metric carries only the fixed signal value; the dropped
// value itself is never recorded.
func RecordContextDrop(ctx context.Context, n int64) {
	if n <= 0 {
		return
	}
	c, err := otel.Meter("agent-runtime/telemetry").Int64Counter(
		"agentruntime.telemetry.redacted",
		metric.WithDescription("Telemetry attributes dropped by the allow-list."),
	)
	if err != nil {
		return
	}
	c.Add(ctx, n, metric.WithAttributes(attribute.String("signal", SignalContext.String())))
}
