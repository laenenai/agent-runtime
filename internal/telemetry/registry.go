package telemetry

import (
	"context"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

// RecordRegistryInvalid increments agentruntime.registry.invalid for one issuer
// registry record refused during a KV lookup. The metric carries no labels:
// issuer ids and certificate pins never become metric label values.
func RecordRegistryInvalid(ctx context.Context) {
	c, err := otel.Meter("agent-runtime/telemetry").Int64Counter(
		"agentruntime.registry.invalid",
		metric.WithDescription("Issuer registry records refused during a certificate lookup."),
	)
	if err != nil {
		return
	}
	c.Add(ctx, 1)
}

// RecordProviderInvalid increments agentruntime.toolgw.providers.invalid for
// one provider record refused while the tool_providers bucket is watched. The
// metric carries no labels: record contents and secret references never become
// metric label values.
func RecordProviderInvalid(ctx context.Context) {
	c, err := otel.Meter("agent-runtime/telemetry").Int64Counter(
		"agentruntime.toolgw.providers.invalid",
		metric.WithDescription("Provider records refused while watching tool_providers."),
	)
	if err != nil {
		return
	}
	c.Add(ctx, 1)
}
