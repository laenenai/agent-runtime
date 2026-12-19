package telemetry

import (
	"context"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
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

// SkillStoreLayer is where a skill bundle failed its integrity check: the
// node's local cache or the shared per-tenant store. It is a bounded label.
type SkillStoreLayer string

// The skill store layers.
const (
	SkillStoreLayerCache SkillStoreLayer = "cache"
	SkillStoreLayerStore SkillStoreLayer = "store"
)

// RecordSkillStoreIntegrity increments agentruntime.skills.store.integrity
// {layer} for one stored skill bundle whose bytes no longer match its hash
// (or no longer decrypt). The only label is the layer: skill names, hashes and
// tenant keys never become metric label values.
func RecordSkillStoreIntegrity(ctx context.Context, layer SkillStoreLayer) {
	c, err := otel.Meter("agent-runtime/telemetry").Int64Counter(
		"agentruntime.skills.store.integrity",
		metric.WithDescription("Stored skill bundles that failed their hash or decryption check, by layer."),
	)
	if err != nil {
		return
	}
	c.Add(ctx, 1, metric.WithAttributes(attribute.String("layer", string(layer))))
}
