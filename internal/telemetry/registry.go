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

// SkillStoreResult is the outcome of one shared skill store lookup or write.
// It is a bounded label.
type SkillStoreResult string

// The skill store results.
const (
	// SkillStoreHit is a load served from the shared store.
	SkillStoreHit SkillStoreResult = "hit"
	// SkillStoreMiss is a load the store had no copy for.
	SkillStoreMiss SkillStoreResult = "miss"
	// SkillStoreFallback is a load whose stored copy could not be used
	// (corrupt, or rewritten while it was read) and went to the source.
	SkillStoreFallback SkillStoreResult = "fallback"
	// SkillStoreUnavailable is a load whose store or key service failed.
	SkillStoreUnavailable SkillStoreResult = "unavailable"
	// SkillStoreWriteFailed is a write-through that did not complete.
	SkillStoreWriteFailed SkillStoreResult = "write_failed"
)

// RecordSkillStoreResult increments agentruntime.skills.store.result{result}.
// The only label is the result: skill names, hashes and tenant keys never
// become metric label values.
func RecordSkillStoreResult(ctx context.Context, result SkillStoreResult) {
	c, err := otel.Meter("agent-runtime/telemetry").Int64Counter(
		"agentruntime.skills.store.result",
		metric.WithDescription("Shared skill store lookups and writes, by result."),
	)
	if err != nil {
		return
	}
	c.Add(ctx, 1, metric.WithAttributes(attribute.String("result", string(result))))
}
