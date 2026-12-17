package telemetry_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// TestMetricNamesAndLabels checks that Metrics exposes exactly the spec §4.6
// instruments, with their units, and that each instrument records only the
// labels its metric defines. The typed method assignments below are part of the
// test: a label outside a metric's set cannot be passed through the API.
func TestMetricNamesAndLabels(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	prev := otel.GetMeterProvider()
	otel.SetMeterProvider(mp)
	t.Cleanup(func() {
		_ = mp.Shutdown(context.Background())
		otel.SetMeterProvider(prev)
	})

	m := telemetry.Metrics()
	assertMetricSignatures(m)

	ctx := context.Background()
	m.Runs.Add(ctx, telemetry.OutcomeFinal, false)
	m.RunDuration.Record(ctx, telemetry.OutcomeFinal, time.Second)
	m.ModelCalls.Add(ctx, "m1", telemetry.ModelClassLocal, telemetry.OutcomeSuccess)
	m.ModelDuration.Record(ctx, telemetry.ModelClassLocal, time.Second)
	m.ModelTokens.Add(ctx, telemetry.ModelClassLocal, telemetry.DirectionInput, 3)
	m.ToolCalls.Add(ctx, telemetry.ToolKindBuiltin, telemetry.OutcomeSuccess)
	m.SandboxStart.Record(ctx, telemetry.BackendDocker, "base", time.Second)
	m.Approvals.Add(ctx, telemetry.DecisionApproved)
	m.AppRefusals.Add(ctx, "call", "expired")
	m.InputFetchBytes.Record(ctx, 10)

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	got := make(map[string]metricdata.Metrics)
	for _, sm := range rm.ScopeMetrics {
		for _, met := range sm.Metrics {
			got[met.Name] = met
		}
	}

	want := map[string]struct {
		unit   string
		labels []string
	}{
		"agentruntime.runs":                   {"", []string{"app", "outcome"}},
		"agentruntime.run.duration":           {"s", []string{"outcome"}},
		"agentruntime.model.calls":            {"", []string{"model", "model_class", "outcome"}},
		"agentruntime.model.duration":         {"s", []string{"model_class"}},
		"agentruntime.model.tokens":           {"", []string{"direction", "model_class"}},
		"agentruntime.tool.calls":             {"", []string{"outcome", "tool_kind"}},
		"agentruntime.sandbox.start.duration": {"s", []string{"backend", "image"}},
		"agentruntime.approvals":              {"", []string{"decision"}},
		"agentruntime.app.refusals":           {"", []string{"reason", "typ"}},
		"agentruntime.input.fetch.bytes":      {"By", nil},
	}
	if len(got) != len(want) {
		t.Fatalf("collected %d metrics (%v), want %d", len(got), metricNames(got), len(want))
	}
	for name, w := range want {
		met, ok := got[name]
		if !ok {
			t.Errorf("missing metric %q", name)
			continue
		}
		if met.Unit != w.unit {
			t.Errorf("%s unit = %q, want %q", name, met.Unit, w.unit)
		}
		labels := metricLabelKeys(t, met)
		if !sameStrings(labels, w.labels) {
			t.Errorf("%s labels = %v, want %v", name, labels, w.labels)
		}
	}
}

// assertMetricSignatures is a compile-time check that every recording method
// takes only named label types, so a caller cannot pass a free-form string.
func assertMetricSignatures(m *telemetry.Instruments) {
	run := func(func(context.Context, telemetry.Outcome, bool)) {}
	run(m.Runs.Add)
	runDuration := func(func(context.Context, telemetry.Outcome, time.Duration)) {}
	runDuration(m.RunDuration.Record)
	modelCall := func(func(context.Context, telemetry.Model, telemetry.ModelClass, telemetry.Outcome)) {}
	modelCall(m.ModelCalls.Add)
	modelDuration := func(func(context.Context, telemetry.ModelClass, time.Duration)) {}
	modelDuration(m.ModelDuration.Record)
	modelTokens := func(func(context.Context, telemetry.ModelClass, telemetry.Direction, int64)) {}
	modelTokens(m.ModelTokens.Add)
	toolCall := func(func(context.Context, telemetry.ToolKind, telemetry.Outcome)) {}
	toolCall(m.ToolCalls.Add)
	sandboxStart := func(func(context.Context, telemetry.Backend, telemetry.Image, time.Duration)) {}
	sandboxStart(m.SandboxStart.Record)
	approval := func(func(context.Context, telemetry.Decision)) {}
	approval(m.Approvals.Add)
	appRefusal := func(func(context.Context, telemetry.AppTyp, telemetry.RefusalReason)) {}
	appRefusal(m.AppRefusals.Add)
	inputFetch := func(func(context.Context, int64)) {}
	inputFetch(m.InputFetchBytes.Record)
}

func metricNames(m map[string]metricdata.Metrics) []string {
	out := make([]string, 0, len(m))
	for name := range m {
		out = append(out, name)
	}
	return out
}

func metricLabelKeys(t *testing.T, m metricdata.Metrics) []string {
	t.Helper()
	var attrs []attribute.Set
	switch data := m.Data.(type) {
	case metricdata.Sum[int64]:
		for _, dp := range data.DataPoints {
			attrs = append(attrs, dp.Attributes)
		}
	case metricdata.Histogram[float64]:
		for _, dp := range data.DataPoints {
			attrs = append(attrs, dp.Attributes)
		}
	case metricdata.Histogram[int64]:
		for _, dp := range data.DataPoints {
			attrs = append(attrs, dp.Attributes)
		}
	default:
		t.Fatalf("%s has unexpected data type %T", m.Name, m.Data)
	}
	if len(attrs) == 0 {
		return nil
	}
	keys := make([]string, 0, attrs[0].Len())
	for _, kv := range attrs[0].ToSlice() {
		keys = append(keys, string(kv.Key))
	}
	return keys
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]int, len(a))
	for _, s := range a {
		seen[s]++
	}
	for _, s := range b {
		seen[s]--
	}
	for _, n := range seen {
		if n != 0 {
			return false
		}
	}
	return true
}

// TestNoAppNameInMetricLabels proves TEL-1: the thread-key log key is "at", no
// metric label carries an app or issuer name, and the tool kind value is the
// neutral "app" rather than an app's name.
func TestNoAppNameInMetricLabels(t *testing.T) {
	if !telemetry.Allowed(telemetry.SignalLogs, "at") {
		t.Error("at is not an allowed log key")
	}
	if telemetry.Allowed(telemetry.SignalLogs, "kt") {
		t.Error("kt is still an allowed log key")
	}
	if !telemetry.Allowed(telemetry.SignalMetrics, "app") {
		t.Error("app is not an allowed metric label")
	}
	if telemetry.Allowed(telemetry.SignalMetrics, "kin") {
		t.Error("kin is still an allowed metric label")
	}

	kinds := make([]string, 0, len(telemetry.ToolKinds()))
	for _, k := range telemetry.ToolKinds() {
		kinds = append(kinds, string(k))
	}
	if !sameStrings(kinds, []string{"app", "builtin", "mcp", "other", "skill_script"}) {
		t.Errorf("ToolKinds = %v, want app, builtin, mcp, other, skill_script", kinds)
	}

	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)

	m := telemetry.Metrics()
	ctx := context.Background()
	m.Runs.Add(ctx, telemetry.OutcomeFinal, true)
	m.RunDuration.Record(ctx, telemetry.OutcomeFailed, time.Second)
	m.ModelCalls.Add(ctx, "test-model", telemetry.ModelClassPublic, telemetry.OutcomeError)
	m.ModelDuration.Record(ctx, telemetry.ModelClassPublic, time.Second)
	m.ModelTokens.Add(ctx, telemetry.ModelClassPublic, telemetry.DirectionOutput, 7)
	for _, k := range telemetry.ToolKinds() {
		m.ToolCalls.Add(ctx, k, telemetry.OutcomeSuccess)
	}
	m.SandboxStart.Record(ctx, telemetry.BackendLocal, "base", time.Second)
	m.Approvals.Add(ctx, telemetry.DecisionExpired)
	m.AppRefusals.Add(ctx, "call", "expired")
	m.InputFetchBytes.Record(ctx, 10)

	for _, p := range collect() {
		for key, value := range p.Labels {
			if isAppNameLabel(key) || isAppNameLabel(value) {
				t.Errorf("metric %s label %s=%q carries an app or issuer name", p.Name, key, value)
			}
		}
	}
}

// isAppNameLabel reports whether a metric label key or value names an app or an
// issuer: the app-only "kin" (or its identifier form) or a URL. Generic words
// such as "tool_kind" and "app" are not app names.
func isAppNameLabel(s string) bool {
	if strings.Contains(s, "://") {
		return true
	}
	l := strings.ToLower(s)
	if l == "kin" || l == "kinauth" || l == "kinclient" || l == "kinfake" {
		return true
	}
	return strings.HasPrefix(l, "kin-") || strings.HasPrefix(l, "kin:")
}

// TestToolKindsBounded pins the tool_kind label to its fixed set: a tool's
// name, which for MCP carries a connection id, is never a label value.
func TestToolKindsBounded(t *testing.T) {
	got := []string{}
	for _, k := range telemetry.ToolKinds() {
		got = append(got, string(k))
	}
	want := []string{"builtin", "app", "mcp", "skill_script", "other"}
	if !sameStrings(got, want) {
		t.Fatalf("ToolKinds = %v, want %v", got, want)
	}
}

func TestLooksLikeID(t *testing.T) {
	ids := []string{
		"con_01JABCDEF",
		"mcp/con_7f3a/search",
		"at_3f9a8b",
		"run_42",
		"01J9ZQ3W4X5Y6Z7A8B9C0D1E2F",
		"0123456789abcdef0123456789abcdef",
		"x-0123456789ABCDEF0123456789ABCDEF01",
	}
	for _, s := range ids {
		if !telemetry.LooksLikeID(s) {
			t.Errorf("LooksLikeID(%q) = false, want true", s)
		}
	}
	plain := []string{
		"final", "limit_steps", "success", "builtin", "skill_script", "mcp",
		"local", "docker", "base", "test-model", "input", "approved", "bash",
		"read_file", "activate_skill", "update_plan", "web_search", "false", "",
	}
	for _, s := range plain {
		if telemetry.LooksLikeID(s) {
			t.Errorf("LooksLikeID(%q) = true, want false", s)
		}
	}
}

// TestMetricLabelsCarryNoIDs records every instrument and checks that no data
// point carries an attribute value shaped like an id.
func TestMetricLabelsCarryNoIDs(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)

	m := telemetry.Metrics()
	ctx := context.Background()
	m.Runs.Add(ctx, telemetry.OutcomeFinal, true)
	m.RunDuration.Record(ctx, telemetry.OutcomeFailed, time.Second)
	m.ModelCalls.Add(ctx, "test-model", telemetry.ModelClassPublic, telemetry.OutcomeError)
	m.ModelDuration.Record(ctx, telemetry.ModelClassPublic, time.Second)
	m.ModelTokens.Add(ctx, telemetry.ModelClassPublic, telemetry.DirectionOutput, 7)
	for _, k := range telemetry.ToolKinds() {
		m.ToolCalls.Add(ctx, k, telemetry.OutcomeSuccess)
	}
	m.SandboxStart.Record(ctx, telemetry.BackendLocal, "base", time.Second)
	m.Approvals.Add(ctx, telemetry.DecisionExpired)
	m.AppRefusals.Add(ctx, "call", "expired")
	m.InputFetchBytes.Record(ctx, 10)

	points := collect()
	names := map[string]bool{}
	for _, p := range points {
		names[p.Name] = true
	}
	if len(names) != 10 {
		t.Fatalf("collected %d metrics (%v), want all 10", len(names), names)
	}
	AssertNoIDLabels(t, points)
}

// AssertNoIDLabels fails for any metric data point whose label value looks
// like an id.
func AssertNoIDLabels(t *testing.T, points []telemetry.TestMetricPoint) {
	t.Helper()
	for _, p := range points {
		for k, v := range p.Labels {
			if telemetry.LooksLikeID(v) {
				t.Errorf("%s label %s=%q looks like an id", p.Name, k, v)
			}
		}
	}
}
