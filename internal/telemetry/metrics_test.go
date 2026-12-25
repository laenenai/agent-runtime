package telemetry_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// loadTestRegistry loads two issuer entries and returns their typed app names.
func loadTestRegistry(t *testing.T) (*appauth.Registry, []telemetry.AppName) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	doc := `deployment_id: agent-runtime:test
issuers:
  - iss: https://dev.example
    name: dev
    jwks_url: https://dev.example/jwks.json
    dev: true
  - iss: https://other.example
    name: other-app
    jwks_url: https://other.example/jwks.json
    dev: true
`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuer file: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	dev, ok := reg.Lookup("https://dev.example")
	if !ok {
		t.Fatal("dev issuer missing")
	}
	other, ok := reg.Lookup("https://other.example")
	if !ok {
		t.Fatal("other issuer missing")
	}
	return reg, []telemetry.AppName{dev.AppName(), other.AppName()}
}

// recordAll records every instrument in the table with app.
func recordAll(t *testing.T, m *telemetry.Instruments, app telemetry.AppName) {
	t.Helper()
	ctx := context.Background()
	m.Runs.Add(ctx, telemetry.OutcomeFinal, app)
	m.RunDuration.Record(ctx, telemetry.OutcomeFinal, app, time.Second)
	m.ModelCalls.Add(ctx, app, "m1", telemetry.ModelClassLocal, telemetry.OutcomeSuccess)
	m.ModelDuration.Record(ctx, app, telemetry.ModelClassLocal, time.Second)
	m.ModelTokens.Add(ctx, app, telemetry.ModelClassLocal, telemetry.DirectionInput, 3)
	m.ToolCalls.Add(ctx, app, telemetry.ToolKindBuiltin, telemetry.OutcomeSuccess)
	m.SandboxStart.Record(ctx, app, telemetry.BackendDocker, "base", time.Second)
	m.Approvals.Add(ctx, app, telemetry.DecisionApproved)
	m.AppRefusals.Add(ctx, app, "call", telemetry.RefusalExpired)
	m.AppSignals.Add(ctx, app, telemetry.SignalAccepted, 1)
	m.InputFetchBytes.Record(ctx, app, 10)
	m.ModelErrors.Add(ctx, app, telemetry.ModelClassLocal, telemetry.ModelErrorTimeout)
	m.DependencyErrors.Add(ctx, telemetry.DependencyLiteLLM)
	m.Sandboxes.Record(ctx, telemetry.SandboxWarm, telemetry.BackendDocker, 1)
	m.ModelCatalogAge.Record(ctx, 1)
	m.RegistryAge.Record(ctx, 1)
	m.RegistryInvalidRecords.Record(ctx, 0)
	m.SignalAttempts.Add(ctx, app, telemetry.SignalKindApprovalRequested, telemetry.SignalAttemptApplied)
	m.CallerAuthVerify.Add(ctx, telemetry.CallerAuthOK)
	m.SandboxSignalRefused.Add(ctx, telemetry.SignalUndecodable)
	telemetry.NewBackstopSweepErrorsCounter(nil).Add(ctx, telemetry.BackstopSweepOpenBucket)
	telemetry.NewStagingCeilingSweptCounter(nil).Add(ctx, telemetry.StagingCeilingClaimLifetime)
	telemetry.NewPutVerifyFailedCounter(nil).Add(ctx, telemetry.PutVerifyChunkCount)
	telemetry.NewBackstopArchiveLostCounter(nil).Add(ctx, telemetry.BackstopArchiveLostUnconfirmed)
	registerOps(t, opsSnapshotFor(app))
	registerRestate(t, restateSnapshot())
}

// opsSnapshotFor is one data point for each observable ops gauge (Task 14b),
// all for app.
func opsSnapshotFor(app telemetry.AppName) telemetry.OpsSnapshot {
	key := telemetry.AppAge{App: app, Age: telemetry.Age10mTo1h}
	return telemetry.OpsSnapshot{
		RunsInProgress:           map[telemetry.AppAge]int64{key: 1},
		ApprovalsPending:         map[telemetry.AppAge]int64{key: 1},
		RunsHeld:                 map[telemetry.AppAge]int64{key: 1},
		SignalBacklog:            map[telemetry.AppName]int64{app: 1},
		SignalOldestAge:          map[telemetry.AppName]float64{app: 12},
		SignalStalled:            map[telemetry.AppName]int64{app: 1},
		ControlsActive:           map[telemetry.ControlKind]int64{telemetry.ControlKindSkill: 1},
		ScanAge:                  map[telemetry.ScanSource]float64{telemetry.ScanSourceRuns: 3},
		SignalStalledUnconfirmed: map[telemetry.AppName]int64{app: 1},
		ConfirmBacklog:           map[telemetry.ScanSource]int64{telemetry.ScanSourceApprovals: 2},
		Leader:                   telemetry.OpsLeader(true),
	}
}

// registerOps registers the observable ops gauges over a fixed snapshot for
// the test's lifetime.
func registerOps(t *testing.T, snap telemetry.OpsSnapshot) {
	t.Helper()
	unregister, err := telemetry.RegisterOpsGauges(func() telemetry.OpsSnapshot { return snap })
	if err != nil {
		t.Fatalf("RegisterOpsGauges: %v", err)
	}
	t.Cleanup(unregister)
}

// TestMetricNamesAndLabels checks that Metrics exposes the instrument table
// with its units, and that each instrument records only the labels its metric
// defines. The typed method assignments below are part of the test: a label
// outside a metric's set cannot be passed through the API.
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

	_, apps := loadTestRegistry(t)
	recordAll(t, m, apps[0])

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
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
		"agentruntime.runs":                             {"", []string{"app", "outcome"}},
		"agentruntime.run.duration":                     {"s", []string{"app", "outcome"}},
		"agentruntime.model.calls":                      {"", []string{"app", "model", "model_class", "outcome"}},
		"agentruntime.model.duration":                   {"s", []string{"app", "model_class"}},
		"agentruntime.model.tokens":                     {"", []string{"app", "direction", "model_class"}},
		"agentruntime.tool.calls":                       {"", []string{"app", "outcome", "tool_kind"}},
		"agentruntime.sandbox.start.duration":           {"s", []string{"app", "backend", "image"}},
		"agentruntime.approvals":                        {"", []string{"app", "decision"}},
		"agentruntime.app.refusals":                     {"", []string{"app", "reason", "typ"}},
		"agentruntime.app.signals":                      {"", []string{"app", "outcome"}},
		"agentruntime.input.fetch.bytes":                {"By", []string{"app"}},
		"agentruntime.model.errors":                     {"", []string{"app", "kind", "model_class"}},
		"agentruntime.model.catalog.age":                {"s", nil},
		"agentruntime.registry.age":                     {"s", nil},
		"agentruntime.registry.invalid_records":         {"", nil},
		"agentruntime.dependency.errors":                {"", []string{"kind"}},
		"agentruntime.sandboxes":                        {"", []string{"backend", "state"}},
		"agentruntime.signals.attempts":                 {"", []string{"app", "kind", "outcome"}},
		"agentruntime.callerauth.verify":                {"", []string{"outcome"}},
		"agentruntime.sandbox.signal_refused":           {"", []string{"reason"}},
		"agentruntime.sandbox.backstop_sweep.errors":    {"", []string{"reason"}},
		"agentruntime.sandbox.staging.ceiling_swept":    {"", []string{"reason"}},
		"agentruntime.natsx.put_verify_failed":          {"", []string{"reason"}},
		"agentruntime.sandbox.backstop_archive_lost":    {"", []string{"reason"}},
		"agentruntime.runs.in_progress":                 {"", []string{"age", "app"}},
		"agentruntime.approvals.pending":                {"", []string{"age", "app"}},
		"agentruntime.runs.held":                        {"", []string{"age", "app"}},
		"agentruntime.signals.backlog":                  {"", []string{"app"}},
		"agentruntime.signals.oldest_age":               {"s", []string{"app"}},
		"agentruntime.controls.active":                  {"", []string{"kind"}},
		"agentruntime.signals.stalled":                  {"", []string{"app"}},
		"agentruntime.ops.scan_age":                     {"s", []string{"source"}},
		"agentruntime.signals.stalled_unconfirmed":      {"", []string{"app"}},
		"agentruntime.ops.confirm_backlog":              {"", []string{"source"}},
		"agentruntime.ops.leader":                       {"", nil},
		"agentruntime.restate.invocations.paused":       {"", []string{"handler", "service"}},
		"agentruntime.restate.exporter.up":              {"", nil},
		"agentruntime.restate.exporter.scrape_age":      {"s", nil},
		"agentruntime.restate.query_proxy.refused":      {"", []string{"reason"}},
		"agentruntime.restate.exporter.scrape_failures": {"", []string{"reason"}},
		"agentruntime.restate.ingress_guard.refused":    {"", []string{"reason"}},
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
	if names := telemetry.MetricNames(); !sameStrings(names, sortedKeys(want)) {
		t.Errorf("MetricNames() = %v, want %v", names, sortedKeys(want))
	}
}

func sortedKeys(m map[string]struct {
	unit   string
	labels []string
},
) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// assertMetricSignatures is a compile-time check that every recording method
// takes only named label types, so a caller cannot pass a free-form string.
func assertMetricSignatures(m *telemetry.Instruments) {
	run := func(func(context.Context, telemetry.Outcome, telemetry.AppName)) {}
	run(m.Runs.Add)
	runDuration := func(func(context.Context, telemetry.Outcome, telemetry.AppName, time.Duration)) {}
	runDuration(m.RunDuration.Record)
	modelCall := func(func(context.Context, telemetry.AppName, telemetry.Model, telemetry.ModelClass, telemetry.Outcome)) {
	}
	modelCall(m.ModelCalls.Add)
	modelDuration := func(func(context.Context, telemetry.AppName, telemetry.ModelClass, time.Duration)) {}
	modelDuration(m.ModelDuration.Record)
	modelTokens := func(func(context.Context, telemetry.AppName, telemetry.ModelClass, telemetry.Direction, int64)) {}
	modelTokens(m.ModelTokens.Add)
	toolCall := func(func(context.Context, telemetry.AppName, telemetry.ToolKind, telemetry.Outcome)) {}
	toolCall(m.ToolCalls.Add)
	sandboxStart := func(func(context.Context, telemetry.AppName, telemetry.Backend, telemetry.Image, time.Duration)) {}
	sandboxStart(m.SandboxStart.Record)
	approval := func(func(context.Context, telemetry.AppName, telemetry.Decision)) {}
	approval(m.Approvals.Add)
	appRefusal := func(func(context.Context, telemetry.AppName, telemetry.AppTyp, telemetry.RefusalReason)) {}
	appRefusal(m.AppRefusals.Add)
	appSignals := func(func(context.Context, telemetry.AppName, telemetry.SignalOutcome, int64)) {}
	appSignals(m.AppSignals.Add)
	inputFetch := func(func(context.Context, telemetry.AppName, int64)) {}
	inputFetch(m.InputFetchBytes.Record)
	modelErrors := func(func(context.Context, telemetry.AppName, telemetry.ModelClass, telemetry.ModelErrorKind)) {}
	modelErrors(m.ModelErrors.Add)
	dependencyErrors := func(func(context.Context, telemetry.DependencyKind)) {}
	dependencyErrors(m.DependencyErrors.Add)
	sandboxes := func(func(context.Context, telemetry.SandboxState, telemetry.Backend, int64)) {}
	sandboxes(m.Sandboxes.Record)
	signalAttempts := func(func(context.Context, telemetry.AppName, telemetry.SignalKind, telemetry.SignalAttemptOutcome)) {}
	signalAttempts(m.SignalAttempts.Add)
	callerAuth := func(func(context.Context, telemetry.CallerAuthOutcome)) {}
	callerAuth(m.CallerAuthVerify.Add)
	signalRefused := func(func(context.Context, telemetry.SignalRefusal)) {}
	signalRefused(m.SandboxSignalRefused.Add)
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
	case metricdata.Gauge[int64]:
		for _, dp := range data.DataPoints {
			attrs = append(attrs, dp.Attributes)
		}
	case metricdata.Gauge[float64]:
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

// TestAppLabelIsRegistryNameOnly proves TEL-1: the thread-key log key is "at",
// no metric label carries an issuer URL or id, the tool kind value is the
// neutral "app", and every recorded app label equals a loaded registry name.
func TestAppLabelIsRegistryNameOnly(t *testing.T) {
	if !telemetry.Allowed(telemetry.SignalLogs, "at") {
		t.Error("at is not an allowed log key")
	}
	if telemetry.Allowed(telemetry.SignalLogs, "kt") {
		t.Error("kt is still an allowed log key")
	}
	if !telemetry.Allowed(telemetry.SignalMetrics, "app") {
		t.Error("app is not an allowed metric label")
	}
	if !telemetry.Allowed(telemetry.SignalLogs, "app") {
		t.Error("app is not an allowed log key")
	}
	if !telemetry.Allowed(telemetry.SignalSpans, telemetry.AttrApp) {
		t.Error("agentruntime.app is not an allowed span attribute")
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

	reg, apps := loadTestRegistry(t)
	names := map[string]bool{}
	for _, app := range apps {
		names[app.String()] = true
	}
	for iss, want := range map[string]string{"https://dev.example": "dev", "https://other.example": "other-app"} {
		issuer, ok := reg.Lookup(iss)
		if !ok || issuer.AppName().String() != want {
			t.Errorf("issuer %s app name = %q (found %v), want %q", iss, issuer.AppName().String(), ok, want)
		}
	}

	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)

	m := telemetry.Metrics()
	for _, app := range apps {
		recordAll(t, m, app)
	}
	ctx := context.Background()
	for _, k := range telemetry.ToolKinds() {
		m.ToolCalls.Add(ctx, apps[0], k, telemetry.OutcomeSuccess)
	}
	m.Approvals.Add(ctx, apps[0], telemetry.DecisionExpired)
	m.AppRefusals.Add(ctx, apps[0], "call", telemetry.RefusalExpired)

	for _, p := range collect() {
		for key, value := range p.Labels {
			if strings.Contains(key, "://") || strings.Contains(value, "://") || telemetry.LooksLikeID(value) {
				t.Errorf("metric %s label %s=%q carries an issuer URL or id", p.Name, key, value)
			}
			if key == "app" && !names[value] {
				t.Errorf("metric %s app label = %q, not a loaded registry name", p.Name, value)
			}
		}
	}
}

// TestEveryInstrumentHasAppLabel proves every non-global instrument records an
// app label.
func TestEveryInstrumentHasAppLabel(t *testing.T) {
	global := map[string]bool{
		"agentruntime.model.catalog.age":        true,
		"agentruntime.registry.age":             true,
		"agentruntime.registry.invalid_records": true,
		"agentruntime.dependency.errors":        true,
		"agentruntime.sandboxes":                true,
		"agentruntime.controls.active":          true,
		"agentruntime.ops.scan_age":             true,
		"agentruntime.ops.confirm_backlog":      true,
		"agentruntime.ops.leader":               true,
		"agentruntime.callerauth.verify":        true,
		// The Restate exporter and query proxy are process-wide, not per app.
		"agentruntime.restate.invocations.paused":       true,
		"agentruntime.restate.exporter.up":              true,
		"agentruntime.restate.exporter.scrape_age":      true,
		"agentruntime.restate.query_proxy.refused":      true,
		"agentruntime.restate.exporter.scrape_failures": true,
		"agentruntime.restate.ingress_guard.refused":    true,
		"agentruntime.sandbox.signal_refused":           true,
		// The backstop sweeper crosses tenants and records no tenant label.
		"agentruntime.sandbox.backstop_sweep.errors": true,
		// Its staging ceiling counter crosses tenants the same way: the only
		// label is the fixed reason.
		"agentruntime.sandbox.staging.ceiling_swept": true,
		// The natsx object-store put verification sits below the app label's
		// reach and crosses tenants: the only label is the reason.
		"agentruntime.natsx.put_verify_failed": true,
		// The backstop archive-loss counter crosses tenants the same way:
		// the only label is the fixed reason.
		"agentruntime.sandbox.backstop_archive_lost": true,
	}
	_, apps := loadTestRegistry(t)
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	recordAll(t, telemetry.Metrics(), apps[0])

	seen := map[string]bool{}
	for _, p := range collect() {
		seen[p.Name] = true
		v, ok := p.Labels["app"]
		if global[p.Name] {
			continue
		}
		if !ok || v == "" {
			t.Errorf("metric %s is missing its app label: %v", p.Name, p.Labels)
		}
	}
	for _, name := range telemetry.MetricNames() {
		if !seen[name] {
			t.Errorf("instrument %s recorded no data point", name)
		}
	}
}

// TestRefusalReasonsClosed proves a reason outside RefusalReasons() is recorded
// as other and every listed reason is accepted verbatim.
func TestRefusalReasonsClosed(t *testing.T) {
	_, apps := loadTestRegistry(t)
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	m := telemetry.Metrics()
	ctx := context.Background()
	m.AppRefusals.Add(ctx, apps[0], "call", telemetry.RefusalReason("not-a-reason"))
	for _, r := range telemetry.RefusalReasons() {
		m.AppRefusals.Add(ctx, apps[0], "call", r)
	}
	got := map[string]int64{}
	for _, p := range collect() {
		if p.Name == "agentruntime.app.refusals" {
			got[p.Labels["reason"]] += p.Value
		}
	}
	// The closed set is exactly the plan's list plus Task 4's
	// decision_delivery_failed, the controls' record_undecodable, Task 6's
	// cancelled and Task 7's hold_state_too_large.
	var names []string
	for _, r := range telemetry.RefusalReasons() {
		names = append(names, string(r))
	}
	want := []string{
		"signature", "replay", "registry_stale", "registry_unavailable",
		"unknown_typ", "unknown_member", "audience", "expired",
		"digest_mismatch", "label_above_ceiling", "hold_unavailable",
		"capability_off", "rate_limited", "decision_delivery_failed",
		"record_undecodable", "cancelled", "hold_state_too_large", "other",
	}
	if !sameStrings(names, want) {
		t.Errorf("RefusalReasons() = %v, want %v", names, want)
	}
	// "other" appears twice: once for the bogus reason and once verbatim.
	if got["other"] != 2 {
		t.Errorf("other recorded %d, want 2 (one bogus, one verbatim): %v", got["other"], got)
	}
	for _, r := range telemetry.RefusalReasons() {
		want := int64(1)
		if r == telemetry.RefusalOther {
			want = 2
		}
		if got[string(r)] != want {
			t.Errorf("reason %q recorded %d, want %d", r, got[string(r)], want)
		}
	}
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

// TestLooksLikeIDPrefixes covers the new id-shaped prefixes: tenancy keys,
// access keys, passwords, thread keys and the versioned tenancy tag.
func TestLooksLikeIDPrefixes(t *testing.T) {
	ids := []string{
		"tn_abc123",
		"x tn_abc123",
		"ap_0123456789abcdef",
		"pw_0123456789abcdef",
		"th_0123456789abcdef",
		"tm_0123456789abcdef0123456789abcdef",
		"tm1_0123456789abcdef0123456789abcdef",
		"tm12_0123456789abcdef0123456789abcdef",
	}
	for _, s := range ids {
		if !telemetry.LooksLikeID(s) {
			t.Errorf("LooksLikeID(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"kin", "console", "dev", "team", "tm", "tm1"} {
		if telemetry.LooksLikeID(s) {
			t.Errorf("LooksLikeID(%q) = true, want false", s)
		}
	}
}

// TestMetricLabelsCarryNoIDs records every instrument and checks that no data
// point carries an attribute value shaped like an id.
func TestMetricLabelsCarryNoIDs(t *testing.T) {
	_, apps := loadTestRegistry(t)
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)

	recordAll(t, telemetry.Metrics(), apps[0])

	points := collect()
	names := map[string]bool{}
	for _, p := range points {
		names[p.Name] = true
	}
	if len(names) != len(telemetry.MetricNames()) {
		t.Fatalf("collected %d metrics (%v), want all %d", len(names), names, len(telemetry.MetricNames()))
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

// TestAppNameOnlyFromRegistryNames proves an AppName cannot carry an issuer URL
// or an id: the registry constructor turns one into the zero label, and a
// durable input carrying one fails to decode.
func TestAppNameOnlyFromRegistryNames(t *testing.T) {
	for _, bad := range []string{"https://app.example", "tn_abc", "app-01j9zq3w4x5y6z7a8b9c0d1e2f", "Kin"} {
		if got := telemetry.AppNameFromRegistry(bad); !got.IsZero() {
			t.Errorf("AppNameFromRegistry(%q) = %q, want the zero label", bad, got)
		}
		var a telemetry.AppName
		if err := a.UnmarshalText([]byte(bad)); err == nil {
			t.Errorf("UnmarshalText(%q) accepted it as %q", bad, a)
		}
	}
	if got := telemetry.AppNameFromRegistry("kin"); got.String() != "kin" {
		t.Errorf("AppNameFromRegistry(kin) = %q, want kin", got)
	}
}

// TestLegacyAppNameReserved proves the legacy run-token path's label is the
// fixed name legacy, that no registry entry can produce it, and that a durable
// run input carrying it still decodes.
func TestLegacyAppNameReserved(t *testing.T) {
	if got := telemetry.LegacyAppName().String(); got != "legacy" {
		t.Fatalf("LegacyAppName() = %q, want legacy", got)
	}
	if !telemetry.IsReservedAppName("legacy") {
		t.Error("legacy is not a reserved app name")
	}
	if got := telemetry.AppNameFromRegistry("legacy"); !got.IsZero() {
		t.Errorf("AppNameFromRegistry(legacy) = %q, want the zero label: no registry entry may take it", got)
	}
	var a telemetry.AppName
	if err := a.UnmarshalText([]byte("legacy")); err != nil || a != telemetry.LegacyAppName() {
		t.Errorf("UnmarshalText(legacy) = (%q, %v), want the legacy label", a, err)
	}
}

// TestNoInstrumentRecordsEmptyApp proves an empty app label is refused: an
// instrument handed the zero AppName records nothing, so no data point ever
// carries app="".
func TestNoInstrumentRecordsEmptyApp(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	recordAll(t, telemetry.Metrics(), telemetry.AppName{})
	for _, p := range collect() {
		if v, ok := p.Labels["app"]; ok && v == "" {
			t.Errorf("metric %s recorded app=\"\": %v", p.Name, p.Labels)
		}
	}
}

// TestUnknownAppNameReserved proves the label for a refusal whose app cannot
// be known is the fixed name unknown, that no registry entry can produce it,
// and that it decodes.
func TestUnknownAppNameReserved(t *testing.T) {
	if got := telemetry.UnknownAppName().String(); got != "unknown" {
		t.Fatalf("UnknownAppName() = %q, want unknown", got)
	}
	if !telemetry.IsReservedAppName("unknown") {
		t.Error("unknown is not a reserved app name")
	}
	if got := telemetry.AppNameFromRegistry("unknown"); !got.IsZero() {
		t.Errorf("AppNameFromRegistry(unknown) = %q, want the zero label: no registry entry may take it", got)
	}
	var a telemetry.AppName
	if err := a.UnmarshalText([]byte("unknown")); err != nil || a != telemetry.UnknownAppName() {
		t.Errorf("UnmarshalText(unknown) = (%q, %v), want the unknown label", a, err)
	}
}

// TestOpsLabelSetsClosed pins the bounded label sets of the Task 14b
// instruments: the age buckets, the signal kinds and attempt outcomes, and the
// control target kinds of §10. A value outside a set is never recorded.
func TestOpsLabelSetsClosed(t *testing.T) {
	strs := func(n int, f func(i int) string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = f(i)
		}
		return out
	}
	ages := telemetry.AgeBuckets()
	if got := strs(len(ages), func(i int) string { return string(ages[i]) }); !sameStrings(got, []string{"lt_1m", "1m_10m", "10m_1h", "gt_1h"}) {
		t.Errorf("AgeBuckets() = %v", got)
	}
	kinds := telemetry.SignalKinds()
	if got := strs(len(kinds), func(i int) string { return string(kinds[i]) }); !sameStrings(got, []string{"approval_requested", "approval_resolved", "run_stopped"}) {
		t.Errorf("SignalKinds() = %v", got)
	}
	outcomes := telemetry.SignalAttemptOutcomes()
	if got := strs(len(outcomes), func(i int) string { return string(outcomes[i]) }); !sameStrings(got, []string{"applied", "duplicate", "stale", "failed"}) {
		t.Errorf("SignalAttemptOutcomes() = %v", got)
	}
	controls := telemetry.ControlKinds()
	if got := strs(len(controls), func(i int) string { return string(controls[i]) }); !sameStrings(got, []string{"thread", "run", "space", "skill", "tool", "tenant"}) {
		t.Errorf("ControlKinds() = %v", got)
	}
	for d, want := range map[time.Duration]telemetry.AgeBucket{
		-time.Second:                 telemetry.AgeLT1m,
		0:                            telemetry.AgeLT1m,
		59 * time.Second:             telemetry.AgeLT1m,
		time.Minute:                  telemetry.Age1mTo10m,
		15 * time.Minute:             telemetry.Age10mTo1h,
		time.Hour:                    telemetry.AgeGT1h,
		48 * time.Hour:               telemetry.AgeGT1h,
		10*time.Minute - time.Second: telemetry.Age1mTo10m,
	} {
		if got := telemetry.AgeBucketOf(d); got != want {
			t.Errorf("AgeBucketOf(%s) = %s, want %s", d, got, want)
		}
	}

	_, apps := loadTestRegistry(t)
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	m := telemetry.Metrics()
	ctx := context.Background()
	m.SignalAttempts.Add(ctx, apps[0], telemetry.SignalKind("run_42"), telemetry.SignalAttemptApplied)
	m.SignalAttempts.Add(ctx, apps[0], telemetry.SignalKindRunStopped, telemetry.SignalAttemptOutcome("weird"))
	registerOps(t, telemetry.OpsSnapshot{
		RunsInProgress: map[telemetry.AppAge]int64{
			{App: apps[0], Age: telemetry.AgeBucket("run_01")}: 1,
			{App: telemetry.AppName{}, Age: telemetry.AgeLT1m}: 1,
		},
		ControlsActive: map[telemetry.ControlKind]int64{telemetry.ControlKind("person"): 1},
	})
	for _, p := range collect() {
		switch p.Name {
		case "agentruntime.signals.attempts":
			if p.Labels["kind"] != "run_stopped" || p.Labels["outcome"] != "failed" {
				t.Errorf("signals.attempts recorded %v; want only kind run_stopped, outcome failed", p.Labels)
			}
		case "agentruntime.runs.in_progress":
			t.Errorf("%s recorded an out-of-set label: %v", p.Name, p.Labels)
		case "agentruntime.controls.active":
			// Every §10 kind is reported (0 here); person never is.
			if _, ok := telemetry.ControlKindOf(p.Labels["kind"]); !ok || p.Value != 0 {
				t.Errorf("%s recorded %v = %d", p.Name, p.Labels, p.Value)
			}
		}
	}
}
