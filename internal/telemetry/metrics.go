package telemetry

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const metricMeterName = "agent-runtime/telemetry"

// Outcome is a bounded result label for runs, model calls and tool calls.
type Outcome string

// The run outcomes of the contract, plus the per-call success/error pair.
const (
	OutcomeFinal            Outcome = "final"
	OutcomeStopped          Outcome = "stopped"
	OutcomeLimitSteps       Outcome = "limit_steps"
	OutcomeLimitTime        Outcome = "limit_time"
	OutcomeFailed           Outcome = "failed"
	OutcomeCancelled        Outcome = "cancelled"
	OutcomeAwaitingApproval Outcome = "awaiting_approval"

	OutcomeSuccess Outcome = "success"
	OutcomeError   Outcome = "error"
)

// Model is a model's configured alias, never a provider id or a prompt.
type Model string

// ModelClass is the deployment's local/public classification of a model.
type ModelClass string

// The model classes and the fail-closed value for an unclassified model.
const (
	ModelClassLocal   ModelClass = "local"
	ModelClassPublic  ModelClass = "public"
	ModelClassUnknown ModelClass = "unknown"
)

// Direction is a token direction.
type Direction string

// The two token directions.
const (
	DirectionInput  Direction = "input"
	DirectionOutput Direction = "output"
)

// ToolKind is the bounded class of a tool. It stands in for the tool's name
// on every metric: an MCP tool's qualified name carries a connection id, and
// per-tool names would make the label set unbounded.
type ToolKind string

// The tool kinds. builtin covers the runtime's own local and sandbox tools,
// app a tool reaching App's data, mcp a tool behind the agentgateway,
// skill_script a script shipped by a skill, and other anything unregistered.
const (
	ToolKindBuiltin     ToolKind = "builtin"
	ToolKindApp         ToolKind = "app"
	ToolKindMCP         ToolKind = "mcp"
	ToolKindSkillScript ToolKind = "skill_script"
	ToolKindOther       ToolKind = "other"
)

// ToolKinds returns every tool_kind label value.
func ToolKinds() []ToolKind {
	return []ToolKind{ToolKindBuiltin, ToolKindApp, ToolKindMCP, ToolKindSkillScript, ToolKindOther}
}

// idPatterns match the shapes of the runtime's and App's ids: a prefixed id,
// a ULID, or a run of 32 or more hex digits (run ids). The prefixes include
// the tenancy key (tn_), access keys (ap_, pw_), thread keys (th_) and the
// versioned tenancy tag (tm<v>_).
var idPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(^|[^a-z0-9])(con|at|run|tn|ap|pw|th|tm[0-9]*)_`),
	regexp.MustCompile(`(?i)(^|[^0-9a-z])[0-7][0-9a-hjkmnp-tv-z]{25}($|[^0-9a-z])`),
	regexp.MustCompile(`[0-9a-fA-F]{32,}`),
}

// LooksLikeID reports whether s contains something shaped like an id. A value
// that does may never be a metric label, and a tool name that does is not
// exported on a span.
func LooksLikeID(s string) bool {
	for _, p := range idPatterns {
		if p.MatchString(s) {
			return true
		}
	}
	return false
}

// appNamePattern is the contract's shape for an issuer's required name (§2.2).
var appNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)

// AppName is the app label on every instrument, span and log line (TEL-1). It
// is constructed only from a loaded issuer registry entry (appauth validates
// the name and hands it over through Issuer.AppName), never from a raw iss or
// any caller-supplied string. The value is not an id and never a URL.
type AppName struct{ name string }

// ValidAppName reports whether name is a well-formed app name: the contract
// pattern and not id-shaped.
func ValidAppName(name string) bool {
	return appNamePattern.MatchString(name) && !LooksLikeID(name)
}

// AppNameFromRegistry wraps the name of a loaded registry entry; appauth's
// Issuer.AppName is its caller. It validates again, so a string that is not a
// registry name (an iss URL, an id, a reserved name) becomes the zero label,
// never a value.
func AppNameFromRegistry(name string) AppName {
	if !ValidAppName(name) || IsReservedAppName(name) {
		return AppName{}
	}
	return AppName{name: name}
}

// legacyAppName labels runs of the legacy run-token SendMessage path, which
// has no issuer entry. TODO(R3 Task 12): remove with the legacy path.
const legacyAppName = "legacy"

// unknownAppName labels a refusal whose app cannot be known: only where the
// runtime sees nothing but a tenancy key, such as the controls watcher reading
// an undecodable app-control record.
const unknownAppName = "unknown"

// IsReservedAppName reports whether name is reserved for the runtime's own
// use (legacy, unknown); no issuer entry may take it.
func IsReservedAppName(name string) bool {
	return name == legacyAppName || name == unknownAppName
}

// UnknownAppName is the fixed app label for a refusal whose app cannot be
// known. Use it only where no app is known: never in place of a run's own
// registry name.
func UnknownAppName() AppName { return AppName{name: unknownAppName} }

// LegacyAppName is the fixed app label of the legacy run-token path.
// TODO(R3 Task 12): remove with the legacy path.
func LegacyAppName() AppName { return AppName{name: legacyAppName} }

// NewAppName validates and wraps a registry name. Registry loaders validate
// the entry first; UnmarshalText uses this so a durable RunInput cannot carry
// a raw issuer URL as an app label.
func NewAppName(name string) (AppName, error) {
	if !ValidAppName(name) {
		return AppName{}, fmt.Errorf("telemetry: invalid app name")
	}
	return AppName{name: name}, nil
}

// String returns the app name.
func (a AppName) String() string { return a.name }

// IsZero reports whether the label is unset (a legacy run in tests).
func (a AppName) IsZero() bool { return a.name == "" }

// MarshalText encodes the app name for durable inputs and structured logs.
func (a AppName) MarshalText() ([]byte, error) { return []byte(a.name), nil }

// UnmarshalText decodes an app name and refuses anything that is not a valid
// registry name, such as an issuer URL.
func (a *AppName) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		*a = AppName{}
		return nil
	}
	name, err := NewAppName(string(b))
	if err != nil {
		return err
	}
	*a = name
	return nil
}

// Backend is a sandbox backend name.
type Backend string

// The sandbox backends.
const (
	BackendLocal       Backend = "local"
	BackendDocker      Backend = "docker"
	BackendFirecracker Backend = "firecracker"
)

// Image is a configured sandbox image name.
type Image string

// Decision is an approval outcome.
type Decision string

// The approval decisions.
const (
	DecisionApproved Decision = "approved"
	DecisionRejected Decision = "rejected"
	DecisionExpired  Decision = "expired"
)

// AppTyp is a App refusal's fixed type code.
type AppTyp string

// RefusalReason is a App refusal's fixed reason code.
type RefusalReason string

// The closed refusal reason set (TEL-1). A reason outside the set is recorded
// as other.
const (
	RefusalSignature           RefusalReason = "signature"
	RefusalReplay              RefusalReason = "replay"
	RefusalRegistryStale       RefusalReason = "registry_stale"
	RefusalRegistryUnavailable RefusalReason = "registry_unavailable"
	RefusalUnknownTyp          RefusalReason = "unknown_typ"
	RefusalUnknownMember       RefusalReason = "unknown_member"
	RefusalAudience            RefusalReason = "audience"
	RefusalExpired             RefusalReason = "expired"
	RefusalDigestMismatch      RefusalReason = "digest_mismatch"
	RefusalLabelAboveCeiling   RefusalReason = "label_above_ceiling"
	RefusalHoldUnavailable     RefusalReason = "hold_unavailable"
	RefusalCapabilityOff       RefusalReason = "capability_off"
	RefusalRateLimited         RefusalReason = "rate_limited"
	// RefusalDecisionDeliveryFailed counts a run stopped because its approval
	// decision could not be delivered (R3 Task 4).
	RefusalDecisionDeliveryFailed RefusalReason = "decision_delivery_failed"
	// RefusalRecordUndecodable counts a stored app-control or run record that
	// cannot be decoded. An undecodable control record stops its whole tenant
	// key (plan global constraints); an undecodable run record is skipped by the
	// capability sweep and counted under app unknown.
	RefusalRecordUndecodable RefusalReason = "record_undecodable"
	// RefusalCancelled counts a message or command refused because its mjti is
	// cancelled (plan Task 6, §10a).
	RefusalCancelled RefusalReason = "cancelled"
	// RefusalHoldStateTooLarge counts a hold refused because its sealed state
	// would exceed the held-state limit (Task 7, §9a).
	RefusalHoldStateTooLarge RefusalReason = "hold_state_too_large"
	RefusalOther             RefusalReason = "other"
)

// RefusalReasons returns every reason in the closed set.
func RefusalReasons() []RefusalReason {
	return []RefusalReason{
		RefusalSignature, RefusalReplay, RefusalRegistryStale,
		RefusalRegistryUnavailable, RefusalUnknownTyp, RefusalUnknownMember,
		RefusalAudience, RefusalExpired, RefusalDigestMismatch,
		RefusalLabelAboveCeiling, RefusalHoldUnavailable, RefusalCapabilityOff,
		RefusalRateLimited, RefusalDecisionDeliveryFailed, RefusalRecordUndecodable,
		RefusalCancelled, RefusalHoldStateTooLarge, RefusalOther,
	}
}

// knownRefusalReason reports whether r is in the closed set.
func knownRefusalReason(r RefusalReason) bool {
	for _, known := range RefusalReasons() {
		if r == known {
			return true
		}
	}
	return false
}

// ModelErrorKind is the bounded class of a failed model call.
type ModelErrorKind string

// The model error kinds.
const (
	ModelErrorTimeout        ModelErrorKind = "timeout"
	ModelErrorRateLimited    ModelErrorKind = "rate_limited"
	ModelErrorUpstream5xx    ModelErrorKind = "upstream_5xx"
	ModelErrorRefused        ModelErrorKind = "refused"
	ModelErrorKeyUnavailable ModelErrorKind = "key_unavailable"
)

// DependencyKind is the bounded class of a failed external dependency.
type DependencyKind string

// The dependency kinds.
const (
	DependencyNATS    DependencyKind = "nats"
	DependencyRestate DependencyKind = "restate"
	DependencyOpenBao DependencyKind = "openbao"
	DependencyLiteLLM DependencyKind = "litellm"
	// DependencySkillSource is a failed reload of a run's journaled skills on
	// a replay (the bundle cache is node-local and signed URLs expire).
	DependencySkillSource DependencyKind = "skill_source"
)

// SandboxState is the bounded capacity state of sandboxes.
type SandboxState string

// The sandbox capacity states.
const (
	SandboxWarm   SandboxState = "warm"
	SandboxBusy   SandboxState = "busy"
	SandboxFailed SandboxState = "failed"
)

// Instruments is the runtime's metric set. The typed label arguments make a
// label outside a metric's defined set impossible to pass.
type Instruments struct {
	Runs                   RunCounter
	RunDuration            RunDurationHistogram
	ModelCalls             ModelCallsCounter
	ModelDuration          ModelDurationHistogram
	ModelTokens            ModelTokensCounter
	ToolCalls              ToolCallsCounter
	SandboxStart           SandboxStartHistogram
	Approvals              ApprovalsCounter
	AppRefusals            AppRefusalsCounter
	AppSignals             AppSignalsCounter
	InputFetchBytes        InputFetchBytesHistogram
	ModelErrors            ModelErrorsCounter
	ModelCatalogAge        ModelCatalogAgeGauge
	RegistryAge            RegistryAgeGauge
	RegistryInvalidRecords RegistryInvalidRecordsGauge
	DependencyErrors       DependencyErrorsCounter
	Sandboxes              SandboxesGauge
	SignalAttempts         SignalAttemptsCounter
	CallerAuthVerify       CallerAuthVerifyCounter
	SandboxSignalRefused   SandboxSignalRefusedCounter
}

// MetricNames returns every instrument name in the table, in a stable order.
// It is built from the same table Metrics uses so dashboards are checked
// against the real set.
func MetricNames() []string {
	return []string{
		"agentruntime.runs",
		"agentruntime.run.duration",
		"agentruntime.model.calls",
		"agentruntime.model.duration",
		"agentruntime.model.tokens",
		"agentruntime.tool.calls",
		"agentruntime.sandbox.start.duration",
		"agentruntime.approvals",
		"agentruntime.app.refusals",
		"agentruntime.app.signals",
		"agentruntime.input.fetch.bytes",
		"agentruntime.model.errors",
		"agentruntime.model.catalog.age",
		"agentruntime.registry.age",
		"agentruntime.registry.invalid_records",
		"agentruntime.dependency.errors",
		"agentruntime.sandboxes",
		"agentruntime.signals.attempts",
		"agentruntime.callerauth.verify",
		"agentruntime.sandbox.signal_refused",
		"agentruntime.sandbox.backstop_sweep.errors",
		"agentruntime.sandbox.staging.ceiling_swept",
		// The natsx object-store put verification (NewPutVerifyFailedCounter).
		"agentruntime.natsx.put_verify_failed",
		// Backstop expiries that destroyed a sandbox before the runtime
		// confirmed its staged archive (NewBackstopArchiveLostCounter).
		"agentruntime.sandbox.backstop_archive_lost",
		// The observable ops gauges (RegisterOpsGauges).
		"agentruntime.runs.in_progress",
		"agentruntime.approvals.pending",
		"agentruntime.runs.held",
		"agentruntime.signals.backlog",
		"agentruntime.signals.oldest_age",
		"agentruntime.signals.stalled",
		"agentruntime.controls.active",
		"agentruntime.ops.scan_age",
		"agentruntime.signals.stalled_unconfirmed",
		"agentruntime.ops.confirm_backlog",
		"agentruntime.ops.leader",
		// The restate exporter's gauges and the query proxy's refusals (R3
		// Task 16e; RegisterRestateGauges, NewQueryProxyRefusedCounter).
		"agentruntime.restate.invocations.paused",
		"agentruntime.restate.exporter.up",
		"agentruntime.restate.exporter.scrape_age",
		"agentruntime.restate.query_proxy.refused",
		"agentruntime.restate.exporter.scrape_failures",
		// The ingress guard's refusals (R3 Task 16h,
		// NewIngressGuardRefusedCounter).
		"agentruntime.restate.ingress_guard.refused",
	}
}

// Metrics returns the spec §4.6 instruments. With no tracer/meter endpoint the
// global meter is the no-op provider and every recording is discarded.
func Metrics() *Instruments {
	m := otel.Meter(metricMeterName)
	return &Instruments{
		Runs:                   RunCounter{c: counter(m, "agentruntime.runs", "Runs by outcome and thread kind.")},
		RunDuration:            RunDurationHistogram{h: floatHistogram(m, "agentruntime.run.duration", "Run duration in seconds.", "s")},
		ModelCalls:             ModelCallsCounter{c: counter(m, "agentruntime.model.calls", "Model calls by model, class and outcome.")},
		ModelDuration:          ModelDurationHistogram{h: floatHistogram(m, "agentruntime.model.duration", "Model call duration in seconds.", "s")},
		ModelTokens:            ModelTokensCounter{c: counter(m, "agentruntime.model.tokens", "Model tokens by class and direction.")},
		ToolCalls:              ToolCallsCounter{c: counter(m, "agentruntime.tool.calls", "Tool calls by kind and outcome.")},
		SandboxStart:           SandboxStartHistogram{h: floatHistogram(m, "agentruntime.sandbox.start.duration", "Sandbox start duration in seconds.", "s")},
		Approvals:              ApprovalsCounter{c: counter(m, "agentruntime.approvals", "Approval decisions.")},
		AppRefusals:            AppRefusalsCounter{c: counter(m, "agentruntime.app.refusals", "App refusals by type and reason.")},
		AppSignals:             AppSignalsCounter{c: counter(m, "agentruntime.app.signals", "Run signal outcomes by app (§17).")},
		InputFetchBytes:        InputFetchBytesHistogram{h: intHistogram(m, "agentruntime.input.fetch.bytes", "Bytes fetched for an input.", "By")},
		ModelErrors:            ModelErrorsCounter{c: counter(m, "agentruntime.model.errors", "Model call errors by kind.")},
		ModelCatalogAge:        ModelCatalogAgeGauge{g: floatGauge(m, "agentruntime.model.catalog.age", "Seconds since the model catalog was last refreshed.", "s")},
		RegistryAge:            RegistryAgeGauge{g: floatGauge(m, "agentruntime.registry.age", "Seconds since the issuer registry was last updated or checked.", "s")},
		RegistryInvalidRecords: RegistryInvalidRecordsGauge{g: intGauge(m, "agentruntime.registry.invalid_records", "Issuer registry records currently refused.")},
		DependencyErrors:       DependencyErrorsCounter{c: counter(m, "agentruntime.dependency.errors", "Failed external dependency calls by kind.")},
		Sandboxes:              SandboxesGauge{g: intGauge(m, "agentruntime.sandboxes", "Sandboxes by state and backend.")},
		SignalAttempts:         SignalAttemptsCounter{c: counter(m, "agentruntime.signals.attempts", "Run signal delivery attempts by app, kind and outcome (§17).")},
		CallerAuthVerify:       CallerAuthVerifyCounter{c: counter(m, "agentruntime.callerauth.verify", "Internal caller token verifications by outcome.")},
		SandboxSignalRefused:   SandboxSignalRefusedCounter{c: counter(m, "agentruntime.sandbox.signal_refused", "Sandbox result or cancel signal payloads a waiting handler refused, by reason.")},
	}
}

func counter(m metric.Meter, name, desc string) metric.Int64Counter {
	c, err := m.Int64Counter(name, metric.WithDescription(desc))
	if err != nil {
		return nil
	}
	return c
}

func floatHistogram(m metric.Meter, name, desc, unit string) metric.Float64Histogram {
	h, err := m.Float64Histogram(name, metric.WithDescription(desc), metric.WithUnit(unit))
	if err != nil {
		return nil
	}
	return h
}

func intHistogram(m metric.Meter, name, desc, unit string) metric.Int64Histogram {
	h, err := m.Int64Histogram(name, metric.WithDescription(desc), metric.WithUnit(unit))
	if err != nil {
		return nil
	}
	return h
}

func floatGauge(m metric.Meter, name, desc, unit string) metric.Float64Gauge {
	g, err := m.Float64Gauge(name, metric.WithDescription(desc), metric.WithUnit(unit))
	if err != nil {
		return nil
	}
	return g
}

func intGauge(m metric.Meter, name, desc string) metric.Int64Gauge {
	g, err := m.Int64Gauge(name, metric.WithDescription(desc))
	if err != nil {
		return nil
	}
	return g
}

// RunCounter records agentruntime.runs.
type RunCounter struct{ c metric.Int64Counter }

// Add records one run outcome.
func (m RunCounter) Add(ctx context.Context, outcome Outcome, app AppName) {
	if m.c == nil || app.IsZero() {
		return
	}
	m.c.Add(ctx, 1, metric.WithAttributes(
		attribute.String("outcome", string(outcome)),
		attribute.String("app", app.String()),
	))
}

// RunDurationHistogram records agentruntime.run.duration.
type RunDurationHistogram struct{ h metric.Float64Histogram }

// Record records one run duration.
func (m RunDurationHistogram) Record(ctx context.Context, outcome Outcome, app AppName, d time.Duration) {
	if m.h == nil || app.IsZero() {
		return
	}
	m.h.Record(ctx, d.Seconds(), metric.WithAttributes(
		attribute.String("outcome", string(outcome)),
		attribute.String("app", app.String()),
	))
}

// ModelCallsCounter records agentruntime.model.calls.
type ModelCallsCounter struct{ c metric.Int64Counter }

// Add records one model call.
func (m ModelCallsCounter) Add(ctx context.Context, app AppName, model Model, class ModelClass, outcome Outcome) {
	if m.c == nil || app.IsZero() {
		return
	}
	m.c.Add(ctx, 1, metric.WithAttributes(
		attribute.String("app", app.String()),
		attribute.String("model", string(model)),
		attribute.String("model_class", string(class)),
		attribute.String("outcome", string(outcome)),
	))
}

// ModelDurationHistogram records agentruntime.model.duration.
type ModelDurationHistogram struct{ h metric.Float64Histogram }

// Record records one model call duration.
func (m ModelDurationHistogram) Record(ctx context.Context, app AppName, class ModelClass, d time.Duration) {
	if m.h == nil || app.IsZero() {
		return
	}
	m.h.Record(ctx, d.Seconds(), metric.WithAttributes(
		attribute.String("app", app.String()),
		attribute.String("model_class", string(class)),
	))
}

// ModelTokensCounter records agentruntime.model.tokens.
type ModelTokensCounter struct{ c metric.Int64Counter }

// Add records one token count.
func (m ModelTokensCounter) Add(ctx context.Context, app AppName, class ModelClass, direction Direction, n int64) {
	if m.c == nil || n <= 0 || app.IsZero() {
		return
	}
	m.c.Add(ctx, n, metric.WithAttributes(
		attribute.String("app", app.String()),
		attribute.String("model_class", string(class)),
		attribute.String("direction", string(direction)),
	))
}

// ToolCallsCounter records agentruntime.tool.calls.
type ToolCallsCounter struct{ c metric.Int64Counter }

// Add records one tool call.
func (m ToolCallsCounter) Add(ctx context.Context, app AppName, kind ToolKind, outcome Outcome) {
	if m.c == nil || app.IsZero() {
		return
	}
	m.c.Add(ctx, 1, metric.WithAttributes(
		attribute.String("app", app.String()),
		attribute.String("tool_kind", string(kind)),
		attribute.String("outcome", string(outcome)),
	))
}

// SandboxStartHistogram records agentruntime.sandbox.start.duration.
type SandboxStartHistogram struct{ h metric.Float64Histogram }

// Record records one sandbox start duration.
func (m SandboxStartHistogram) Record(ctx context.Context, app AppName, backend Backend, image Image, d time.Duration) {
	if m.h == nil || app.IsZero() {
		return
	}
	m.h.Record(ctx, d.Seconds(), metric.WithAttributes(
		attribute.String("app", app.String()),
		attribute.String("backend", string(backend)),
		attribute.String("image", string(image)),
	))
}

// ApprovalsCounter records agentruntime.approvals.
type ApprovalsCounter struct{ c metric.Int64Counter }

// Add records one approval decision.
func (m ApprovalsCounter) Add(ctx context.Context, app AppName, decision Decision) {
	if m.c == nil || app.IsZero() {
		return
	}
	m.c.Add(ctx, 1, metric.WithAttributes(
		attribute.String("app", app.String()),
		attribute.String("decision", string(decision)),
	))
}

// AppRefusalsCounter records agentruntime.app.refusals.
type AppRefusalsCounter struct{ c metric.Int64Counter }

// Add records one App refusal. A reason outside the closed set is recorded as
// other so a typo never creates a new label value.
func (m AppRefusalsCounter) Add(ctx context.Context, app AppName, typ AppTyp, reason RefusalReason) {
	if m.c == nil || app.IsZero() {
		return
	}
	if !knownRefusalReason(reason) {
		reason = RefusalOther
	}
	m.c.Add(ctx, 1, metric.WithAttributes(
		attribute.String("app", app.String()),
		attribute.String("typ", string(typ)),
		attribute.String("reason", string(reason)),
	))
}

// SignalOutcome is one run signal's delivery outcome (§17). The set is closed:
// a value outside it is recorded as failed.
type SignalOutcome string

// The signal outcomes: the app's three answers, a failed attempt, a paused
// (suspended or registry-unreadable) attempt, a drop at the cutoff, a drop
// after the signals capability was removed, a late or mismatched answer the
// outbox ignored, and a signal refused because the per-run seq is exhausted.
const (
	SignalAccepted      SignalOutcome = "accepted"
	SignalDuplicate     SignalOutcome = "duplicate"
	SignalStale         SignalOutcome = "stale"
	SignalFailed        SignalOutcome = "failed"
	SignalPaused        SignalOutcome = "paused"
	SignalExpired       SignalOutcome = "expired"
	SignalCapabilityOff SignalOutcome = "capability_off"
	SignalIgnored       SignalOutcome = "ignored_answer"
	SignalSeqExhausted  SignalOutcome = "seq_exhausted"
	SignalCutoffUnknown SignalOutcome = "cutoff_unknown"
)

// SignalOutcomes returns every signal outcome label value.
func SignalOutcomes() []SignalOutcome {
	return []SignalOutcome{
		SignalAccepted, SignalDuplicate, SignalStale, SignalFailed, SignalPaused,
		SignalExpired, SignalCapabilityOff, SignalIgnored, SignalSeqExhausted, SignalCutoffUnknown,
	}
}

// AppSignalsCounter records agentruntime.app.signals.
type AppSignalsCounter struct{ c metric.Int64Counter }

// Add records n signals with one outcome. It carries no run, signal or
// approval id: only the app name and the outcome.
func (m AppSignalsCounter) Add(ctx context.Context, app AppName, outcome SignalOutcome, n int64) {
	if m.c == nil || app.IsZero() || n <= 0 {
		return
	}
	known := false
	for _, o := range SignalOutcomes() {
		if o == outcome {
			known = true
			break
		}
	}
	if !known {
		outcome = SignalFailed
	}
	m.c.Add(ctx, n, metric.WithAttributes(
		attribute.String("app", app.String()),
		attribute.String("outcome", string(outcome)),
	))
}

// InputFetchBytesHistogram records agentruntime.input.fetch.bytes.
type InputFetchBytesHistogram struct{ h metric.Int64Histogram }

// Record records one fetched input's size.
func (m InputFetchBytesHistogram) Record(ctx context.Context, app AppName, n int64) {
	if m.h == nil || app.IsZero() {
		return
	}
	m.h.Record(ctx, n, metric.WithAttributes(attribute.String("app", app.String())))
}

// ModelErrorsCounter records agentruntime.model.errors.
type ModelErrorsCounter struct{ c metric.Int64Counter }

// Add records one failed model call.
func (m ModelErrorsCounter) Add(ctx context.Context, app AppName, class ModelClass, kind ModelErrorKind) {
	if m.c == nil || app.IsZero() {
		return
	}
	m.c.Add(ctx, 1, metric.WithAttributes(
		attribute.String("app", app.String()),
		attribute.String("model_class", string(class)),
		attribute.String("kind", string(kind)),
	))
}

// ModelCatalogAgeGauge records agentruntime.model.catalog.age.
type ModelCatalogAgeGauge struct{ g metric.Float64Gauge }

// Record records the catalog's age in seconds.
func (m ModelCatalogAgeGauge) Record(ctx context.Context, seconds float64) {
	if m.g == nil {
		return
	}
	m.g.Record(ctx, seconds)
}

// RegistryAgeGauge records agentruntime.registry.age.
type RegistryAgeGauge struct{ g metric.Float64Gauge }

// Record records the issuer registry's age in seconds.
func (m RegistryAgeGauge) Record(ctx context.Context, seconds float64) {
	if m.g == nil {
		return
	}
	m.g.Record(ctx, seconds)
}

// RegistryInvalidRecordsGauge records agentruntime.registry.invalid_records.
type RegistryInvalidRecordsGauge struct{ g metric.Int64Gauge }

// Record records the current number of refused registry records.
func (m RegistryInvalidRecordsGauge) Record(ctx context.Context, n int64) {
	if m.g == nil {
		return
	}
	m.g.Record(ctx, n)
}

// DependencyErrorsCounter records agentruntime.dependency.errors.
type DependencyErrorsCounter struct{ c metric.Int64Counter }

// Add records one failed dependency call.
func (m DependencyErrorsCounter) Add(ctx context.Context, kind DependencyKind) {
	if m.c == nil {
		return
	}
	m.c.Add(ctx, 1, metric.WithAttributes(attribute.String("kind", string(kind))))
}

// SandboxesGauge records agentruntime.sandboxes.
type SandboxesGauge struct{ g metric.Int64Gauge }

// Record records the number of sandboxes in state on backend.
func (m SandboxesGauge) Record(ctx context.Context, state SandboxState, backend Backend, n int64) {
	if m.g == nil {
		return
	}
	m.g.Record(ctx, n, metric.WithAttributes(
		attribute.String("state", string(state)),
		attribute.String("backend", string(backend)),
	))
}

// CallerAuthOutcome is the closed outcome of one internal caller verification
// (callerauth). A value outside the set is recorded as invalid.
type CallerAuthOutcome string

// The caller verification outcomes.
const (
	CallerAuthOK        CallerAuthOutcome = "ok"
	CallerAuthMissing   CallerAuthOutcome = "missing"
	CallerAuthInvalid   CallerAuthOutcome = "invalid"
	CallerAuthExpired   CallerAuthOutcome = "expired"
	CallerAuthReplay    CallerAuthOutcome = "replay"
	CallerAuthForbidden CallerAuthOutcome = "forbidden"
)

// CallerAuthOutcomes returns every caller verification outcome.
func CallerAuthOutcomes() []CallerAuthOutcome {
	return []CallerAuthOutcome{CallerAuthOK, CallerAuthMissing, CallerAuthInvalid, CallerAuthExpired, CallerAuthReplay, CallerAuthForbidden}
}

// CallerAuthVerifyCounter records agentruntime.callerauth.verify. It is a
// deployment-wide instrument: it carries only the outcome, never a caller,
// handler, jti or token.
type CallerAuthVerifyCounter struct{ c metric.Int64Counter }

// Add records one verification.
func (m CallerAuthVerifyCounter) Add(ctx context.Context, outcome CallerAuthOutcome) {
	if m.c == nil {
		return
	}
	known := false
	for _, o := range CallerAuthOutcomes() {
		if o == outcome {
			known = true
			break
		}
	}
	if !known {
		outcome = CallerAuthInvalid
	}
	m.c.Add(ctx, 1, metric.WithAttributes(attribute.String("outcome", string(outcome))))
}

// SignalRefusal is the closed reason a sandbox wait refused a signal payload.
// A value outside the set is recorded as undecodable.
type SignalRefusal string

// The signal refusal reasons.
const (
	// SignalUndecodable: the result signal's bytes are not a result.
	SignalUndecodable SignalRefusal = "undecodable"
	// SignalRejected: the signal was rejected rather than resolved.
	SignalRejected SignalRefusal = "rejected"
)

// SandboxSignalRefusedCounter records agentruntime.sandbox.signal_refused.
// Only the object's own handlers resolve these signals, so any refusal is a
// bug or a breach worth an alert. It carries only the reason, never a session
// or command id.
type SandboxSignalRefusedCounter struct{ c metric.Int64Counter }

// Add records one refused payload.
func (m SandboxSignalRefusedCounter) Add(ctx context.Context, reason SignalRefusal) {
	if m.c == nil {
		return
	}
	if reason != SignalRejected {
		reason = SignalUndecodable
	}
	m.c.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", string(reason))))
}
