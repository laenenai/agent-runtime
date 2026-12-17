package telemetry

import (
	"context"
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
	OutcomeFinal      Outcome = "final"
	OutcomeStopped    Outcome = "stopped"
	OutcomeLimitSteps Outcome = "limit_steps"
	OutcomeLimitTime  Outcome = "limit_time"
	OutcomeFailed     Outcome = "failed"
	OutcomeCancelled  Outcome = "cancelled"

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

// idPatterns match the shapes of the runtime's and App's ids: a con_, at_ or
// run_ prefixed id, a ULID, or a run of 32 or more hex digits (run ids).
var idPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(^|[^a-z0-9])(con|at|run)_`),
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

// Instruments is the runtime's metric set. The typed label arguments make a
// label outside a metric's defined set impossible to pass.
type Instruments struct {
	Runs            RunCounter
	RunDuration     RunDurationHistogram
	ModelCalls      ModelCallsCounter
	ModelDuration   ModelDurationHistogram
	ModelTokens     ModelTokensCounter
	ToolCalls       ToolCallsCounter
	SandboxStart    SandboxStartHistogram
	Approvals       ApprovalsCounter
	AppRefusals     AppRefusalsCounter
	InputFetchBytes InputFetchBytesHistogram
}

// Metrics returns the spec §4.6 instruments. With no tracer/meter endpoint the
// global meter is the no-op provider and every recording is discarded.
func Metrics() *Instruments {
	m := otel.Meter(metricMeterName)
	return &Instruments{
		Runs:            RunCounter{c: counter(m, "agentruntime.runs", "Runs by outcome and thread kind.")},
		RunDuration:     RunDurationHistogram{h: floatHistogram(m, "agentruntime.run.duration", "Run duration in seconds.", "s")},
		ModelCalls:      ModelCallsCounter{c: counter(m, "agentruntime.model.calls", "Model calls by model, class and outcome.")},
		ModelDuration:   ModelDurationHistogram{h: floatHistogram(m, "agentruntime.model.duration", "Model call duration in seconds.", "s")},
		ModelTokens:     ModelTokensCounter{c: counter(m, "agentruntime.model.tokens", "Model tokens by class and direction.")},
		ToolCalls:       ToolCallsCounter{c: counter(m, "agentruntime.tool.calls", "Tool calls by kind and outcome.")},
		SandboxStart:    SandboxStartHistogram{h: floatHistogram(m, "agentruntime.sandbox.start.duration", "Sandbox start duration in seconds.", "s")},
		Approvals:       ApprovalsCounter{c: counter(m, "agentruntime.approvals", "Approval decisions.")},
		AppRefusals:     AppRefusalsCounter{c: counter(m, "agentruntime.app.refusals", "App refusals by type and reason.")},
		InputFetchBytes: InputFetchBytesHistogram{h: intHistogram(m, "agentruntime.input.fetch.bytes", "Bytes fetched for an input.", "By")},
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

// RunCounter records agentruntime.runs.
type RunCounter struct{ c metric.Int64Counter }

// Add records one run outcome.
func (m RunCounter) Add(ctx context.Context, outcome Outcome, app bool) {
	if m.c == nil {
		return
	}
	m.c.Add(ctx, 1, metric.WithAttributes(
		attribute.String("outcome", string(outcome)),
		attribute.Bool("app", app),
	))
}

// RunDurationHistogram records agentruntime.run.duration.
type RunDurationHistogram struct{ h metric.Float64Histogram }

// Record records one run duration.
func (m RunDurationHistogram) Record(ctx context.Context, outcome Outcome, d time.Duration) {
	if m.h == nil {
		return
	}
	m.h.Record(ctx, d.Seconds(), metric.WithAttributes(attribute.String("outcome", string(outcome))))
}

// ModelCallsCounter records agentruntime.model.calls.
type ModelCallsCounter struct{ c metric.Int64Counter }

// Add records one model call.
func (m ModelCallsCounter) Add(ctx context.Context, model Model, class ModelClass, outcome Outcome) {
	if m.c == nil {
		return
	}
	m.c.Add(ctx, 1, metric.WithAttributes(
		attribute.String("model", string(model)),
		attribute.String("model_class", string(class)),
		attribute.String("outcome", string(outcome)),
	))
}

// ModelDurationHistogram records agentruntime.model.duration.
type ModelDurationHistogram struct{ h metric.Float64Histogram }

// Record records one model call duration.
func (m ModelDurationHistogram) Record(ctx context.Context, class ModelClass, d time.Duration) {
	if m.h == nil {
		return
	}
	m.h.Record(ctx, d.Seconds(), metric.WithAttributes(attribute.String("model_class", string(class))))
}

// ModelTokensCounter records agentruntime.model.tokens.
type ModelTokensCounter struct{ c metric.Int64Counter }

// Add records one token count.
func (m ModelTokensCounter) Add(ctx context.Context, class ModelClass, direction Direction, n int64) {
	if m.c == nil || n <= 0 {
		return
	}
	m.c.Add(ctx, n, metric.WithAttributes(
		attribute.String("model_class", string(class)),
		attribute.String("direction", string(direction)),
	))
}

// ToolCallsCounter records agentruntime.tool.calls.
type ToolCallsCounter struct{ c metric.Int64Counter }

// Add records one tool call.
func (m ToolCallsCounter) Add(ctx context.Context, kind ToolKind, outcome Outcome) {
	if m.c == nil {
		return
	}
	m.c.Add(ctx, 1, metric.WithAttributes(
		attribute.String("tool_kind", string(kind)),
		attribute.String("outcome", string(outcome)),
	))
}

// SandboxStartHistogram records agentruntime.sandbox.start.duration.
type SandboxStartHistogram struct{ h metric.Float64Histogram }

// Record records one sandbox start duration.
func (m SandboxStartHistogram) Record(ctx context.Context, backend Backend, image Image, d time.Duration) {
	if m.h == nil {
		return
	}
	m.h.Record(ctx, d.Seconds(), metric.WithAttributes(
		attribute.String("backend", string(backend)),
		attribute.String("image", string(image)),
	))
}

// ApprovalsCounter records agentruntime.approvals.
type ApprovalsCounter struct{ c metric.Int64Counter }

// Add records one approval decision.
func (m ApprovalsCounter) Add(ctx context.Context, decision Decision) {
	if m.c == nil {
		return
	}
	m.c.Add(ctx, 1, metric.WithAttributes(attribute.String("decision", string(decision))))
}

// AppRefusalsCounter records agentruntime.app.refusals.
type AppRefusalsCounter struct{ c metric.Int64Counter }

// Add records one App refusal.
func (m AppRefusalsCounter) Add(ctx context.Context, typ AppTyp, reason RefusalReason) {
	if m.c == nil {
		return
	}
	m.c.Add(ctx, 1, metric.WithAttributes(
		attribute.String("typ", string(typ)),
		attribute.String("reason", string(reason)),
	))
}

// InputFetchBytesHistogram records agentruntime.input.fetch.bytes.
type InputFetchBytesHistogram struct{ h metric.Int64Histogram }

// Record records one fetched input's size.
func (m InputFetchBytesHistogram) Record(ctx context.Context, n int64) {
	if m.h == nil {
		return
	}
	m.h.Record(ctx, n)
}
