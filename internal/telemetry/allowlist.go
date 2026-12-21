// Package telemetry owns the runtime's OpenTelemetry setup and the one
// attribute allow-list enforced at every sink.
//
// Invariant: only keys named in allowList leave the process, and every dropped
// span attribute increments agentruntime.telemetry.redacted{signal}. Libraries
// such as otelhttp and otelconnect add URL, header and error attributes on their
// own; this package is what guarantees none of them are exported.
package telemetry

import (
	"context"
	"sync"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// Attribute keys shared with App (unprefixed) and owned by the runtime.
const (
	AttrCorrelationID = "correlation_id"
	AttrCausationID   = "causation_id"

	AttrRunID          = "agentruntime.run_id"
	AttrThread         = "agentruntime.thread"
	AttrStep           = "agentruntime.step"
	AttrAttempt        = "agentruntime.attempt"
	AttrToolName       = "agentruntime.tool.name"
	AttrToolKind       = "agentruntime.tool.kind"
	AttrModel          = "agentruntime.model"
	AttrModelClass     = "agentruntime.model_class"
	AttrOutcome        = "agentruntime.outcome"
	AttrStopReason     = "agentruntime.stop_reason"
	AttrLabelLevel     = "agentruntime.label.level"
	AttrImage          = "agentruntime.image"
	AttrSandboxBackend = "agentruntime.sandbox.backend"
	AttrNode           = "agentruntime.node"
	AttrAppTyp         = "agentruntime.app.typ"
	AttrApp            = "agentruntime.app"
	AttrRefusal        = "agentruntime.refusal"
	AttrDeploymentID   = "agentruntime.deployment_id"
)

// MustNeverAppear is the shared absence list for the canary test and the
// verifier: none of these may reach an exported span, log or metric.
var MustNeverAppear = []string{
	"url.full",
	"url.path",
	"url.query",
	"http.request.header.authorization",
	"exception.message",
	"exception.stacktrace",
	"messaging.destination.name",
}

// MustAppear is the shared presence list for the canary test and the verifier:
// a healthy trace or log carries these keys.
var MustAppear = []string{AttrRunID, AttrCorrelationID, "rpc.method"}

// Signal names the sink an attribute is being considered for.
type Signal int

const (
	// SignalSpans covers OTLP spans.
	SignalSpans Signal = iota
	// SignalLogs covers OTLP logs and the stdout JSON log.
	SignalLogs
	// SignalMetrics covers metric labels.
	SignalMetrics
	// SignalContext covers inbound trace context dropped before it becomes a
	// span attribute.
	SignalContext
)

// String returns the metric label value used for the signal.
func (s Signal) String() string {
	switch s {
	case SignalSpans:
		return "spans"
	case SignalLogs:
		return "logs"
	case SignalMetrics:
		return "metrics"
	case SignalContext:
		return "context"
	default:
		return "unknown"
	}
}

// allowEntry is one key with a column per signal, so the same list decides every
// sink and there is no second place to drift.
type allowEntry struct {
	key               string
	spans, logs, mets bool
}

// allowList is spec §4.5 plus §4.7's log-only keys and §4.6's metric labels.
var allowList = []allowEntry{
	// Shared with App, unprefixed so one query spans both systems.
	{AttrCorrelationID, true, true, false},
	{AttrCausationID, true, true, false},

	// Runtime attributes (at_ thread key and run ids only).
	{AttrRunID, true, true, false},
	{AttrThread, true, true, false},
	{AttrStep, true, true, false},
	{AttrAttempt, true, true, false},
	{AttrToolName, true, true, false},
	{AttrToolKind, true, true, false},
	{AttrModel, true, true, false},
	{AttrModelClass, true, true, false},
	{AttrOutcome, true, true, false},
	{AttrStopReason, true, true, false},
	{AttrLabelLevel, true, true, false},
	{AttrImage, true, true, false},
	{AttrSandboxBackend, true, true, false},
	{AttrNode, true, true, false},
	{AttrAppTyp, true, true, false},
	{AttrApp, true, true, false},
	{AttrRefusal, true, true, false},
	{AttrDeploymentID, true, true, false},

	// OpenTelemetry semantic conventions §4.5 names.
	{"rpc.system", true, true, false},
	{"rpc.service", true, true, false},
	{"rpc.method", true, true, false},
	{"rpc.connect_rpc.error_code", true, true, false},
	{"http.request.method", true, true, false},
	{"http.response.status_code", true, true, false},
	{"server.address", true, true, false},
	{"error.type", true, true, false},
	{"exception.type", true, true, false},
	{"messaging.system", true, true, false},
	{"messaging.operation.type", true, true, false},
	{"gen_ai.usage.input_tokens", true, true, false},
	{"gen_ai.usage.output_tokens", true, true, false},
	{"gen_ai.request.model", true, true, false},

	// §4.7 log-only keys.
	{"run", false, true, false},
	{"app", false, true, true},
	{"node", false, true, false},
	{"err", false, true, false},
	{"at", false, true, false},
	// A count of log lines a rate limiter held back (the ingress guard).
	{"suppressed", false, true, false},

	// §4.6 metric labels: bounded enums only, never ids.
	{"outcome", false, false, true},
	{"model", false, false, true},
	{"model_class", false, false, true},
	{"direction", false, false, true},
	{"tool_kind", false, false, true},
	{"backend", false, false, true},
	{"image", false, false, true},
	{"decision", false, false, true},
	{"typ", false, false, true},
	{"reason", false, true, true},
	{"signal", false, false, true},
	{"kind", false, false, true},
	{"state", false, false, true},
	{"age", false, false, true},
	{"source", false, false, true},
	{"layer", false, true, true},
	{"result", false, false, true},
	// The restate exporter's labels, bounded to the registered handler set.
	{"service", false, false, true},
	{"handler", false, false, true},
}

// Allowed reports whether key may leave through sig's sink. Unknown keys are
// always dropped.
func Allowed(sig Signal, key string) bool {
	for _, e := range allowList {
		if e.key != key {
			continue
		}
		switch sig {
		case SignalSpans:
			return e.spans
		case SignalLogs:
			return e.logs
		case SignalMetrics:
			return e.mets
		}
	}
	return false
}

// filteringExporter drops every attribute, event and status description the
// allow-list does not permit before handing spans to next.
type filteringExporter struct {
	next   sdktrace.SpanExporter
	once   sync.Once
	redact metric.Int64Counter
}

// NewFilteringExporter wraps next with the span allow-list.
func NewFilteringExporter(next sdktrace.SpanExporter) sdktrace.SpanExporter {
	return &filteringExporter{next: next}
}

// ExportSpans filters spans and forwards the copies to the wrapped exporter.
func (f *filteringExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	stubs := make(tracetest.SpanStubs, 0, len(spans))
	for _, ro := range spans {
		stubs = append(stubs, f.filter(ctx, ro))
	}
	if len(stubs) == 0 {
		return nil
	}
	return f.next.ExportSpans(ctx, stubs.Snapshots())
}

// Shutdown shuts the wrapped exporter down.
func (f *filteringExporter) Shutdown(ctx context.Context) error {
	return f.next.Shutdown(ctx)
}

func (f *filteringExporter) filter(ctx context.Context, ro sdktrace.ReadOnlySpan) tracetest.SpanStub {
	stub := tracetest.SpanStubFromReadOnlySpan(ro)

	kept := make([]attribute.KeyValue, 0, len(stub.Attributes))
	var dropped int64
	for _, kv := range stub.Attributes {
		if Allowed(SignalSpans, string(kv.Key)) {
			kept = append(kept, kv)
			continue
		}
		dropped++
	}
	stub.Attributes = kept
	if dropped > 0 {
		f.addRedacted(ctx, dropped)
	}

	events := make([]sdktrace.Event, 0, len(stub.Events))
	for _, ev := range stub.Events {
		if ev.Name != "exception" {
			continue
		}
		attrs := make([]attribute.KeyValue, 0, 1)
		for _, kv := range ev.Attributes {
			if kv.Key == "exception.type" {
				attrs = append(attrs, kv)
			}
		}
		events = append(events, sdktrace.Event{Name: ev.Name, Attributes: attrs, Time: ev.Time})
	}
	stub.Events = events

	if stub.Status.Code == codes.Error {
		stub.Status.Description = "error"
	} else {
		stub.Status.Description = ""
	}
	return stub
}

func (f *filteringExporter) addRedacted(ctx context.Context, n int64) {
	f.once.Do(func() {
		c, err := otel.Meter("agent-runtime/telemetry").Int64Counter(
			"agentruntime.telemetry.redacted",
			metric.WithDescription("Telemetry attributes dropped by the allow-list."),
		)
		if err == nil {
			f.redact = c
		}
	})
	if f.redact == nil {
		return
	}
	f.redact.Add(ctx, n, metric.WithAttributes(attribute.String("signal", SignalSpans.String())))
}
