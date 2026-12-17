package telemetry_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdklogn "go.opentelemetry.io/otel/sdk/log"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// baseLogKeys are the keys slog's JSON handler and our handler write on their
// own; every other key on a log line must be allow-listed.
var baseLogKeys = map[string]bool{"time": true, "level": true, "msg": true, "trace_id": true, "span_id": true}

// serveScoped runs fn inside a request served through LogScopeHandler and
// returns once fn has returned.
func serveScoped(t *testing.T, fn func(r *http.Request)) {
	t.Helper()
	h := telemetry.LogScopeHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { fn(r) }))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/invoke/Run/r1/Run", nil))
}

// TestLogScopeCarriesHandlerIDs models the Restate SDK: it logs on the
// request's base context, while the handler starts its span and correlation in
// a derived context the SDK never sees. After BindLogScope the SDK's line
// carries the handler's ids, and nothing else is added.
func TestLogScopeCarriesHandlerIDs(t *testing.T) {
	tp := sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.AlwaysSample()))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	var buf bytes.Buffer
	logger := slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(&buf, nil)))
	var runSpan trace.SpanContext
	serveScoped(t, func(r *http.Request) {
		base := r.Context()
		logger.InfoContext(base, "Handling invocation", "invocationID", "inv_1")
		ctx := telemetry.WithCorrelation(base, "mjti-9")
		ctx, span := tp.Tracer("test").Start(ctx, "run")
		runSpan = span.SpanContext()
		telemetry.BindLogScope(ctx)
		span.End()
		logger.InfoContext(base, "Invocation completed successfully", "invocationID", "inv_1")
	})

	lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("got %d log lines, want 2: %s", len(lines), buf.String())
	}
	before := decodeLogLine(t, lines[0])
	for _, key := range []string{"trace_id", "span_id", "correlation_id"} {
		if _, ok := before[key]; ok {
			t.Errorf("line logged before the bind carries %s: %v", key, before)
		}
	}
	after := decodeLogLine(t, lines[1])
	if got := after["trace_id"]; got != runSpan.TraceID().String() {
		t.Errorf("trace_id = %v, want %s", got, runSpan.TraceID())
	}
	if got := after["span_id"]; got != runSpan.SpanID().String() {
		t.Errorf("span_id = %v, want %s", got, runSpan.SpanID())
	}
	if got := after["correlation_id"]; got != "mjti-9" {
		t.Errorf("correlation_id = %v, want mjti-9", got)
	}
	for _, fields := range []map[string]any{before, after} {
		for key := range fields {
			if !baseLogKeys[key] && !telemetry.Allowed(telemetry.SignalLogs, key) {
				t.Errorf("log line carries disallowed key %q: %v", key, fields)
			}
		}
	}
}

// TestLogScopeKeepsOwnContext checks that a record whose context already has a
// correlation id keeps its own span and correlation, and that a request with no
// bind, or no scope at all, gets nothing.
func TestLogScopeKeepsOwnContext(t *testing.T) {
	tp := sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.AlwaysSample()))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	var buf bytes.Buffer
	logger := slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(&buf, nil)))
	var stepSpan trace.SpanContext
	serveScoped(t, func(r *http.Request) {
		ctx := telemetry.WithCorrelation(r.Context(), "run-1")
		ctx, span := tp.Tracer("test").Start(ctx, "run")
		defer span.End()
		telemetry.BindLogScope(ctx)
		stepCtx, step := tp.Tracer("test").Start(ctx, "run.step")
		defer step.End()
		stepSpan = step.SpanContext()
		logger.InfoContext(stepCtx, "run step started")
	})
	serveScoped(t, func(r *http.Request) { logger.InfoContext(r.Context(), "unbound") })
	logger.InfoContext(context.Background(), "no scope")

	lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
	if len(lines) != 3 {
		t.Fatalf("got %d log lines, want 3: %s", len(lines), buf.String())
	}
	step := decodeLogLine(t, lines[0])
	if got := step["span_id"]; got != stepSpan.SpanID().String() {
		t.Errorf("span_id = %v, want the step span %s", got, stepSpan.SpanID())
	}
	if got := step["correlation_id"]; got != "run-1" {
		t.Errorf("correlation_id = %v, want run-1", got)
	}
	for _, line := range lines[1:] {
		fields := decodeLogLine(t, line)
		for _, key := range []string{"trace_id", "span_id", "correlation_id"} {
			if _, ok := fields[key]; ok {
				t.Errorf("unbound line carries %s: %v", key, fields)
			}
		}
	}
}

// TestLogScopeOTLP checks the exported record: trace and span ids as the
// record's intrinsic fields, correlation_id as an attribute, nothing else.
func TestLogScopeOTLP(t *testing.T) {
	exp := &captureLogExporter{}
	provider := sdklogn.NewLoggerProvider(sdklogn.WithProcessor(sdklogn.NewSimpleProcessor(exp)))
	prevProvider := otel.GetLoggerProvider()
	otel.SetLoggerProvider(provider)
	prevDefault := slog.Default()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.AlwaysSample()))
	t.Cleanup(func() {
		slog.SetDefault(prevDefault)
		otel.SetLoggerProvider(prevProvider)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = provider.Shutdown(ctx)
		_ = tp.Shutdown(ctx)
	})
	t.Setenv("OTEL_LOGS_EXPORTER", "otlp")
	telemetry.InstallLogger("test")

	var runSpan trace.SpanContext
	serveScoped(t, func(r *http.Request) {
		ctx := telemetry.WithCorrelation(r.Context(), "mjti-9")
		ctx, span := tp.Tracer("test").Start(ctx, "run")
		runSpan = span.SpanContext()
		telemetry.BindLogScope(ctx)
		span.End()
		slog.Default().With("invocationID", "inv_1").InfoContext(r.Context(), "Invocation completed successfully")
	})

	records := exp.snapshot()
	if len(records) != 1 {
		t.Fatalf("got %d exported log records, want 1", len(records))
	}
	rec := records[0]
	if rec.TraceID() != runSpan.TraceID() || rec.SpanID() != runSpan.SpanID() {
		t.Errorf("record trace/span = %s/%s, want %s/%s", rec.TraceID(), rec.SpanID(), runSpan.TraceID(), runSpan.SpanID())
	}
	attrs := map[string]attribute.Value{}
	rec.WalkAttributes(func(kv attribute.KeyValue) bool {
		attrs[string(kv.Key)] = kv.Value
		return true
	})
	if v, ok := attrs["correlation_id"]; !ok || v.AsString() != "mjti-9" {
		t.Errorf("correlation_id = %v, want mjti-9", attrs["correlation_id"])
	}
	for key := range attrs {
		if !telemetry.Allowed(telemetry.SignalLogs, key) {
			t.Errorf("exported record carries disallowed attribute %q", key)
		}
	}
}
