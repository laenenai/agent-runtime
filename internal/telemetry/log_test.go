package telemetry_test

import (
	"bytes"
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log/slog"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdklogn "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/laenenai/agent-runtime/internal/telemetry"
)

func decodeLogLine(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(data), &fields); err != nil {
		t.Fatalf("decode log line %q: %v", data, err)
	}
	return fields
}

func TestLogHandlerAddsIDs(t *testing.T) {
	tp := sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.AlwaysSample()))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tp.Shutdown(ctx)
	})

	ctx, span := tp.Tracer("test").Start(context.Background(), "op")
	defer span.End()
	ctx = telemetry.WithCorrelation(ctx, "mjti-1")

	var buf bytes.Buffer
	logger := slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(&buf, nil)))
	logger.InfoContext(ctx, "hello")

	fields := decodeLogLine(t, buf.Bytes())
	traceID, ok := fields["trace_id"].(string)
	if !ok || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(traceID) {
		t.Errorf("trace_id = %v, want 32 hex characters", fields["trace_id"])
	} else if want := span.SpanContext().TraceID().String(); traceID != want {
		t.Errorf("trace_id = %q, want %q", traceID, want)
	}
	spanID, ok := fields["span_id"].(string)
	if !ok || !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(spanID) {
		t.Errorf("span_id = %v, want 16 hex characters", fields["span_id"])
	} else if want := span.SpanContext().SpanID().String(); spanID != want {
		t.Errorf("span_id = %q, want %q", spanID, want)
	}
	if got := fields["correlation_id"]; got != "mjti-1" {
		t.Errorf("correlation_id = %v, want %q", got, "mjti-1")
	}
}

func TestLogHandlerPreservesWithGroupComposition(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(&buf, nil)))
	logger.With("app", "kin").WithGroup("request").Info("hello", "reason", "r")

	fields := decodeLogLine(t, buf.Bytes())
	if got := fields["app"]; got != "kin" {
		t.Errorf("app = %v, want a top-level %q", got, "kin")
	}
	group, ok := fields["request"].(map[string]any)
	if !ok {
		t.Fatalf("request = %v, want a group", fields["request"])
	}
	if _, ok := group["app"]; ok {
		t.Errorf("an attribute bound before WithGroup moved into the group: %v", fields)
	}
	if got := group["reason"]; got != "r" {
		t.Errorf("request.reason = %v, want %q", got, "r")
	}
}

func TestLogHandlerNonComparableAttr(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(&buf, nil)))
	logger.Info("hello", slog.Any("app", []string{"kin"}))

	fields := decodeLogLine(t, buf.Bytes())
	if _, ok := fields["app"]; !ok {
		t.Errorf("the allowed non-comparable attribute was dropped: %v", fields)
	}
}

func TestLogHandlerNoSpan(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(&buf, nil)))
	logger.Info("hello")

	fields := decodeLogLine(t, buf.Bytes())
	for _, key := range []string{"trace_id", "span_id", "correlation_id"} {
		if _, ok := fields[key]; ok {
			t.Errorf("unexpected %s in log line: %v", key, fields)
		}
	}
}

func TestStdoutLogFilter(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	prev := otel.GetMeterProvider()
	otel.SetMeterProvider(mp)
	t.Cleanup(func() { otel.SetMeterProvider(prev) })

	var buf bytes.Buffer
	logger := slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(&buf, nil)))
	// "app" is an allowed key; "run" is allowed only at DEBUG since R3 Task
	// 16h (TestNoRunOrThreadIDsAboveDebug).
	logger.Info("stdout", "prompt", "secret", "app", "kin")

	fields := decodeLogLine(t, buf.Bytes())
	if _, ok := fields["prompt"]; ok {
		t.Errorf("stdout log line carries prompt: %v", fields)
	}
	if got := fields["app"]; got != "kin" {
		t.Errorf("app = %v, want %q", got, "kin")
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("collect: %v", err)
	}
	if n := redactedCount(t, rm, "logs"); n != 1 {
		t.Errorf("redacted{signal=logs} = %d, want 1", n)
	}
}

type captureLogExporter struct {
	mu      sync.Mutex
	records []sdklogn.Record
}

func (e *captureLogExporter) Export(_ context.Context, records []sdklogn.Record) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range records {
		e.records = append(e.records, records[i].Clone())
	}
	return nil
}

func (e *captureLogExporter) Shutdown(context.Context) error   { return nil }
func (e *captureLogExporter) ForceFlush(context.Context) error { return nil }

func (e *captureLogExporter) snapshot() []sdklogn.Record {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]sdklogn.Record(nil), e.records...)
}

func TestOTLPLogFilter(t *testing.T) {
	exp := &captureLogExporter{}
	provider := sdklogn.NewLoggerProvider(sdklogn.WithProcessor(sdklogn.NewSimpleProcessor(exp)))
	prevProvider := otel.GetLoggerProvider()
	otel.SetLoggerProvider(provider)
	prevDefault := slog.Default()
	t.Cleanup(func() {
		slog.SetDefault(prevDefault)
		otel.SetLoggerProvider(prevProvider)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = provider.Shutdown(ctx)
	})

	t.Setenv("OTEL_LOGS_EXPORTER", "otlp")
	telemetry.InstallLogger("test")

	slog.Default().Info("exported", "prompt", "secret", "app", "kin")

	records := exp.snapshot()
	if len(records) != 1 {
		t.Fatalf("got %d exported log records, want 1", len(records))
	}
	attrs := map[string]attribute.Value{}
	records[0].WalkAttributes(func(kv attribute.KeyValue) bool {
		attrs[string(kv.Key)] = kv.Value
		return true
	})
	if _, ok := attrs["prompt"]; ok {
		t.Errorf("exported log record carries prompt: %v", attrs)
	}
	if v, ok := attrs["app"]; !ok || v.AsString() != "kin" {
		t.Errorf("exported app = %v, want %q", attrs["app"], "kin")
	}
	for key := range attrs {
		if !telemetry.Allowed(telemetry.SignalLogs, key) {
			t.Errorf("exported log record carries disallowed attribute %q", key)
		}
	}
}

func TestNoTenantInLogCallSites(t *testing.T) {
	forbidden := map[string]bool{"tenant": true, "user": true, "sub": true, "thread": true}
	logMethods := map[string]bool{
		"Debug": true, "Info": true, "Warn": true, "Error": true,
		"DebugContext": true, "InfoContext": true, "WarnContext": true, "ErrorContext": true,
		"Log": true, "LogAttrs": true, "With": true,
	}
	attrFuncs := map[string]bool{
		"String": true, "Any": true, "Int": true, "Int64": true, "Uint64": true,
		"Bool": true, "Float64": true, "Duration": true, "Time": true, "Group": true,
	}
	root := filepath.Join("..", "..")
	var violations []string
	for _, dir := range []string{"internal", "cmd"} {
		base := filepath.Join(root, dir)
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if ident, ok := sel.X.(*ast.Ident); ok && ident.Name == "slog" && attrFuncs[sel.Sel.Name] {
					for _, arg := range call.Args {
						lit, ok := arg.(*ast.BasicLit)
						if !ok || lit.Kind != token.STRING {
							continue
						}
						if v, err := strconv.Unquote(lit.Value); err == nil && forbidden[v] {
							violations = append(violations, fset.Position(call.Pos()).String()+": "+v)
							break
						}
					}
				}
				if logMethods[sel.Sel.Name] {
					for _, arg := range call.Args {
						lit, ok := arg.(*ast.BasicLit)
						if !ok || lit.Kind != token.STRING {
							continue
						}
						if v, err := strconv.Unquote(lit.Value); err == nil && forbidden[v] {
							violations = append(violations, fset.Position(call.Pos()).String()+": "+v)
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", base, err)
		}
	}
	for _, v := range violations {
		t.Errorf("forbidden log key at %s", v)
	}
}
