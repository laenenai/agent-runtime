package telemetry_test

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/laenenai/agent-runtime/internal/telemetry"
)

func TestAllowListDropsForbidden(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	prev := otel.GetMeterProvider()
	otel.SetMeterProvider(mp)
	t.Cleanup(func() { otel.SetMeterProvider(prev) })

	exp := tracetest.NewInMemoryExporter()
	filtered := telemetry.NewFilteringExporter(exp)

	stub := tracetest.SpanStub{
		Name: "op",
		Attributes: []attribute.KeyValue{
			attribute.String("url.full", "https://example.invalid/secret?sig=1"),
			attribute.String("http.request.header.authorization", "Basic c2VjcmV0"),
			attribute.String("exception.message", "secret detail"),
			attribute.String("messaging.destination.name", "run.t1.events"),
			attribute.String(telemetry.AttrRunID, "run-1"),
			attribute.Int("http.response.status_code", 500),
		},
		Events: []sdktrace.Event{
			{Name: "prompt", Attributes: []attribute.KeyValue{attribute.String("prompt", "secret")}},
			{Name: "exception", Attributes: []attribute.KeyValue{
				attribute.String("exception.type", "boom"),
				attribute.String("exception.message", "secret detail"),
				attribute.String("exception.stacktrace", "at secret"),
			}},
		},
		Status: sdktrace.Status{Code: codes.Error, Description: "secret detail"},
	}
	if err := filtered.ExportSpans(context.Background(), []sdktrace.ReadOnlySpan{stub.Snapshot()}); err != nil {
		t.Fatalf("export: %v", err)
	}

	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1", len(spans))
	}
	got := spans[0]

	attrs := map[string]attribute.Value{}
	for _, kv := range got.Attributes {
		attrs[string(kv.Key)] = kv.Value
	}
	if len(attrs) != 2 {
		t.Fatalf("got attributes %v, want only %s and http.response.status_code", attrs, telemetry.AttrRunID)
	}
	if _, ok := attrs[telemetry.AttrRunID]; !ok {
		t.Errorf("missing %s", telemetry.AttrRunID)
	}
	if v, ok := attrs["http.response.status_code"]; !ok || v.AsInt64() != 500 {
		t.Errorf("missing http.response.status_code: %v", attrs)
	}

	if len(got.Events) != 1 || got.Events[0].Name != "exception" {
		t.Fatalf("got events %v, want only the exception event", got.Events)
	}
	evAttrs := map[string]attribute.Value{}
	for _, kv := range got.Events[0].Attributes {
		evAttrs[string(kv.Key)] = kv.Value
	}
	if len(evAttrs) != 1 {
		t.Fatalf("got event attributes %v, want only exception.type", evAttrs)
	}
	if _, ok := evAttrs["exception.type"]; !ok {
		t.Errorf("missing exception.type: %v", evAttrs)
	}

	if got.Status.Code != codes.Error || got.Status.Description != "error" {
		t.Errorf("got status %+v, want error with fixed description", got.Status)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("collect: %v", err)
	}
	if n := redactedCount(t, rm, "spans"); n != 4 {
		t.Errorf("redacted{signal=spans} = %d, want 4", n)
	}
}

func redactedCount(t *testing.T, rm metricdata.ResourceMetrics, signal string) int64 {
	t.Helper()
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "agentruntime.telemetry.redacted" {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("metric %s has type %T", m.Name, m.Data)
			}
			var total int64
			for _, dp := range sum.DataPoints {
				if v, ok := dp.Attributes.Value(attribute.Key("signal")); ok && v.AsString() == signal {
					total += dp.Value
				}
			}
			return total
		}
	}
	return 0
}

func TestRawIdKeysDropped(t *testing.T) {
	keys := []string{"tenant", "agentruntime.tenant", "user", "sub", "owner", "thread_id"}
	signals := []telemetry.Signal{telemetry.SignalSpans, telemetry.SignalLogs, telemetry.SignalMetrics}
	for _, sig := range signals {
		for _, key := range keys {
			if telemetry.Allowed(sig, key) {
				t.Errorf("Allowed(%v, %q) = true, want false", sig, key)
			}
		}
	}
}
