package appclient_test

import (
	"context"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/laenenai/agent-runtime/internal/appclient"
	"github.com/laenenai/agent-runtime/internal/appfake"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

func TestAppCallSpan(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	restore := telemetry.InstallTestExporter(exp)
	t.Cleanup(restore)

	app := appfake.Start(t, appfake.Options{
		Iss:          "https://app.example",
		DeploymentID: "agent-runtime:test",
	})
	client, err := appclient.New(app.Endpoint(), nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	traceID, err := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	if err != nil {
		t.Fatalf("parse trace id: %v", err)
	}
	spanID, err := trace.SpanIDFromHex("00f067aa0ba902b7")
	if err != nil {
		t.Fatalf("parse span id: %v", err)
	}
	state, err := trace.ParseTraceState("vendor=opaque")
	if err != nil {
		t.Fatalf("parse tracestate: %v", err)
	}
	remote := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceState: state,
		TraceFlags: trace.FlagsSampled,
		Remote:     true,
	})
	ctx := trace.ContextWithRemoteSpanContext(context.Background(), remote)
	ctx, caller := otel.Tracer("test").Start(ctx, "caller")
	defer caller.End()

	// The fake refuses the unauthenticated call, but the request and its span
	// have already been made; this test is about what App receives.
	_, _ = client.GetThreadSettings(ctx, "call-token", testThread)

	spans := exp.GetSpans()
	var appSpan *tracetest.SpanStub
	for i := range spans {
		if spans[i].Name == "app.call" {
			appSpan = &spans[i]
			break
		}
	}
	if appSpan == nil {
		t.Fatalf("no app.call span among %d exported spans", len(spans))
	}
	if appSpan.SpanKind != trace.SpanKindClient {
		t.Errorf("app.call span kind = %v, want client", appSpan.SpanKind)
	}
	if want := caller.SpanContext().TraceID(); appSpan.SpanContext.TraceID() != want {
		t.Errorf("app.call trace id = %s, want %s", appSpan.SpanContext.TraceID(), want)
	}

	calls := app.Calls()
	if len(calls) == 0 {
		t.Fatal("the fake App received no call")
	}
	last := calls[len(calls)-1]
	if last.Traceparent == "" {
		t.Error("the fake App received no traceparent")
	}
	if want := caller.SpanContext().TraceID().String(); !strings.Contains(last.Traceparent, want) {
		t.Errorf("traceparent = %q, want trace id %s", last.Traceparent, want)
	}
	if last.Tracestate != "" {
		t.Errorf("tracestate = %q, want none across the App boundary", last.Tracestate)
	}
}
