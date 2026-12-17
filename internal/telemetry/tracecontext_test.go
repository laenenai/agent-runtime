package telemetry_test

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/laenenai/agent-runtime/internal/telemetry"
)

const (
	tcTraceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	tcTracestate  = "vendor=secret,other=value"
)

// remoteCtx returns a context whose span carries a tracestate, the way an
// extracted inbound context would.
func remoteCtx(t *testing.T) context.Context {
	t.Helper()
	ctx := propagation.TraceContext{}.Extract(context.Background(), propagation.MapCarrier{
		"traceparent": tcTraceparent,
		"tracestate":  tcTracestate,
	})
	if trace.SpanContextFromContext(ctx).TraceState().Len() == 0 {
		t.Fatal("test setup: the context carries no tracestate")
	}
	return ctx
}

// TestTraceContextNeverCarriesTracestate checks that the payload field holds
// traceparent only, even when the span has a tracestate and the global
// propagator writes it (and baggage).
func TestTraceContextNeverCarriesTracestate(t *testing.T) {
	prev := otel.GetTextMapPropagator()
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	t.Cleanup(func() { otel.SetTextMapPropagator(prev) })

	got := telemetry.TraceContext(remoteCtx(t))
	if len(got) != 1 || got["traceparent"] != tcTraceparent {
		t.Fatalf("TraceContext = %v, want only traceparent %q", got, tcTraceparent)
	}
	if _, ok := got["tracestate"]; ok {
		t.Fatal("TraceContext carries tracestate")
	}

	// A received map with a tracestate is stripped, and extraction never
	// restores one.
	in := map[string]string{"traceparent": tcTraceparent, "tracestate": tcTracestate, "baggage": "k=v"}
	clean := telemetry.SanitizeTraceContext(in)
	if len(clean) != 1 || clean["traceparent"] != tcTraceparent {
		t.Fatalf("SanitizeTraceContext = %v, want only traceparent", clean)
	}
	sc := trace.SpanContextFromContext(telemetry.WithTraceContext(context.Background(), in))
	if !sc.IsValid() || sc.TraceID().String() != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("WithTraceContext span = %v, want the carried trace", sc)
	}
	if sc.TraceState().Len() != 0 {
		t.Errorf("extracted tracestate = %q, want none", sc.TraceState().String())
	}
}

// TestTraceContextIgnoresMalformed checks that a malformed traceparent is
// dropped rather than forwarded or extracted.
func TestTraceContextIgnoresMalformed(t *testing.T) {
	for _, tp := range []string{
		"",
		"garbage",
		"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",  // unknown version
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",  // zero trace id
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",  // zero parent id
		"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",  // upper case
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01x", // too long
	} {
		in := map[string]string{"traceparent": tp}
		if got := telemetry.SanitizeTraceContext(in); got != nil {
			t.Errorf("SanitizeTraceContext(%q) = %v, want nil", tp, got)
		}
		parent := context.Background()
		if got := telemetry.WithTraceContext(parent, in); got != parent {
			t.Errorf("WithTraceContext(%q) changed the context", tp)
		}
	}
	if got := telemetry.TraceContext(context.Background()); got != nil {
		t.Errorf("TraceContext without a span = %v, want nil", got)
	}
}
