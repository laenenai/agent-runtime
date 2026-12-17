package natsx_test

import (
	"context"
	"strings"
	"testing"

	"github.com/nats-io/nats.go"
	"go.opentelemetry.io/otel/trace"

	"github.com/laenenai/agent-runtime/internal/natsx"
)

// TestInjectExtractTrace proves a sampled span's trace context round-trips
// through a NATS header, and that extracting from empty headers returns the
// input context unchanged.
func TestInjectExtractTrace(t *testing.T) {
	t.Parallel()

	traceID, err := trace.TraceIDFromHex(strings.Repeat("a", 32))
	if err != nil {
		t.Fatalf("TraceIDFromHex: %v", err)
	}
	spanID, err := trace.SpanIDFromHex(strings.Repeat("b", 16))
	if err != nil {
		t.Fatalf("SpanIDFromHex: %v", err)
	}
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
	})
	ctx := trace.ContextWithSpanContext(context.Background(), sc)

	h := nats.Header{}
	natsx.InjectTrace(ctx, h)
	want := "00-" + traceID.String() + "-" + spanID.String() + "-01"
	if got := h.Get("traceparent"); got != want {
		t.Fatalf("traceparent = %q, want %q", got, want)
	}

	got := trace.SpanContextFromContext(natsx.ExtractTrace(context.Background(), h))
	if !got.IsValid() {
		t.Fatal("extracted span context is invalid")
	}
	if got.TraceID() != traceID || got.SpanID() != spanID || !got.IsSampled() {
		t.Errorf("extracted span context = %v, want trace %s span %s sampled", got, traceID, spanID)
	}

	base := context.WithValue(context.Background(), ctxKey{}, "keep")
	if unchanged := natsx.ExtractTrace(base, nats.Header{}); unchanged != base {
		t.Error("ExtractTrace on empty headers did not return the input context unchanged")
	}
}

type ctxKey struct{}
