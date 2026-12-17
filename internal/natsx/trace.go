package natsx

import (
	"context"

	"github.com/nats-io/nats.go"
	"go.opentelemetry.io/otel/propagation"
)

// headerCarrier adapts a NATS header to OpenTelemetry's text-map carrier.
type headerCarrier nats.Header

// Get returns the first value for key.
func (c headerCarrier) Get(key string) string { return nats.Header(c).Get(key) }

// Set stores value under key.
func (c headerCarrier) Set(key, value string) { nats.Header(c).Set(key, value) }

// Keys returns every header key.
func (c headerCarrier) Keys() []string {
	h := nats.Header(c)
	keys := make([]string, 0, len(h))
	for key := range h {
		keys = append(keys, key)
	}
	return keys
}

// InjectTrace writes the W3C trace context in ctx into h as a traceparent
// header. When ctx has no span the header is left untouched.
func InjectTrace(ctx context.Context, h nats.Header) {
	if h == nil {
		return
	}
	propagation.TraceContext{}.Inject(ctx, headerCarrier(h))
}

// ExtractTrace returns ctx carrying the W3C trace context found in h. Empty or
// malformed headers leave ctx unchanged.
func ExtractTrace(ctx context.Context, h nats.Header) context.Context {
	if h == nil {
		return ctx
	}
	return propagation.TraceContext{}.Extract(ctx, headerCarrier(h))
}
