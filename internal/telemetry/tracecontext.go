package telemetry

import (
	"context"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
)

// TraceparentKey is the only key a TraceContext carries.
const TraceparentKey = "traceparent"

// TraceContext returns the W3C trace context of ctx's span as a map holding
// traceparent and nothing else, for a payload that crosses one of our own
// Restate hops. It is injected with the global propagator; tracestate, baggage
// and anything else the propagator writes are left behind. It returns nil when
// ctx has no valid span.
//
// Call it only outside a Restate handler, or inside restate.Run: a span id is
// random, and a handler that injects its own span into a journaled call's
// payload would send a different payload on replay.
func TraceContext(ctx context.Context) map[string]string {
	carrier := propagation.MapCarrier{}
	otel.GetTextMapPropagator().Inject(ctx, carrier)
	return SanitizeTraceContext(carrier)
}

// SanitizeTraceContext returns a copy of m holding only a well-formed
// traceparent, or nil when there is none. A handler that forwards the context
// it received to the next hop passes it through this, so a replay forwards
// exactly what the journal holds and a malformed value goes no further.
func SanitizeTraceContext(m map[string]string) map[string]string {
	tp, ok := m[TraceparentKey]
	if !ok || !ValidTraceparent(tp) {
		return nil
	}
	return map[string]string{TraceparentKey: tp}
}

// WithTraceContext returns ctx with the remote span named by m as the parent of
// the next span started from it. Our Restate hops are internal and trusted, so
// the caller's span becomes the parent rather than a link (the untrusted
// inbound boundary at the gateway stays a link). A missing or malformed
// traceparent leaves ctx unchanged; tracestate is never read.
func WithTraceContext(ctx context.Context, m map[string]string) context.Context {
	clean := SanitizeTraceContext(m)
	if clean == nil {
		return ctx
	}
	return propagation.TraceContext{}.Extract(ctx, propagation.MapCarrier(clean))
}

// ValidTraceparent accepts exactly W3C traceparent version 00: 55 lowercase
// hex characters, non-zero trace and parent ids.
func ValidTraceparent(v string) bool {
	if len(v) != 55 || v[2] != '-' || v[35] != '-' || v[52] != '-' {
		return false
	}
	if v[:2] != "00" {
		return false
	}
	traceID, parentID, flags := v[3:35], v[36:52], v[53:55]
	if !isLowerHex(traceID) || !isLowerHex(parentID) || !isLowerHex(flags) {
		return false
	}
	return strings.Trim(traceID, "0") != "" && strings.Trim(parentID, "0") != ""
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
