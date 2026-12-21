package telemetry

import (
	"context"
	"net/http"
	"sync/atomic"

	"go.opentelemetry.io/otel/trace"
)

// The Restate SDK logs its own lines ("Handling invocation", "Invocation
// completed successfully", a handler's failure) with the invocation's base
// context: the HTTP request context plus whatever traceparent Restate sent. Our
// run span and correlation id live in a context the handler derives with
// restate.WrapContext, which the SDK never sees, so those lines would reach the
// sinks with no correlation_id and no span of ours.
//
// A log scope bridges that gap. LogScopeHandler puts an empty, mutable scope in
// every request's context before the SDK derives its invocation context from
// it; the handler fills the scope with BindLogScope once its span and
// correlation id exist; and the log handler falls back to the scope for any
// record whose context carries no correlation id of its own. One Restate
// invocation attempt is one HTTP request, so a scope never spans two
// invocations. A line the SDK logs before the handler binds the scope (the
// "Handling invocation" line) can only carry Restate's own span, if any.

// logScopeKey is the context key for the request's *logScope.
type logScopeKey struct{}

// logScope holds the ids a handler bound for its request.
type logScope struct {
	ids atomic.Pointer[scopeIDs]
}

type scopeIDs struct {
	span        trace.SpanContext
	correlation string
	runID       bool
}

// LogScopeHandler gives every request handled by next its own log scope. Wrap
// the Restate SDK's HTTP handler with it so the SDK's own log lines can carry
// the ids its handlers bind.
func LogScopeHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), logScopeKey{}, &logScope{})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// BindLogScope records ctx's span context and correlation id in the request's
// log scope, so a record logged later on the request's base context carries
// them. It is a no-op when ctx has no scope (a request not served through
// LogScopeHandler) or nothing to bind.
func BindLogScope(ctx context.Context) {
	scope, _ := ctx.Value(logScopeKey{}).(*logScope)
	if scope == nil {
		return
	}
	ids := &scopeIDs{span: trace.SpanContextFromContext(ctx), correlation: CorrelationFrom(ctx), runID: correlationIsRunID(ctx)}
	if !ids.span.IsValid() && ids.correlation == "" {
		return
	}
	scope.ids.Store(ids)
}

// withLogScope returns ctx with the bound scope's span and correlation id when
// ctx carries no correlation id of its own. A context that has one was derived
// by our own code, and its span is the more precise one.
func withLogScope(ctx context.Context) context.Context {
	if ctx == nil || CorrelationFrom(ctx) != "" {
		return ctx
	}
	scope, _ := ctx.Value(logScopeKey{}).(*logScope)
	if scope == nil {
		return ctx
	}
	ids := scope.ids.Load()
	if ids == nil {
		return ctx
	}
	if ids.span.IsValid() {
		ctx = trace.ContextWithSpanContext(ctx, ids.span)
	}
	switch {
	case ids.correlation != "" && ids.runID:
		ctx = WithRunIDCorrelation(ctx, ids.correlation)
	case ids.correlation != "":
		ctx = WithCorrelation(ctx, ids.correlation)
	}
	return ctx
}
