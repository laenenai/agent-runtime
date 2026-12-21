package telemetry

import "context"

// correlationKey is the context key for the correlation id. It is an unexported
// struct type so no other package's key can collide with it.
type correlationKey struct{}

// WithCorrelation returns a context carrying id as the runtime's correlation id:
// the run's mjti on a App thread and the run id otherwise.
func WithCorrelation(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, correlationKey{}, id)
}

// CorrelationFrom returns the correlation id stored in ctx, or "" if there is
// none.
func CorrelationFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(correlationKey{}).(string)
	return id
}

// runIDCorrelationKey marks a correlation id that is a run id.
type runIDCorrelationKey struct{}

// WithRunIDCorrelation is WithCorrelation for a legacy run, whose
// correlation id is its run id. The log handler then writes it on DEBUG lines
// only, like every other run id (R3 Task 16h); spans and events still carry
// it. An App run's correlation id is its mjti and goes through
// WithCorrelation.
func WithRunIDCorrelation(ctx context.Context, runID string) context.Context {
	return context.WithValue(WithCorrelation(ctx, runID), runIDCorrelationKey{}, true)
}

// correlationIsRunID reports whether ctx's correlation id is a run id.
func correlationIsRunID(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(runIDCorrelationKey{}).(bool)
	return v
}
