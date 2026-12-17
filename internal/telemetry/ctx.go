package telemetry

import "context"

// correlationKey is the context key for the correlation id. It is an unexported
// struct type so no other package's key can collide with it.
type correlationKey struct{}

// WithCorrelation returns a context carrying id as the runtime's correlation id:
// the run's mjti on a Kin thread and the run id otherwise.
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
