package restatex

import (
	"context"
	"log/slog"
)

// InvocationIDLogKey is the attribute the Restate SDK adds to every log line
// of an invocation, its own and the handler's (ctx.Log()).
const InvocationIDLogKey = "invocationID"

// InvocationIDAtDebug wraps the slog handler a Restate SDK endpoint logs
// through so that the invocation id appears on DEBUG lines only (R3 Tasks
// 16c and 16h). An invocation id is enough to cancel that invocation through
// the ingress (signal index 1), so INFO and WARN lines, which reach shared
// log storage, never carry it; a DEBUG line keeps it for local diagnosis.
// cmd/runtime and internal/testenv both serve their endpoint through it.
func InvocationIDAtDebug(h slog.Handler) slog.Handler { return invocationIDAtDebug{inner: h} }

type invocationIDAtDebug struct {
	inner slog.Handler
	ids   []slog.Attr
}

func (h invocationIDAtDebug) Enabled(ctx context.Context, l slog.Level) bool {
	return h.inner.Enabled(ctx, l)
}

func (h invocationIDAtDebug) Handle(ctx context.Context, r slog.Record) error {
	keep := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		if a.Key != InvocationIDLogKey || r.Level <= slog.LevelDebug {
			keep.AddAttrs(a)
		}
		return true
	})
	if r.Level <= slog.LevelDebug {
		keep.AddAttrs(h.ids...)
	}
	return h.inner.Handle(ctx, keep)
}

func (h invocationIDAtDebug) WithAttrs(attrs []slog.Attr) slog.Handler {
	var keep, ids []slog.Attr
	for _, a := range attrs {
		if a.Key == InvocationIDLogKey {
			ids = append(ids, a)
			continue
		}
		keep = append(keep, a)
	}
	return invocationIDAtDebug{inner: h.inner.WithAttrs(keep), ids: append(append([]slog.Attr{}, h.ids...), ids...)}
}

func (h invocationIDAtDebug) WithGroup(name string) slog.Handler {
	return invocationIDAtDebug{inner: h.inner.WithGroup(name), ids: h.ids}
}
