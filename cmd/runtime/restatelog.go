package main

import (
	"context"
	"log/slog"
)

// invocationIDKey is the attribute the Restate SDK adds to every log line of
// an invocation, its own and the handler's (ctx.Log()).
const invocationIDKey = "invocationID"

// invocationIDAtDebug keeps the invocation id out of every log line above
// debug (R3 Task 16c). An invocation id is enough to cancel that invocation
// through the ingress (signal index 1), so INFO and WARN logs, which reach
// central log storage, must not carry it; a DEBUG line keeps it for local
// diagnosis.
type invocationIDAtDebug struct {
	inner slog.Handler
	ids   []slog.Attr
}

func withoutInvocationIDs(h slog.Handler) slog.Handler { return invocationIDAtDebug{inner: h} }

func (h invocationIDAtDebug) Enabled(ctx context.Context, l slog.Level) bool {
	return h.inner.Enabled(ctx, l)
}

func (h invocationIDAtDebug) Handle(ctx context.Context, r slog.Record) error {
	keep := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		if a.Key != invocationIDKey || r.Level <= slog.LevelDebug {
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
		if a.Key == invocationIDKey {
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
