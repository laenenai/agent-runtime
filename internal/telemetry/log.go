package telemetry

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"

	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

const (
	envLogsExporter  = "OTEL_LOGS_EXPORTER"
	logsExporterOTLP = "otlp"
)

// logSink is one destination for a log record. traceAttrs is set for the stdout
// JSON sink, where trace_id and span_id are top-level fields; the OTLP sink
// carries them as intrinsic LogRecord fields from the context instead.
type logSink struct {
	next       slog.Handler
	traceAttrs bool
}

// logHandler filters every record through the log allow-list, adds the
// correlation id (and, for stdout, the trace and span ids), then fans the record
// out to each sink. The allow-list is applied once, so a drop is counted once
// even when both sinks are active.
//
// The run id and the at_ thread key (idLogKeys) leave only on DEBUG lines (R3
// Task 16h): attributes bound with With stay on the handler and are filtered
// with the record at its level, including attributes nested in a bound group.
type logHandler struct {
	sinks    []logSink
	bindings []logBinding
}

// logBinding is one WithAttrs (group == "") or WithGroup call. Keeping the
// calls in order lets Handle apply filtered bound attributes without moving
// attributes bound before a WithGroup into that group.
type logBinding struct {
	attrs []slog.Attr
	group string
}

// idLogKeys are the allowed log keys that carry a run id or an at_ thread
// key. They appear on DEBUG lines only; INFO and above, which reach shared log
// storage, correlate through trace_id and correlation_id instead (the run
// span carries the run id and thread).
var idLogKeys = map[string]bool{"run": true, "at": true, AttrRunID: true, AttrThread: true}

// NewLogHandler wraps next so the log record carries trace_id, span_id and
// correlation_id when they are present in the context, and so every attribute
// outside the log allow-list is dropped before it reaches next.
func NewLogHandler(next slog.Handler) slog.Handler {
	return &logHandler{sinks: []logSink{{next: next, traceAttrs: true}}}
}

// InstallLogger sets slog.Default to JSON on stdout wrapped by NewLogHandler.
// When OTEL_LOGS_EXPORTER=otlp it also fans records out to the otelslog bridge,
// filtered by the same allow-list. The OTLP exporter and provider are configured
// by Setup.
func InstallLogger(service string) {
	sinks := []logSink{{next: slog.NewJSONHandler(os.Stdout, nil), traceAttrs: true}}
	if strings.EqualFold(strings.TrimSpace(os.Getenv(envLogsExporter)), logsExporterOTLP) {
		sinks = append(sinks, logSink{next: otelslog.NewHandler(service)})
	}
	slog.SetDefault(slog.New(&logHandler{sinks: sinks}))
}

// Enabled reports whether any sink accepts level.
func (h *logHandler) Enabled(ctx context.Context, level slog.Level) bool {
	for _, s := range h.sinks {
		if s.next.Enabled(ctx, level) {
			return true
		}
	}
	return false
}

// Handle filters the record once and passes a copy with context ids to each
// sink. A record whose context has no correlation id of its own (the Restate
// SDK's lines) takes the ids bound to its request's log scope, see
// BindLogScope. The OTLP sink reads trace_id and span_id from the context it is
// handed, so the enriched context is what every sink receives.
func (h *logHandler) Handle(ctx context.Context, r slog.Record) error {
	ctx = withLogScope(ctx)
	r = filterLogRecord(ctx, r)
	bound := make([][]slog.Attr, len(h.bindings))
	for i, b := range h.bindings {
		if b.group != "" {
			continue
		}
		bound[i] = make([]slog.Attr, 0, len(b.attrs))
		for _, a := range b.attrs {
			fa, _, _ := filterLogAttr(a, r.Level)
			if fa.Key != "" || fa.Value.Kind() == slog.KindGroup {
				bound[i] = append(bound[i], fa)
			}
		}
	}
	var errs []error
	for _, s := range h.sinks {
		next := s.next
		for i, b := range h.bindings {
			if b.group != "" {
				next = next.WithGroup(b.group)
			} else {
				next = next.WithAttrs(bound[i])
			}
		}
		rec := r.Clone()
		addLogContextAttrs(ctx, &rec, s.traceAttrs)
		if err := next.Handle(ctx, rec); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// WithAttrs applies the allow-list once, then keeps attrs on the handler so
// Handle can filter their level-dependent members at each record's level.
func (h *logHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	kept := make([]slog.Attr, 0, len(attrs))
	var dropped int64
	for _, a := range attrs {
		fa, n, _ := filterLogAttr(a, slog.LevelDebug)
		dropped += n
		kept = append(kept, fa)
	}
	if dropped > 0 {
		addLogRedacted(context.Background(), dropped)
	}
	bindings := append([]logBinding{}, h.bindings...)
	bindings = append(bindings, logBinding{attrs: kept})
	return &logHandler{sinks: h.sinks, bindings: bindings}
}

// WithGroup records name so Handle can preserve its position relative to bound
// attributes when it filters each record.
func (h *logHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	bindings := append([]logBinding{}, h.bindings...)
	bindings = append(bindings, logBinding{group: name})
	return &logHandler{sinks: h.sinks, bindings: bindings}
}

// addLogContextAttrs adds the ids from ctx to r. The stdout sink gets trace_id
// and span_id as attrs; the OTLP sink gets them as intrinsic fields from ctx
// through the sdk/log provider, so only correlation_id is added there.
func addLogContextAttrs(ctx context.Context, r *slog.Record, withTrace bool) {
	if ctx == nil {
		return
	}
	if withTrace {
		if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
			r.AddAttrs(
				slog.String("trace_id", sc.TraceID().String()),
				slog.String("span_id", sc.SpanID().String()),
			)
		}
	}
	// A legacy run's correlation id is its run id: DEBUG lines only.
	if id := CorrelationFrom(ctx); id != "" && (r.Level <= slog.LevelDebug || !correlationIsRunID(ctx)) {
		r.AddAttrs(slog.String(AttrCorrelationID, id))
	}
}

// filterLogRecord drops every attribute outside the log allow-list from r and
// counts the drops under signal="logs".
func filterLogRecord(ctx context.Context, r slog.Record) slog.Record {
	msg := r.Message
	if r.Level > slog.LevelDebug {
		msg = RedactRestateIDs(msg)
	}
	kept := make([]slog.Attr, 0, r.NumAttrs())
	var dropped int64
	changed := false
	r.Attrs(func(a slog.Attr) bool {
		fa, n, attrChanged := filterLogAttr(a, r.Level)
		dropped += n
		changed = changed || attrChanged
		if fa.Key != "" || fa.Value.Kind() == slog.KindGroup {
			kept = append(kept, fa)
		} else if a.Key != "" {
			changed = true
		}
		return true
	})
	if dropped > 0 {
		addLogRedacted(ctx, dropped)
	}
	if dropped == 0 && !changed && msg == r.Message {
		return r
	}
	out := slog.NewRecord(r.Time, r.Level, msg, r.PC)
	out.AddAttrs(kept...)
	return out
}

// filterLogAttr filters one attribute, recursing into groups. It returns the
// kept attribute, how many attributes were dropped, and whether it changed. An
// id attribute (idLogKeys) above DEBUG is dropped without counting as a
// redaction: it is allowed, only not at that level.
func filterLogAttr(a slog.Attr, level slog.Level) (slog.Attr, int64, bool) {
	if a.Value.Kind() == slog.KindGroup {
		members := a.Value.Group()
		if !Allowed(SignalLogs, a.Key) {
			if len(members) == 0 {
				return slog.Attr{}, 1, true
			}
			return slog.Attr{}, int64(len(members)), true
		}
		kept := make([]slog.Attr, 0, len(members))
		var dropped int64
		changed := false
		for _, m := range members {
			fm, n, memberChanged := filterLogAttr(m, level)
			dropped += n
			changed = changed || memberChanged
			if fm.Key != "" || fm.Value.Kind() == slog.KindGroup {
				kept = append(kept, fm)
			}
		}
		if !changed {
			return a, 0, false
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(kept...)}, dropped, true
	}
	if a.Key == "" {
		return slog.Attr{}, 0, false
	}
	if !Allowed(SignalLogs, a.Key) {
		return slog.Attr{}, 1, true
	}
	if idLogKeys[a.Key] && level > slog.LevelDebug {
		return slog.Attr{}, 0, true
	}
	if level > slog.LevelDebug && a.Value.Kind() == slog.KindString {
		if red := RedactRestateIDs(a.Value.String()); red != a.Value.String() {
			a.Value = slog.StringValue(red)
			return a, 0, true
		}
	}
	return a, 0, false
}

var logRedacted struct {
	once    sync.Once
	counter metric.Int64Counter
}

// addLogRedacted increments agentruntime.telemetry.redacted{signal="logs"} by n.
func addLogRedacted(ctx context.Context, n int64) {
	if n <= 0 {
		return
	}
	logRedacted.once.Do(func() {
		c, err := otel.Meter("agent-runtime/telemetry").Int64Counter(
			"agentruntime.telemetry.redacted",
			metric.WithDescription("Telemetry attributes dropped by the allow-list."),
		)
		if err == nil {
			logRedacted.counter = c
		}
	})
	if logRedacted.counter == nil {
		return
	}
	logRedacted.counter.Add(ctx, n, metric.WithAttributes(attribute.String("signal", SignalLogs.String())))
}

// restateIDPattern matches a Restate invocation id ("inv_" and its base62
// body) and an awakeable or signal id ("sign_1" and its base64url body),
// which embeds the invocation id.
var restateIDPattern = regexp.MustCompile(`\b(inv_[0-9A-Za-z]+|sign_1[0-9A-Za-z_-]+)`)

// RedactRestateIDs replaces every Restate invocation or awakeable id in s
// with a fixed placeholder (R3 Task 16h). An invocation id is enough to
// cancel that invocation through the ingress, so free text above DEBUG (the
// Restate SDK's wasm core writes its tracing span fields, the invocation id
// among them, into the message) never carries one.
func RedactRestateIDs(s string) string {
	if !strings.Contains(s, "inv_") && !strings.Contains(s, "sign_1") {
		return s
	}
	return restateIDPattern.ReplaceAllStringFunc(s, func(m string) string {
		if strings.HasPrefix(m, "inv_") {
			return "inv_<redacted>"
		}
		return "sign_<redacted>"
	})
}
