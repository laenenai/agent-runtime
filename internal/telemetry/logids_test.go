package telemetry_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	otelattribute "go.opentelemetry.io/otel/attribute"
	sdklogn "go.opentelemetry.io/otel/sdk/log"

	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// TestNoRunOrThreadIDsAboveDebug (R3 Task 16h, Kin): the run id and the
// at_ thread key ("run", "at", agentruntime.run_id, agentruntime.thread)
// leave the process on DEBUG lines only, whether attached on the record,
// bound with With (as runLog's callers and the Restate SDK do) or nested in
// a group. Every other allowed attribute is unchanged. Approval, session and
// tenant ids are not on the log allow-list at all.
func TestNoRunOrThreadIDsAboveDebug(t *testing.T) {
	var buf bytes.Buffer
	base := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	log := slog.New(telemetry.NewLogHandler(base)).With("run", "run-SECRET1", "at", "at_SECRET2", "app", "kin")

	log.Info("run finished", telemetry.AttrRunID, "run-SECRET3", telemetry.AttrThread, "at_SECRET4", "outcome", "x", telemetry.AttrOutcome, "success")
	log.Warn("run attempt failed", slog.Group("g", slog.String("run", "run-SECRET5")))
	log.Error("x", "run", "run-SECRET6")
	above := buf.String()
	if strings.Contains(above, "SECRET") {
		t.Fatalf("a line above DEBUG carries a run or thread id: %s", above)
	}
	if !strings.Contains(above, `"app":"kin"`) || !strings.Contains(above, `"`+telemetry.AttrOutcome+`":"success"`) {
		t.Fatalf("the other allowed attributes were dropped: %s", above)
	}
	buf.Reset()
	log.Debug("run step", "run", "run-SECRET7")
	debug := buf.String()
	for _, want := range []string{"run-SECRET1", "at_SECRET2", "run-SECRET7"} {
		if !strings.Contains(debug, want) {
			t.Errorf("the DEBUG line lost %s: %s", want, debug)
		}
	}
	for _, key := range []string{"approval", "approval_id", "session", "tenant", "tenant_key", "thread"} {
		if telemetry.Allowed(telemetry.SignalLogs, key) {
			t.Errorf("%q is on the log allow-list", key)
		}
	}
}

// TestBoundGroupRunAndThreadIDsOnlyAtDebug verifies that With cannot install a
// group on a sink before the record's level has filtered its run and thread ids.
func TestBoundGroupRunAndThreadIDsOnlyAtDebug(t *testing.T) {
	logLines := func(log *slog.Logger, runID, atID string) {
		log = log.With(slog.Group("app", "run", runID, "at", atID, "reason", "bound-reason"))
		log.Info("bound group info")
		log.Warn("bound group warn")
		log.Error("bound group error")
	}

	t.Run("stdout", func(t *testing.T) {
		var buf bytes.Buffer
		base := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
		log := slog.New(telemetry.NewLogHandler(base))
		logLines(log, "run-BOUNDSECRET1", "at_BOUNDSECRET2")

		above := buf.String()
		if strings.Contains(above, "BOUNDSECRET") {
			t.Fatalf("a bound group above DEBUG carries a run or thread id: %s", above)
		}
		if got := strings.Count(above, `"reason":"bound-reason"`); got != 3 {
			t.Errorf("bound reason appears on %d lines, want 3: %s", got, above)
		}

		buf.Reset()
		log.With(slog.Group("app", "run", "run-ALLOWEDDEBUG1", "at", "at_ALLOWEDDEBUG2", "reason", "bound-reason")).Debug("bound group debug")
		debug := buf.String()
		for _, want := range []string{"run-ALLOWEDDEBUG1", "at_ALLOWEDDEBUG2", `"reason":"bound-reason"`} {
			if !strings.Contains(debug, want) {
				t.Errorf("the DEBUG line lost %s: %s", want, debug)
			}
		}
	})

	t.Run("OTLP", func(t *testing.T) {
		exp := &captureLogExporter{}
		provider := sdklogn.NewLoggerProvider(sdklogn.WithProcessor(sdklogn.NewSimpleProcessor(exp)))
		prevProvider := otel.GetLoggerProvider()
		otel.SetLoggerProvider(provider)
		prevDefault := slog.Default()
		t.Cleanup(func() {
			slog.SetDefault(prevDefault)
			otel.SetLoggerProvider(prevProvider)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = provider.Shutdown(ctx)
		})
		t.Setenv("OTEL_LOGS_EXPORTER", "otlp")
		telemetry.InstallLogger("test")

		logLines(slog.Default(), "run-BOUNDSECRET3", "at_BOUNDSECRET4")
		records := exp.snapshot()
		if len(records) != 3 {
			t.Fatalf("got %d exported log records, want 3", len(records))
		}
		var above strings.Builder
		reasons := 0
		for i := range records {
			records[i].WalkAttributes(func(kv otelattribute.KeyValue) bool {
				above.WriteString(string(kv.Key))
				value := kv.Value.String()
				above.WriteString(value)
				if strings.Contains(value, "bound-reason") {
					reasons++
				}
				return true
			})
		}
		if strings.Contains(above.String(), "BOUNDSECRET") {
			t.Errorf("a bound group above DEBUG carries a run or thread id: %s", above.String())
		}
		if reasons != 3 {
			t.Errorf("bound reason appears in %d records, want 3: %s", reasons, above.String())
		}
	})
}

// TestGroupedRunAndThreadIDsOnlyAtDebug verifies that filtering reaches ids in
// attributes bound after WithGroup and in arbitrarily nested groups, whether
// those groups are bound with With or attached to the record.
func TestGroupedRunAndThreadIDsOnlyAtDebug(t *testing.T) {
	tests := []struct {
		name         string
		above        func(log *slog.Logger, runID, atID string)
		debug        func(log *slog.Logger, runID, atID string)
		aboveReasons int
	}{
		{
			name: "WithGroup",
			above: func(log *slog.Logger, runID, atID string) {
				bound := log.WithGroup("req").With("run", runID, "at", atID, "reason", "r")
				bound.Info("x")
				bound.Warn("x")
				bound.Error("x")
				log = log.WithGroup("req")
				log.Info("x", "run", runID)
				log.Warn("x", "run", runID)
				log.Error("x", "run", runID)
			},
			debug: func(log *slog.Logger, runID, atID string) {
				log.WithGroup("req").With("run", runID, "at", atID, "reason", "r").Debug("x")
				log.WithGroup("req").Debug("x", "run", runID)
			},
			aboveReasons: 3,
		},
		{
			name: "nested groups",
			above: func(log *slog.Logger, runID, atID string) {
				group := func() slog.Attr {
					return slog.Group("outer", slog.Group("inner", "run", runID, "at", atID), "reason", "r")
				}
				bound := log.With(group())
				bound.Info("x")
				bound.Warn("x")
				bound.Error("x")
				log.Info("x", group())
				log.Warn("x", group())
				log.Error("x", group())
			},
			debug: func(log *slog.Logger, runID, atID string) {
				group := func() slog.Attr {
					return slog.Group("outer", slog.Group("inner", "run", runID, "at", atID), "reason", "r")
				}
				log.With(group()).Debug("x")
				log.Debug("x", group())
			},
			aboveReasons: 6,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Run("stdout", func(t *testing.T) {
				var buf bytes.Buffer
				base := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
				log := slog.New(telemetry.NewLogHandler(base))
				runID, atID := "run-GROUPSECRET1", "at_GROUPSECRET2"

				tt.above(log, runID, atID)
				above := buf.String()
				if got := strings.Count(above, "\n"); got != 6 {
					t.Fatalf("got %d lines above DEBUG, want 6: %s", got, above)
				}
				buf.Reset()
				tt.debug(log, runID, atID)
				debug := buf.String()
				if got := strings.Count(debug, "\n"); got != 2 {
					t.Fatalf("got %d DEBUG lines, want 2: %s", got, debug)
				}
				assertGroupedIDsOnlyAtDebug(t, above, debug, runID, atID, tt.aboveReasons)
			})

			t.Run("OTLP", func(t *testing.T) {
				exp := &captureLogExporter{}
				provider := sdklogn.NewLoggerProvider(sdklogn.WithProcessor(sdklogn.NewSimpleProcessor(exp)))
				prevProvider := otel.GetLoggerProvider()
				otel.SetLoggerProvider(provider)
				prevDefault := slog.Default()
				t.Cleanup(func() {
					slog.SetDefault(prevDefault)
					otel.SetLoggerProvider(prevProvider)
					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					_ = provider.Shutdown(ctx)
				})
				t.Setenv("OTEL_LOGS_EXPORTER", "otlp")
				telemetry.InstallLogger("test")
				runID, atID := "run-GROUPSECRET3", "at_GROUPSECRET4"

				tt.above(slog.Default(), runID, atID)
				records := exp.snapshot()
				if len(records) != 6 {
					t.Fatalf("got %d exported records above DEBUG, want 6", len(records))
				}
				var above strings.Builder
				writeOTLPAttrs(&above, records)
				tt.debug(slog.Default(), runID, atID)
				records = exp.snapshot()
				if len(records) != 8 {
					t.Fatalf("got %d exported records after DEBUG, want 8", len(records))
				}
				var debug strings.Builder
				writeOTLPAttrs(&debug, records[6:])
				assertGroupedIDsOnlyAtDebug(t, above.String(), debug.String(), runID, atID, tt.aboveReasons)
			})
		})
	}
}

func writeOTLPAttrs(out *strings.Builder, records []sdklogn.Record) {
	for i := range records {
		records[i].WalkAttributes(func(kv otelattribute.KeyValue) bool {
			out.WriteString(string(kv.Key))
			out.WriteString(kv.Value.String())
			return true
		})
	}
}

func assertGroupedIDsOnlyAtDebug(t *testing.T, above, debug, runID, atID string, aboveReasons int) {
	t.Helper()
	if strings.Contains(above, runID) || strings.Contains(above, atID) {
		t.Errorf("a grouped line above DEBUG carries a run or thread id: %s", above)
	}
	if got := strings.Count(above, "reason"); got != aboveReasons {
		t.Errorf("grouped reason appears on %d lines above DEBUG, want %d: %s", got, aboveReasons, above)
	}
	for _, want := range []string{runID, atID, "reason"} {
		if !strings.Contains(debug, want) {
			t.Errorf("the DEBUG lines lost %s: %s", want, debug)
		}
	}
}

// TestLegacyRunCorrelationOnlyAtDebug (R3 Task 16h, Kin): a legacy run's
// correlation_id is its run id, so it leaves on DEBUG lines only, from the
// run's own context and from the Restate SDK's lines through the log scope.
// An App run's correlation_id (its mjti) stays on every line.
func TestLegacyRunCorrelationOnlyAtDebug(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))

	legacy := telemetry.WithRunIDCorrelation(context.Background(), "run-SECRET8")
	log.InfoContext(legacy, "run started")
	log.WarnContext(legacy, "run attempt failed")
	// The SDK's own lines take the ids its handler bound to the request.
	h := telemetry.LogScopeHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		telemetry.BindLogScope(telemetry.WithRunIDCorrelation(r.Context(), "run-SECRET9"))
		log.InfoContext(r.Context(), "Invocation completed successfully")
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", nil))
	if strings.Contains(buf.String(), "SECRET") {
		t.Fatalf("a line above DEBUG carries a legacy run's correlation_id: %s", buf.String())
	}
	buf.Reset()
	log.DebugContext(legacy, "run step")
	if !strings.Contains(buf.String(), `"correlation_id":"run-SECRET8"`) {
		t.Errorf("the DEBUG line lost the correlation_id: %s", buf.String())
	}
	buf.Reset()
	log.InfoContext(telemetry.WithCorrelation(context.Background(), "mjti-1"), "run started")
	if !strings.Contains(buf.String(), `"correlation_id":"mjti-1"`) {
		t.Errorf("an App run's INFO line lost its mjti correlation_id: %s", buf.String())
	}
}

// TestNoInvocationIDTextAboveDebug (R3 Task 16h review): a Restate
// invocation id ("inv_...") or awakeable id ("sign_1...", which embeds one)
// in the message text or a string attribute of a line above DEBUG is
// redacted. The Restate SDK's wasm core writes free text through slog, with
// its tracing span fields (restate.invocation.id) in the message, and before
// an invocation's context exists it writes to slog.Default directly.
func TestNoInvocationIDTextAboveDebug(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	log.Warn("vm{restate.invocation.id=inv_1SECRETabcDEF123}: Errored while waiting on sign_1SECRETab-c_d",
		"err", "journal mismatch in inv_1SECRET999", "reason", "inv_1SECRET42")
	log.Info("Start invocation inv_1SECRETx")
	above := buf.String()
	if strings.Contains(above, "SECRET") {
		t.Fatalf("a line above DEBUG carries an invocation or awakeable id: %s", above)
	}
	if !strings.Contains(above, "Errored while waiting on") || !strings.Contains(above, "journal mismatch") {
		t.Fatalf("the redaction removed more than the ids: %s", above)
	}
	buf.Reset()
	log.Debug("vm{restate.invocation.id=inv_1SECRETdebug}")
	if !strings.Contains(buf.String(), "inv_1SECRETdebug") {
		t.Errorf("the DEBUG line lost the invocation id: %s", buf.String())
	}
}

func TestNoInvocationIDInsideGroupAboveDebug(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	log.With(slog.Group("app", "reason", "inv_1BOUNDSECRET")).Info("bound group")
	log.Info("record group", slog.Group("app", "reason", "inv_1RECORDSECRET"))

	above := buf.String()
	if strings.Contains(above, "SECRET") {
		t.Fatalf("a group above DEBUG carries an invocation id: %s", above)
	}
	if got := strings.Count(above, `"reason":`); got != 2 {
		t.Errorf("the redacted group members were dropped: %s", above)
	}

	buf.Reset()
	log.Debug("debug group", slog.Group("app", "reason", "inv_1DEBUGSECRET"))
	if !strings.Contains(buf.String(), "inv_1DEBUGSECRET") {
		t.Errorf("the DEBUG group lost the invocation id: %s", buf.String())
	}
}
