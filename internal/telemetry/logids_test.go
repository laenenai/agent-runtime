package telemetry_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
