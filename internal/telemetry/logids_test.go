package telemetry_test

import (
	"bytes"
	"log/slog"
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
