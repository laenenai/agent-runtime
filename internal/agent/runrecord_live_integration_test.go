package agent_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// TestRunRecordLeavesLiveSetOnEveryEnd proves a run's record leaves the live
// set (the stuck-work scan's source) however the run ends: a normal finish,
// a stop (limit_steps) and a failure (the model keeps failing) through
// SetFinished, and a terminal failure before the loop through failBeforeLoop.
// An abandoned run is covered by requireAbandonedRecord (abandon tests), and
// failBeforeLoop's other paths by requireFinishedFailed.
func TestRunRecordLeavesLiveSetOnEveryEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	t.Cleanup(agent.SetModelMaxAttemptsForTest(2))
	cases := map[string]struct {
		startLabel string
		modelCalls uint32
		modelDown  bool
		reason     string
	}{
		"finished":         {startLabel: "internal", reason: ""},
		"stopped":          {startLabel: "internal", modelCalls: 1, reason: "limit_steps"},
		"failed":           {startLabel: "internal", modelDown: true, reason: "failed"},
		"terminal failure": {startLabel: "no-such-level", reason: "failed"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			_, js := testenv.NATS(t)
			records, err := runrecord.Open(ctx, js)
			if err != nil {
				t.Fatalf("runrecord.Open: %v", err)
			}
			script := func(int32) []string { return text("done") }
			if tc.modelCalls > 0 {
				script = func(int32) []string { return toolCall("noop", "{}") }
			}
			llmSrv := scriptedLiteLLM(t, script)
			if tc.modelDown {
				down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					http.Error(w, "model down", http.StatusInternalServerError)
				}))
				t.Cleanup(down.Close)
				llmSrv = down
			}
			w := appRunWorkflow(llmSrv, tools.NewRegistry(&appNoopTool{}))
			w.Pub = events.NewPublisher(js)
			w.Audit = js
			w.Records = records
			settings := appLimitSettings("t1", "s1")
			if tc.modelCalls > 0 {
				settings.Limits.ModelCalls = tc.modelCalls
			}
			in := appRunInput(settings, "run-live", time.Now().Unix())
			in.StartLabel = labels.Label{Level: tc.startLabel}
			startAppLimitsRun(t, w, settings, in)

			tk := tenancy.KeyFor(settings.Iss, settings.Tenant)
			deadline := time.Now().Add(90 * time.Second)
			for {
				rec, err := records.Get(ctx, tk, in.RunID)
				live, lerr := records.ScanLive(ctx)
				if err == nil && rec.State == runrecord.StateFinished && lerr == nil && len(live) == 0 {
					if rec.StopReason != tc.reason {
						t.Fatalf("run record stop reason = %q, want %q", rec.StopReason, tc.reason)
					}
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("run record = %+v (%v), live set = %+v (%v); want finished and not live", rec, err, live, lerr)
				}
				time.Sleep(100 * time.Millisecond)
			}
		})
	}
}

// requireNotLive asserts the run left the stuck-work live set (runs_live).
func requireNotLive(ctx context.Context, t *testing.T, records *runrecord.Store, runID string) {
	t.Helper()
	live, err := records.ScanLive(ctx)
	if err != nil {
		t.Fatalf("ScanLive: %v", err)
	}
	for _, l := range live {
		if l.Run == runID {
			t.Fatalf("run %s is still in the live set as %s after it ended", runID, l.State)
		}
	}
}
