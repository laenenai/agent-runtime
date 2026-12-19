package agent_test

import (
	"context"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// TestRunRecordLeavesLiveSetOnEveryEnd proves a run's record leaves the live
// set (the stuck-work scan's source) however the run ends: a normal finish,
// and a terminal failure after the record was written, which used to leave
// the record running forever and so a permanent gt_1h count (Kin review 3).
func TestRunRecordLeavesLiveSetOnEveryEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	for name, startLabel := range map[string]string{
		"finished":         "internal",
		"terminal failure": "no-such-level",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			_, js := testenv.NATS(t)
			records, err := runrecord.Open(ctx, js)
			if err != nil {
				t.Fatalf("runrecord.Open: %v", err)
			}
			llmSrv := scriptedLiteLLM(t, func(int32) []string { return text("done") })
			w := appRunWorkflow(llmSrv, tools.NewRegistry(&appNoopTool{}))
			w.Pub = events.NewPublisher(js)
			w.Audit = js
			w.Records = records
			settings := appLimitSettings("t1", "s1")
			in := appRunInput(settings, "run-live", time.Now().Unix())
			in.StartLabel = labels.Label{Level: startLabel}
			startAppLimitsRun(t, w, settings, in)

			tk := tenancy.KeyFor(settings.Iss, settings.Tenant)
			deadline := time.Now().Add(90 * time.Second)
			for {
				rec, err := records.Get(ctx, tk, in.RunID)
				live, lerr := records.ScanLive(ctx)
				if err == nil && rec.State == runrecord.StateFinished && lerr == nil && len(live) == 0 {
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
