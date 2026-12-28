package agent_test

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// blockedRunWorld starts an app run whose first model call asks for a tool
// that blocks until released; later model calls answer "done".
func blockedRunWorld(t *testing.T) (*cancelWorld, *appNoopTool, *atomic.Int32, chan struct{}, func()) {
	t.Helper()
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { close(release) }) }
	t.Cleanup(open)
	tool := &appNoopTool{started: started, release: release}
	var modelCalls atomic.Int32
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 10,
		signals:  true,
		regTools: []tools.Tool{tool},
		script: func(n int32) []string {
			modelCalls.Add(1)
			if n == 1 {
				return toolCall("noop", "{}")
			}
			return text("done")
		},
	})
	return w, tool, &modelCalls, started, open
}

// requireAbandonedRecord asserts the record is finished, failed and abandoned.
func requireAbandonedRecord(t *testing.T, w *cancelWorld, runID string) {
	t.Helper()
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateFinished || rec.StopReason != "failed" || !rec.Abandoned {
		t.Fatalf("run record = %q/%q abandoned=%v, want finished/failed/abandoned", rec.State, rec.StopReason, rec.Abandoned)
	}
	requireNotLive(w.ctx, t, w.records, runID)
}

// requireNoFinalEvent asserts the run published neither RUN_ERROR nor
// RUN_FINISHED.
func requireNoFinalEvent(t *testing.T, w *cancelWorld, runID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(w.ctx, 3*time.Second)
	defer cancel()
	ch, err := events.Replay(ctx, w.js, runID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	for e := range ch {
		if e.Type == events.RunError || e.Type == events.RunFinished {
			t.Fatalf("abandoned run published %s", e.Type)
		}
	}
}

// TestAbandonedRunRecoversQuietly (lead and Kin, fencing): a run stuck in a
// tool call is abandoned past its maximum end; when the tool returns, the
// recovered invocation makes no further model or tool call, publishes no
// RUN_ERROR or RUN_FINISHED, writes nothing to its record and sends no second
// run_stopped.
func TestAbandonedRunRecoversQuietly(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, modelCalls, started, open := blockedRunWorld(t)
	mjti := w.newMJTI()
	runID := w.start(mjti)
	select {
	case <-started:
	case <-w.ctx.Done():
		t.Fatal("the tool never started")
	}
	t.Cleanup(agent.SetStuckRunGraceForTest(-time.Hour))
	if n, err := w.wf.AbandonStuckRuns(w.ctx, time.Now()); err != nil || n != 1 {
		t.Fatalf("sweep = %d, %v; want 1", n, err)
	}
	requireSignals(t, w.waitSignals(t, runID, 1), mjti, "stopped/failed")
	requireAbandonedRecord(t, w, runID)

	open() // the stuck tool returns: the invocation recovers
	var out agent.RunOutput
	err := waitWorkflowOutput(w.ctx, t, w.ing, runID, &out)
	if err == nil || !strings.Contains(testenv.ErrDetail(err), "abandoned") {
		t.Fatalf("workflow output = %+v, %v; want the abandoned terminal error", out, err)
	}
	if got := modelCalls.Load(); got != 1 {
		t.Errorf("model calls = %d, want 1: none after the abandon", got)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("tool calls = %d, want 1", got)
	}
	requireNoFinalEvent(t, w, runID)
	w.requireStableSignals(t, runID, mjti, "stopped/failed")
	requireAbandonedRecord(t, w, runID)
}

// TestAbandonRacesFinish (lead and Kin, fencing): a run that ends stopped
// (run_stopped{policy}, from an app thread stop) races Abandon. Whoever wins
// the record CAS sends the one run_stopped, and it equals the record's reason;
// the loser emits nothing.
func TestAbandonRacesFinish(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	for _, tc := range []struct {
		name, hook, wantSignal, wantReason string
		wantAbandoned                      bool
	}{
		{name: "abandon first", hook: "before-finish", wantSignal: "stopped/failed", wantReason: "failed", wantAbandoned: true},
		{name: "finish first", hook: "after-finish", wantSignal: "stopped/policy", wantReason: "policy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, _, _, started, open := blockedRunWorld(t)
			var fired atomic.Bool
			swept := make(chan int, 1)
			t.Cleanup(agent.SetRunFailForTest(func(step string) error {
				if step != tc.hook || fired.Swap(true) {
					return nil
				}
				restore := agent.SetStuckRunGraceForTest(-time.Hour)
				n, err := w.wf.AbandonStuckRuns(w.ctx, time.Now())
				restore()
				if err != nil {
					t.Errorf("sweep: %v", err)
				}
				swept <- n
				return nil
			}))
			mjti := w.newMJTI()
			runID := w.start(mjti)
			select {
			case <-started:
			case <-w.ctx.Done():
				t.Fatal("the tool never started")
			}
			cmd := appStopCommand(w.settings, appauth.ControlTarget{Kind: "thread", ID: w.settings.Thread}, "stop")
			if _, _, err := w.store.ApplyStop(w.ctx, w.tk, cmd, time.Now().UTC()); err != nil {
				t.Fatalf("ApplyStop: %v", err)
			}
			open()
			select {
			case n := <-swept:
				if want := map[bool]int{true: 1, false: 0}[tc.wantAbandoned]; n != want {
					t.Errorf("sweep abandoned %d, want %d", n, want)
				}
			case <-time.After(45 * time.Second):
				t.Fatal("the finish hook never ran")
			}
			w.requireStableSignals(t, runID, mjti, tc.wantSignal)
			if tc.wantAbandoned {
				// The loser ends quietly: no final event of its own.
				var out agent.RunOutput
				if err := waitWorkflowOutput(w.ctx, t, w.ing, runID, &out); err == nil || !strings.Contains(testenv.ErrDetail(err), "abandoned") {
					t.Fatalf("workflow output = %+v, %v; want the abandoned terminal error", out, err)
				}
				requireNoFinalEvent(t, w, runID)
			}
			rec := w.runRecord(t, runID)
			if rec.State != runrecord.StateFinished || rec.StopReason != tc.wantReason || rec.Abandoned != tc.wantAbandoned {
				t.Errorf("run record = %q/%q abandoned=%v, want finished/%s abandoned=%v",
					rec.State, rec.StopReason, rec.Abandoned, tc.wantReason, tc.wantAbandoned)
			}
		})
	}
}
