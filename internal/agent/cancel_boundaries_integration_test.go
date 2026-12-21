package agent_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// requireNoRunEvent fails when the run published an event of type typ, or,
// for a custom event, one whose payload names name.
func requireNoRunEvent(ctx context.Context, t *testing.T, w *cancelWorld, runID string, typ events.Type, name string) {
	t.Helper()
	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ch, err := events.Replay(rctx, w.js, runID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	for e := range ch {
		if e.Type != typ {
			continue
		}
		if name == "" {
			t.Fatalf("run published %s", typ)
		}
		var named struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(e.Payload, &named) == nil && named.Name == name {
			t.Fatalf("run published %s %s", typ, name)
		}
	}
}

// TestCancelDuringFinalModelCallEndsCancelled (I1): a CancelRun accepted while
// the run's final model call streams ends the run cancelled at the finish
// boundary (§10a.4): no finished record, no export delivery, no RUN_FINISHED.
// The fake model holds the final answer until the cancel has returned.
func TestCancelDuringFinalModelCallEndsCancelled(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	reached := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	script := func(int32) []string {
		once.Do(func() { close(reached) })
		select {
		case <-release:
		case <-time.After(20 * time.Second):
		}
		return text("done")
	}
	var mu sync.Mutex
	steps := map[string]bool{}
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		mu.Lock()
		steps[step] = true
		mu.Unlock()
		return nil
	}))
	h := startOrderingHarness(t, orderingOpts{waitSeconds: 600, script: script})
	select {
	case <-reached:
	case <-ctx.Done():
		t.Fatal("the run never made its model call")
	}
	err := h.cancelRunRPC(ctx, t)
	close(release)
	if err != nil {
		t.Fatalf("CancelRun: %v", err)
	}
	waitRunState(ctx, t, h.records, h.tk, h.runID, runrecord.StateCancelled)
	mu.Lock()
	exports, finish := steps["exports"], steps["before-finish"]
	mu.Unlock()
	if exports || finish {
		t.Errorf("finish path reached (exports=%v before-finish=%v), want neither for a cancelled run", exports, finish)
	}
	rctx, rcancel := context.WithTimeout(ctx, 3*time.Second)
	defer rcancel()
	ch, err := events.Replay(rctx, h.js, h.runID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	for e := range ch {
		if e.Type == events.RunFinished {
			t.Fatal("a cancelled run published RUN_FINISHED")
		}
	}
}

// TestAbandonedAndCancelledEndsAbandoned (I2): a run that is both abandoned
// and cancelled when it next checks for a cancel ends abandoned: it writes no
// record, publishes no event and sends no run_stopped of its own (Abandon sent
// the one run_stopped{failed}). The hold path is the check whose cancel branch would
// otherwise write: both land between its approval and run-record CASes.
func TestAbandonedAndCancelledEndsAbandoned(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 1,
		holdSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	var runID atomic.Value
	runID.Store("")
	var once sync.Once
	t.Cleanup(agent.SetBeforeHoldRecordCASForTest(func(string) error {
		once.Do(func() {
			restore := agent.SetStuckRunGraceForTest(-time.Hour)
			defer restore()
			if n, err := w.wf.AbandonStuckRuns(w.ctx, time.Now()); err != nil || n != 1 {
				t.Errorf("sweep = %d, %v; want 1", n, err)
			}
			if err := w.ing.Call(w.ctx, "Run", runID.Load().(string), "Cancel", agent.RunCancelInput{TenantKey: w.tk}, nil); err != nil {
				t.Errorf("Run/Cancel: %v", err)
			}
		})
		return nil
	}))
	mjti := w.newMJTI()
	id := w.start(mjti)
	runID.Store(id)
	var out agent.RunOutput
	if err := waitWorkflowOutput(w.ctx, t, w.ing, id, &out); err == nil {
		t.Fatalf("workflow output = %+v, want the abandoned terminal error", out)
	}
	time.Sleep(1500 * time.Millisecond) // anything the run still sent arrives now
	stops := []string{}
	for _, s := range w.acceptedSignals(id) {
		if s.Req.GetRunStopped() != nil {
			stops = append(stops, signalKind(s))
		}
	}
	if len(stops) != 1 || stops[0] != "stopped/failed" {
		t.Errorf("run_stopped signals = %v (all %v), want only Abandon's stopped/failed", stops, kindsOfSignals(w.acceptedSignals(id)))
	}
	requireAbandonedRecord(t, w, id)
	requireNoFinalEvent(t, w, id)
	// The run's cancel branch would have published approval.resolved
	// {cancelled} for the held approval; an abandoned run publishes nothing.
	requireNoRunEvent(w.ctx, t, w, id, events.Custom, "approval.resolved")
}

// TestCancelWithControlsStoreDownEndsCancelled (I2): a cancel while the
// app-control store is failing ends the run cancelled, not stopped with
// controls_unavailable: the resolved cancel promise is authoritative and
// needs no store. The cancel lands after the run read the approved decision.
func TestCancelWithControlsStoreDownEndsCancelled(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{tool},
		script:   approvalScript,
		signals:  true,
	})
	var runID atomic.Value
	runID.Store("")
	var once sync.Once
	t.Cleanup(agent.SetAfterApprovalDecidedForTest(func(string) {
		once.Do(func() {
			w.runStore.fail.Store(true)
			if err := w.ing.Call(w.ctx, "Run", runID.Load().(string), "Cancel", agent.RunCancelInput{TenantKey: w.tk}, nil); err != nil {
				t.Errorf("Run/Cancel: %v", err)
			}
		})
	}))
	mjti := w.newMJTI()
	id := w.start(mjti)
	runID.Store(id)
	asked := waitApprovalRequest(w.ctx, t, w.js, id)
	if err := w.approveOnGateway(w.ctx, id, mjti, asked); err != nil {
		t.Fatalf("approve: %v", err)
	}
	// One full cancel check (three attempts) fails; then the store returns,
	// so the run's stop-reason read succeeds.
	deadline := time.Now().Add(20 * time.Second)
	for w.runStore.fails.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	w.runStore.fail.Store(false)
	rec := waitRunEnded(t, w, id)
	if rec.State != runrecord.StateCancelled {
		t.Errorf("run record = %q/%q, want cancelled", rec.State, rec.StopReason)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("tool calls = %d, want 0", got)
	}
}

// TestAbandonDuringApprovalWaitPublishesNothing (M3): a run abandoned and
// cancelled while it waits for an approval ends quietly: the wait's cancel
// branch reads the abandoned mark first, so the run publishes no
// approval.resolved and no final event of its own.
func TestAbandonDuringApprovalWaitPublishesNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	defer agent.SetApprovalPollForTest(30*time.Second, 30*time.Second, 3)()
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 600,
		regTools: []tools.Tool{&approvalTool{}},
		script:   approvalScript,
		signals:  true,
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)
	waitRunPendingApproval(t, w, runID)
	restore := agent.SetStuckRunGraceForTest(-time.Hour)
	if n, err := w.wf.AbandonStuckRuns(w.ctx, time.Now()); err != nil || n != 1 {
		t.Fatalf("sweep = %d, %v; want 1", n, err)
	}
	restore()
	if err := w.ing.Call(w.ctx, "Run", runID, "Cancel", agent.RunCancelInput{TenantKey: w.tk}, nil); err != nil {
		t.Fatalf("Run/Cancel: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(w.ctx, t, w.ing, runID, &out); err == nil {
		t.Fatalf("workflow output = %+v, want the abandoned terminal error", out)
	}
	requireNoRunEvent(w.ctx, t, w, runID, events.Custom, "approval.resolved")
	requireNoFinalEvent(t, w, runID)
	requireAbandonedRecord(t, w, runID)
}

// TestNoRecordApprovalWaitCancelEndsRun (M8): a run without an approval
// record (not an app thread) that waits for an approval ends at once on
// Run/Cancel: the wait's cancel arm, not the 10-minute timeout. No tool runs
// and the approval is resolved cancelled.
func TestNoRecordApprovalWaitCancelEndsRun(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	defer agent.SetApprovalTimeoutForTest(10 * time.Minute)()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := startApprovalRun(t)
	r.send(ctx, t)
	asked := waitApprovalRequest(ctx, t, r.js, r.runID)
	started := time.Now()
	if err := r.ing.Call(ctx, "Run", r.runID, "Cancel", agent.RunCancelInput{TenantKey: testTenantKey("t1")}, nil); err != nil {
		t.Fatalf("Run/Cancel: %v", err)
	}
	wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
	defer wcancel()
	var out agent.RunOutput
	if err := waitWorkflowOutput(wctx, t, r.ing, r.runID, &out); err == nil {
		t.Fatalf("workflow output = %+v, want the cancelled terminal error", out)
	} else if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the run had not ended 5s after Run/Cancel")
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("run ended %v after Run/Cancel, want within 5s", took)
	}
	if got := r.tool.calls.Load(); got != 0 {
		t.Errorf("tool calls = %d, want 0", got)
	}
	rctx, rcancel := context.WithTimeout(ctx, 3*time.Second)
	defer rcancel()
	ch, err := events.Replay(rctx, r.js, r.runID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	resolved := false
	for e := range ch {
		var p struct {
			Name       string `json:"name"`
			ApprovalID string `json:"approval_id"`
			Approved   bool   `json:"approved"`
			Reason     string `json:"reason"`
		}
		if e.Type == events.Custom && json.Unmarshal(e.Payload, &p) == nil &&
			p.Name == "approval.resolved" && p.ApprovalID == asked.ApprovalID && p.Reason == "cancelled" {
			resolved = true
		}
	}
	if !resolved {
		t.Error("no approval.resolved{cancelled} for the pending approval")
	}
}

// waitRunEnded waits until the run record leaves running and returns it.
func waitRunEnded(t *testing.T, w *cancelWorld, runID string) runrecord.Record {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if rec, err := w.records.Get(w.ctx, w.tk, runID); err == nil && rec.State != runrecord.StateRunning {
			return rec
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the run record never left running")
	return runrecord.Record{}
}
