package agent_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// replaySkillCatalog is a configured catalogue holding the named skills, each
// with description desc.
func replaySkillCatalog(t *testing.T, desc string, names ...string) *skills.Catalog {
	t.Helper()
	fsys := fstest.MapFS{}
	for _, name := range names {
		fsys[name+"/SKILL.md"] = &fstest.MapFile{Data: []byte("---\nname: " + name + "\ndescription: " + desc + "\n---\nbody\n")}
	}
	catalog, err := skills.LoadCatalog(fsys)
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	return catalog
}

// swapSkillsOnReplay starts an app run whose token approves the skill
// "guarded". The first attempt loads the original catalogue; then the
// configured catalogue is swapped for changed and a replay is forced. The
// original is put back after two reloads, so a run that refuses the changed
// set retries until then and goes on with exactly the journaled set. It
// returns the recorded system prompts, the number of skill loads and the run.
func swapSkillsOnReplay(t *testing.T, changed *skills.Catalog, prepare func(w *agent.RunWorkflow, h func() *appLimitsHarness)) (func() []string, *atomic.Int32, agent.RunOutput) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	llmSrv, prompts := promptRecordingLiteLLM(t, func(int32) []string { return text("done") })
	w := appRunWorkflow(llmSrv, tools.NewRegistry())
	original := replaySkillCatalog(t, "The journaled skill.", "guarded")
	w.Skills = original
	var loads, replays atomic.Int32
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		switch step {
		case "skills":
			if loads.Add(1) == 3 {
				w.Skills = original
			}
		case "after-skills":
			if replays.Add(1) == 1 {
				w.Skills = changed
				return errTransient
			}
		}
		return nil
	}))
	var h *appLimitsHarness
	if prepare != nil {
		prepare(w, func() *appLimitsHarness { return h })
	}
	settings := appLimitSettings("t1", "s1")
	in := appRunInput(settings, "run-skill-replay", time.Now().Unix())
	in.ThreadID = appauth.InternalThreadID(settings.Iss, settings.Thread)
	in.Skills = []authn.SkillRef{{Name: "guarded", Hash: "sha256:" + strings.Repeat("a", 64)}}
	h = startAppLimitsRun(t, w, settings, in)
	return prompts, &loads, h.finish(ctx, t, in.RunID)
}

// TestSkillReloadMissingSkillRetries (Kin review, skill refs): a replay whose
// reloaded catalogue lacks a journaled skill retries instead of running with
// a different set, and the run goes on with the journaled skill.
func TestSkillReloadMissingSkillRetries(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	prompts, loads, out := swapSkillsOnReplay(t, replaySkillCatalog(t, "Another skill.", "other"), nil)
	if out.StopReason != "final" {
		t.Fatalf("StopReason = %q, want final", out.StopReason)
	}
	if got := loads.Load(); got < 3 {
		t.Errorf("skill loads = %d, want the changed reload refused and retried", got)
	}
	got := prompts()
	if len(got) == 0 || !strings.Contains(got[0], "guarded") {
		t.Errorf("first prompt lacks the journaled skill: %v", got)
	}
}

// TestSkillReloadChangedContentRetries (Kin review, skill refs): a replay
// whose reloaded skill has the same name but other files (its digest differs
// from the journaled one) retries instead of running with that content.
func TestSkillReloadChangedContentRetries(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	prompts, loads, out := swapSkillsOnReplay(t, replaySkillCatalog(t, "CHANGED-SKILL-CONTENT.", "guarded"), nil)
	if out.StopReason != "final" {
		t.Fatalf("StopReason = %q, want final", out.StopReason)
	}
	if got := loads.Load(); got < 3 {
		t.Errorf("skill loads = %d, want the changed reload refused and retried", got)
	}
	for _, p := range prompts() {
		if strings.Contains(p, "CHANGED-SKILL-CONTENT") {
			t.Fatalf("the run used the changed skill content: %q", p)
		}
	}
}

// TestSkillReplayScopeUsesJournaledRefs (Kin review, skill refs): after the
// catalogue changed under a replay, the run's control scope is still the
// journaled skill set: an app stop of the journaled skill ends the run.
func TestSkillReplayScopeUsesJournaledRefs(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	store, err := appcontrols.Open(ctx, js)
	if err != nil {
		t.Fatalf("appcontrols.Open: %v", err)
	}
	settings := appLimitSettings("t1", "s1")
	cmd := appStopCommand(settings, appauth.ControlTarget{Kind: "skill", Name: "guarded"}, "incident")
	if _, _, err := store.ApplyStop(ctx, tenancy.KeyFor(settings.Iss, settings.Tenant), cmd, time.Now().UTC()); err != nil {
		t.Fatalf("ApplyStop: %v", err)
	}
	prompts, _, out := swapSkillsOnReplay(t, replaySkillCatalog(t, "Another skill.", "other"), func(w *agent.RunWorkflow, _ func() *appLimitsHarness) {
		w.Pub = nil
		w.Audit = js
		w.AppControls = store
	})
	if out.StopReason != "stopped_by_app" {
		t.Fatalf("StopReason = %q, want the journaled skill's stop", out.StopReason)
	}
	if got := prompts(); len(got) != 0 {
		t.Errorf("model calls = %d, want none", len(got))
	}
}

// TestStuckReloadAbandoned (Kin review, unbounded reload): a replay whose skill
// reload fails permanently keeps the run stuck (record running, no
// run_stopped, thread busy) until the stuck-run sweep abandons it past its
// maximum end: then the record is finished with failed and marked abandoned,
// exactly one run_stopped{failed} goes out, the thread takes the next message,
// and the stuck invocation does no more work even once reloads work again.
func TestStuckReloadAbandoned(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	collect, restoreMetrics := telemetry.InstallTestMetricReader()
	t.Cleanup(restoreMetrics)
	var stuck atomic.Bool
	stuck.Store(true)
	var loads, replays, modelCalls atomic.Int32
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		switch step {
		case "skills":
			if loads.Add(1) >= 2 && stuck.Load() {
				return errTransient
			}
		case "after-skills":
			if replays.Add(1) == 1 {
				return errTransient
			}
		}
		return nil
	}))
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 10,
		signals:  true,
		script: func(int32) []string {
			modelCalls.Add(1)
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)

	// Stuck: the reload keeps failing and nothing ends the run.
	deadline := time.Now().Add(30 * time.Second)
	for loads.Load() < 4 {
		if time.Now().After(deadline) {
			t.Fatalf("skill loads = %d, want the reload retried", loads.Load())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateRunning {
		t.Fatalf("stuck run record = %q, want running before the sweep", rec.State)
	}
	if got := w.acceptedSignals(runID); len(got) != 0 {
		t.Fatalf("stuck run signals = %v, want none before the sweep", kindsOfSignals(got))
	}
	skillSourceErrors := func() int64 {
		var n int64
		for _, p := range collect() {
			if p.Name == "agentruntime.dependency.errors" && p.Labels["kind"] == "skill_source" {
				n += p.Value
			}
		}
		return n
	}
	reloadFailures := skillSourceErrors()
	if reloadFailures < 2 {
		t.Errorf("agentruntime.dependency.errors{kind=skill_source} = %d, want every failed reload counted", reloadFailures)
	}

	// Within its maximum end the sweep leaves it alone; past it, it abandons it.
	if n, err := w.wf.AbandonStuckRuns(w.ctx, time.Now()); err != nil || n != 0 {
		t.Fatalf("sweep inside the run's life = %d, %v; want 0", n, err)
	}
	t.Cleanup(agent.SetStuckRunGraceForTest(-time.Hour))
	if n, err := w.wf.AbandonStuckRuns(w.ctx, time.Now()); err != nil || n != 1 {
		t.Fatalf("sweep past the run's life = %d, %v; want 1", n, err)
	}
	requireFinishedFailed(t, w, runID, mjti)
	if rec := w.runRecord(t, runID); !rec.Abandoned {
		t.Errorf("run record = %+v, want the abandoned mark", rec)
	}
	if n, err := w.wf.AbandonStuckRuns(w.ctx, time.Now()); err != nil || n != 0 {
		t.Fatalf("second sweep = %d, %v; want 0", n, err)
	}

	// Still stuck after the abandon: its failing reloads are no longer
	// counted (Kin: an abandoned stuck run must not inflate skill_source).
	counted, loadsAt := skillSourceErrors(), loads.Load()
	deadline = time.Now().Add(45 * time.Second)
	for loads.Load() <= loadsAt {
		if time.Now().After(deadline) {
			t.Fatal("the abandoned run never retried its reload")
		}
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if got := skillSourceErrors(); got != counted {
		t.Errorf("skill_source errors after the abandon = %d, want still %d", got, counted)
	}

	// Reloads work again: the stuck invocation still does no work.
	stuck.Store(false)
	time.Sleep(3 * time.Second)
	if got := modelCalls.Load(); got != 0 {
		t.Fatalf("model calls after the abandon = %d, want 0", got)
	}
	w.requireStableSignals(t, runID, mjti, "stopped/failed")

	// The thread slot was released.
	next := w.start(w.newMJTI())
	if out := w.waitRunOutput(t, next); out.StopReason != "final" {
		t.Errorf("next run StopReason = %q, want final", out.StopReason)
	}
}
