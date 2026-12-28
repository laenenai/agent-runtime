package agent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// appStopCommand builds a direct app stop command for the agent integration
// tests. The gateway tests exercise VerifyControl and the client certificate;
// these tests exercise the run's enforcement of the stored record.
func appStopCommand(settings appauth.Settings, target appauth.ControlTarget, reason string) appauth.ControlCommand {
	now := time.Now().UTC()
	return appauth.ControlCommand{
		Iss:             settings.Iss,
		Tenant:          settings.Tenant,
		Action:          "stop",
		Reason:          reason,
		JTI:             "stop-jti",
		Target:          target,
		Seq:             1,
		Decided:         now.Unix(),
		DurationSeconds: 0,
	}
}

// TestStopAppliesNextStep proves an app stop applies at the next step of a
// running App run: the stopped tool is not invoked, the model gets the reason
// only inside an untrusted-content notice, the reason is never logged, and the
// run ends stopped_by_app.
func TestStopAppliesNextStep(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := appcontrols.Open(ctx, js)
	if err != nil {
		t.Fatalf("appcontrols.Open: %v", err)
	}
	settings := appLimitSettings("t1", "s1")
	in := appRunInput(settings, "run-app-stop", time.Now().Unix())
	in.ThreadID = appauth.InternalThreadID(settings.Iss, settings.Thread)
	const reason = "APP-STOP-REASON-CANARY-7f3a"
	tk := tenancy.KeyFor(settings.Iss, settings.Tenant)

	var modelCalls int
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		modelCalls++
		if modelCalls == 1 {
			cmd := appStopCommand(settings, appauth.ControlTarget{Kind: "thread", ID: settings.Thread}, reason)
			if _, _, err := store.ApplyStop(ctx, tk, cmd, time.Now().UTC()); err != nil {
				t.Errorf("ApplyStop: %v", err)
			}
			return toolCall("noop", "{}")
		}
		return text("done")
	})
	tool := &appNoopTool{}
	w := appRunWorkflow(llmSrv, tools.NewRegistry(tool))
	w.Pub = events.NewPublisher(js)
	w.Audit = js
	w.AppControls = store
	h := startAppLimitsRun(t, w, settings, in)
	out := h.finish(ctx, t, in.RunID)

	if modelCalls != 1 {
		t.Errorf("model calls = %d, want 1: the stop applies at the next step", modelCalls)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("stopped tool ran %d times, want 0", got)
	}
	if out.StopReason != "stopped_by_app" {
		t.Errorf("StopReason = %q, want stopped_by_app", out.StopReason)
	}
	found := false
	for _, msg := range out.Messages {
		if msg.Role != "tool" {
			continue
		}
		found = true
		if !strings.Contains(msg.Content, `<untrusted_content source="app-control">`) ||
			!strings.Contains(msg.Content, reason) {
			t.Errorf("tool result = %q, want the reason inside an app-control untrusted notice", msg.Content)
		}
	}
	if !found {
		t.Errorf("the model did not receive a tool result for the stopped call: %+v", out.Messages)
	}
	if strings.Contains(logs.String(), reason) {
		t.Errorf("the stop reason appeared in the logs")
	}
}

// TestStopDuringToolStopsNextModel proves a stop applied while a tool is
// running prevents the next model call: the step check reads the authoritative
// record before the model is invoked.
func TestStopDuringToolStopsNextModel(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := appcontrols.Open(ctx, js)
	if err != nil {
		t.Fatalf("appcontrols.Open: %v", err)
	}
	settings := appLimitSettings("t1", "s1")
	in := appRunInput(settings, "run-app-stop-next-model", time.Now().Unix())
	in.ThreadID = appauth.InternalThreadID(settings.Iss, settings.Thread)
	tk := tenancy.KeyFor(settings.Iss, settings.Tenant)

	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		modelCalls.Add(1)
		return toolCall("noop", "{}")
	})
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	tool := &appNoopTool{started: started, release: release}
	w := appRunWorkflow(llmSrv, tools.NewRegistry(tool))
	w.Pub = events.NewPublisher(js)
	w.Audit = js
	w.AppControls = store
	h := startAppLimitsRun(t, w, settings, in)

	select {
	case <-started:
	case <-ctx.Done():
		t.Fatalf("the tool never started: %v", ctx.Err())
	}
	cmd := appStopCommand(settings, appauth.ControlTarget{Kind: "thread", ID: settings.Thread}, "stop after tool")
	if _, _, err := store.ApplyStop(ctx, tk, cmd, time.Now().UTC()); err != nil {
		t.Fatalf("ApplyStop: %v", err)
	}
	close(release)
	out := h.finish(ctx, t, in.RunID)

	if got := modelCalls.Load(); got != 1 {
		t.Errorf("model calls = %d, want 1: the stop prevents the next model step", got)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("tool calls = %d, want 1", got)
	}
	if out.StopReason != "stopped_by_app" {
		t.Errorf("StopReason = %q, want stopped_by_app", out.StopReason)
	}
}

// TestStopAtStartRefusesBeforeModelPolicy proves the run-start app-control
// check runs before the model policy check: an app stop in force at start yields
// stopped_by_app even when the thread's model policy would stop the run.
func TestStopAtStartRefusesBeforeModelPolicy(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := appcontrols.Open(ctx, js)
	if err != nil {
		t.Fatalf("appcontrols.Open: %v", err)
	}
	settings := appLimitSettings("t1", "s1")
	settings.ModelPolicy = appauth.ModelPolicy{AllowedClasses: []string{"MODEL_CLASS_PUBLIC"}}
	in := appRunInput(settings, "run-app-stop-policy", time.Now().Unix())
	in.ThreadID = appauth.InternalThreadID(settings.Iss, settings.Thread)
	tk := tenancy.KeyFor(settings.Iss, settings.Tenant)
	cmd := appStopCommand(settings, appauth.ControlTarget{Kind: "thread", ID: settings.Thread}, "stop wins")
	if _, _, err := store.ApplyStop(ctx, tk, cmd, time.Now().UTC()); err != nil {
		t.Fatalf("ApplyStop: %v", err)
	}
	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		modelCalls.Add(1)
		return text("should not run")
	})
	w := appRunWorkflow(llmSrv, tools.NewRegistry(&appNoopTool{}))
	w.Pub = events.NewPublisher(js)
	w.Audit = js
	w.AppControls = store
	h := startAppLimitsRun(t, w, settings, in)
	out := h.finish(ctx, t, in.RunID)

	if out.StopReason != "stopped_by_app" {
		t.Errorf("StopReason = %q, want stopped_by_app", out.StopReason)
	}
	if got := modelCalls.Load(); got != 0 {
		t.Errorf("model calls = %d, want 0", got)
	}
}

// TestStopDuringApprovalWaitBlocksTool proves an app stop that lands while a
// tool call is waiting for a person still blocks the tool when the approval is
// granted afterwards: the app check runs again after the decision and before
// the tool is invoked.
func TestStopDuringApprovalWaitBlocksTool(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	cases := []struct {
		name       string
		target     func(appauth.Settings) appauth.ControlTarget
		wantReason string
	}{
		{
			name: "thread",
			target: func(s appauth.Settings) appauth.ControlTarget {
				return appauth.ControlTarget{Kind: "thread", ID: s.Thread}
			},
			wantReason: "stopped_by_app",
		},
		{
			name: "tool",
			target: func(appauth.Settings) appauth.ControlTarget {
				return appauth.ControlTarget{Kind: "tool", Name: "write_note"}
			},
			wantReason: "final",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			_, js := testenv.NATS(t)
			store, err := appcontrols.Open(ctx, js)
			if err != nil {
				t.Fatalf("appcontrols.Open: %v", err)
			}
			settings := appLimitSettings("t1", "s1")
			settings.ApprovalHoldSeconds = 0
			in := appRunInput(settings, "run-stop-approval-"+tc.name, time.Now().Unix())
			in.ThreadID = appauth.InternalThreadID(settings.Iss, settings.Thread)
			tk := tenancy.KeyFor(settings.Iss, settings.Tenant)

			tool := &approvalTool{}
			var modelCalls atomic.Int32
			llmSrv := scriptedLiteLLM(t, func(n int32) []string {
				modelCalls.Add(1)
				if n == 1 {
					return toolCall("write_note", `{"title":"test"}`)
				}
				return text("done")
			})
			w := appRunWorkflow(llmSrv, tools.NewRegistry(tool))
			w.Pub = events.NewPublisher(js)
			w.Audit = js
			w.AppControls = store
			_, signalsDefs := withApprovalRecords(t, w, js)
			h := startAppLimitsRun(t, w, settings, in, signalsDefs...)

			asked := waitApprovalRequest(ctx, t, h.js, in.RunID)
			cmd := appStopCommand(settings, tc.target(settings), "stop during approval")
			if _, _, err := store.ApplyStop(ctx, tk, cmd, time.Now().UTC()); err != nil {
				t.Fatalf("ApplyStop: %v", err)
			}
			// The approval is granted on its record (Task 16b: the run acts
			// only on the record) after the stop.
			decideRecord(ctx, t, h.ing, tk, in.RunID, asked.ApprovalID, "approve", "approve:stop-during-wait", "")
			out := h.finish(ctx, t, in.RunID)
			if got := tool.calls.Load(); got != 0 {
				t.Errorf("write_note ran %d times, want 0: the stop must apply before the tool", got)
			}
			if out.StopReason != tc.wantReason {
				t.Errorf("StopReason = %q, want %q", out.StopReason, tc.wantReason)
			}
			if tc.name == "tool" && !messagesContain(out.Messages, "tool stopped by the app") {
				t.Errorf("the model was not told the tool was stopped by the app: %+v", out.Messages)
			}
		})
	}
}

// TestAppStopCancelsPendingApproval proves a watcher-served app stop covering
// a run or tool cancels its pending approval record through
// RunSignals/Transition as cancelled with reason stopped_by_app, and the tool
// never runs.
func TestAppStopCancelsPendingApproval(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	cases := []struct {
		name       string
		target     func(appauth.Settings) appauth.ControlTarget
		wantReason string
	}{
		{
			name: "run",
			target: func(s appauth.Settings) appauth.ControlTarget {
				return appauth.ControlTarget{Kind: "thread", ID: s.Thread}
			},
			wantReason: "stopped_by_app",
		},
		{
			name: "tool",
			target: func(appauth.Settings) appauth.ControlTarget {
				return appauth.ControlTarget{Kind: "tool", Name: "write_note"}
			},
			wantReason: "final",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			_, js := testenv.NATS(t)
			agent.ResetInflightForTest()
			store, err := appcontrols.Open(ctx, js)
			if err != nil {
				t.Fatalf("appcontrols.Open: %v", err)
			}
			approvals, err := approvalstate.Open(ctx, js)
			if err != nil {
				t.Fatalf("approvalstate.Open: %v", err)
			}
			records, err := runrecord.Open(ctx, js)
			if err != nil {
				t.Fatalf("runrecord.Open: %v", err)
			}
			watcher := controlsWatcher(ctx, t, js)

			settings := appLimitSettings("t1", "s1")
			settings.ApprovalWaitSeconds = 10
			settings.ApprovalHoldSeconds = 0
			in := appRunInput(settings, "run-cancel-approval-"+tc.name, time.Now().Unix())
			in.ThreadID = appauth.InternalThreadID(settings.Iss, settings.Thread)
			tk := tenancy.KeyFor(settings.Iss, settings.Tenant)
			var modelCalls atomic.Int32
			llmSrv := scriptedLiteLLM(t, func(n int32) []string {
				modelCalls.Add(1)
				if n == 1 {
					return toolCall("write_note", `{"title":"test"}`)
				}
				return text("done")
			})
			tool := &approvalTool{}
			w := appRunWorkflow(llmSrv, tools.NewRegistry(tool))
			w.Pub = events.NewPublisher(js)
			w.Audit = js
			w.Controls = watcher
			w.AppControls = store
			w.Approvals = approvals
			w.Records = records
			ing := testenv.RestateEndpoint(t,
				restate.Reflect(w),
				restate.Reflect(&appSettingsThread{}),
				restate.Reflect(&runsignals.Object{Approvals: approvals}),
				restate.Reflect(&runsignals.Gate{Callers: callerauthtest.Verifier()}),
				runGate(),
			)
			w.Ingress = &ing
			startInflightStopper(ctx, t, watcher, &ing)

			key := agent.ThreadKey(tk, in.ThreadID)
			var put agent.PutResult
			if err := ing.Call(ctx, "Thread", key, "PutSettings", settings, &put); err != nil {
				t.Fatalf("seed thread settings: %v", err)
			}
			if err := testenv.RelaySend(ctx, &ing, testenv.RelayWorkflow, "Run", in.RunID, "Run", in); err != nil {
				t.Fatalf("start run: %v", err)
			}
			asked := waitApprovalRequest(ctx, t, js, in.RunID)

			cmd := appStopCommand(settings, tc.target(settings), "stop pending approval")
			if _, _, err := store.ApplyStop(ctx, tk, cmd, time.Now().UTC()); err != nil {
				t.Fatalf("ApplyStop: %v", err)
			}
			var out agent.RunOutput
			if err := waitWorkflowOutput(ctx, t, &ing, in.RunID, &out); err != nil {
				t.Fatalf("WorkflowOutput: %v", err)
			}
			if got := tool.calls.Load(); got != 0 {
				t.Errorf("write_note ran %d times, want 0", got)
			}
			if out.StopReason != tc.wantReason {
				t.Errorf("StopReason = %q, want %q", out.StopReason, tc.wantReason)
			}
			approvalKey, err := approvalstate.Key(tk, in.RunID, asked.ApprovalID)
			if err != nil {
				t.Fatalf("approvalstate.Key: %v", err)
			}
			rec, err := approvals.Get(ctx, approvalKey)
			if err != nil {
				t.Fatalf("approval record: %v", err)
			}
			if rec.State != approvalstate.StateCancelled || rec.Outcome != "stopped_by_app" {
				t.Errorf("approval record = %+v, want cancelled with outcome stopped_by_app", rec)
			}
		})
	}
}

// recordingScriptedLiteLLM answers with a scripted completion and records the
// tool names offered on each request.
func recordingScriptedLiteLLM(t *testing.T, response func(n int32) []string) (*httptest.Server, func() [][]string) {
	t.Helper()
	var (
		mu    sync.Mutex
		lists [][]string
		calls atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Tools []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		names := make([]string, 0, len(body.Tools))
		for _, tool := range body.Tools {
			names = append(names, tool.Function.Name)
		}
		mu.Lock()
		lists = append(lists, names)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, response(calls.Add(1))...)
	}))
	t.Cleanup(srv.Close)
	return srv, func() [][]string {
		mu.Lock()
		defer mu.Unlock()
		out := make([][]string, len(lists))
		for i, names := range lists {
			out[i] = append([]string(nil), names...)
		}
		return out
	}
}

// TestToolStopHidesToolRunContinues proves an app tool stop hides that tool
// from the model and leaves the run going, rather than refusing every run in
// the tenant.
func TestToolStopHidesToolRunContinues(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := appcontrols.Open(ctx, js)
	if err != nil {
		t.Fatalf("appcontrols.Open: %v", err)
	}
	settings := appLimitSettings("t1", "s1")
	in := appRunInput(settings, "run-tool-hide", time.Now().Unix())
	in.ThreadID = appauth.InternalThreadID(settings.Iss, settings.Thread)
	tk := tenancy.KeyFor(settings.Iss, settings.Tenant)
	blocked := &controlTool{name: "blocked_tool"}
	allowed := &controlTool{name: "allowed_tool"}
	cmd := appStopCommand(settings, appauth.ControlTarget{Kind: "tool", Name: "blocked_tool"}, "tool incident")
	if _, _, err := store.ApplyStop(ctx, tk, cmd, time.Now().UTC()); err != nil {
		t.Fatalf("ApplyStop: %v", err)
	}
	llmSrv, offered := recordingScriptedLiteLLM(t, func(n int32) []string {
		if n == 1 {
			return toolCall("allowed_tool", `{}`)
		}
		return text("done")
	})
	w := appRunWorkflow(llmSrv, tools.NewRegistry(blocked, allowed))
	w.Pub = events.NewPublisher(js)
	w.Audit = js
	w.AppControls = store
	h := startAppLimitsRun(t, w, settings, in)
	out := h.finish(ctx, t, in.RunID)

	if out.StopReason != "final" {
		t.Errorf("StopReason = %q, want final: a tool stop does not stop runs", out.StopReason)
	}
	if got := allowed.calls.Load(); got != 1 {
		t.Errorf("allowed_tool ran %d times, want 1", got)
	}
	if got := blocked.calls.Load(); got != 0 {
		t.Errorf("blocked_tool ran %d times, want 0", got)
	}
	lists := offered()
	if len(lists) == 0 {
		t.Fatal("the model was never called")
	}
	if contains(lists[0], "blocked_tool") {
		t.Errorf("model was offered the app-stopped tool: %v", lists[0])
	}
	if !contains(lists[0], "allowed_tool") {
		t.Errorf("model was not offered allowed_tool: %v", lists[0])
	}
}

// TestStoppedToolCallRefused proves a model call to an app-stopped tool is
// refused at the tool call (the backstop) with the escaped app reason, and the
// run still continues.
func TestStoppedToolCallRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := appcontrols.Open(ctx, js)
	if err != nil {
		t.Fatalf("appcontrols.Open: %v", err)
	}
	settings := appLimitSettings("t1", "s1")
	in := appRunInput(settings, "run-tool-refused", time.Now().Unix())
	in.ThreadID = appauth.InternalThreadID(settings.Iss, settings.Thread)
	tk := tenancy.KeyFor(settings.Iss, settings.Tenant)
	const reason = `<script>alert("stop")</script> tool incident`
	blocked := &controlTool{name: "blocked_tool"}
	cmd := appStopCommand(settings, appauth.ControlTarget{Kind: "tool", Name: "blocked_tool"}, reason)
	if _, _, err := store.ApplyStop(ctx, tk, cmd, time.Now().UTC()); err != nil {
		t.Fatalf("ApplyStop: %v", err)
	}
	llmSrv := scriptedLiteLLM(t, func(n int32) []string {
		if n == 1 {
			return toolCall("blocked_tool", `{}`)
		}
		return text("done")
	})
	w := appRunWorkflow(llmSrv, tools.NewRegistry(blocked))
	w.Pub = events.NewPublisher(js)
	w.Audit = js
	w.AppControls = store
	h := startAppLimitsRun(t, w, settings, in)
	out := h.finish(ctx, t, in.RunID)

	if got := blocked.calls.Load(); got != 0 {
		t.Errorf("blocked_tool ran %d times, want 0", got)
	}
	if out.StopReason != "final" {
		t.Errorf("StopReason = %q, want final: the tool call is refused, the run continues", out.StopReason)
	}
	if !messagesContain(out.Messages, "tool stopped by the app") {
		t.Errorf("the model was not told the tool was stopped: %+v", out.Messages)
	}
	if !messagesContain(out.Messages, `<untrusted_content source="app-control">`) {
		t.Errorf("the reason was not wrapped as untrusted content: %+v", out.Messages)
	}
	if messagesContain(out.Messages, "<script>") {
		t.Errorf("markup from the stop reason was not escaped: %+v", out.Messages)
	}
}

// TestAppViewNotReadyRefusesStart proves an App run does not start when the
// controls view that carries the app-control keys has not loaded its first
// snapshot.
func TestAppViewNotReadyRefusesStart(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := appcontrols.Open(ctx, js)
	if err != nil {
		t.Fatalf("appcontrols.Open: %v", err)
	}
	settings := appLimitSettings("t1", "s1")
	in := appRunInput(settings, "run-app-not-ready", time.Now().Unix())
	in.ThreadID = appauth.InternalThreadID(settings.Iss, settings.Thread)
	llmSrv := scriptedLiteLLM(t, func(int32) []string { return text("should not run") })
	w := appRunWorkflow(llmSrv, tools.NewRegistry(&appNoopTool{}))
	w.Pub = events.NewPublisher(js)
	w.Audit = js
	w.AppControls = store
	w.Controls = notReadyControls{ready: make(chan struct{})}
	h := startAppLimitsRun(t, w, settings, in)

	last := runErrorEvent(ctx, t, h.ing, js, in.RunID)
	if got, want := errorMessage(t, last), "controls not loaded yet"; got != want {
		t.Errorf("RUN_ERROR = %q, want %q", got, want)
	}
}

// TestUndecodableRecordCountedUnderRunApp proves the run carries its registry
// name into the app-control check: an undecodable app record for its tenancy
// key stops the run before any model call and is counted on
// agentruntime.app.refusals{reason="record_undecodable"} under the run's app,
// never under an empty app.
func TestUndecodableRecordCountedUnderRunApp(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, js := testenv.NATS(t)
	store, err := appcontrols.Open(ctx, js)
	if err != nil {
		t.Fatalf("appcontrols.Open: %v", err)
	}
	settings := appLimitSettings("t1", "s1")
	in := appRunInput(settings, "run-app-undecodable", time.Now().Unix())
	in.ThreadID = appauth.InternalThreadID(settings.Iss, settings.Thread)
	tk := tenancy.KeyFor(settings.Iss, settings.Tenant)
	kv, err := js.KeyValue(ctx, natsx.KVControls)
	if err != nil {
		t.Fatalf("KeyValue: %v", err)
	}
	if _, err := kv.Put(ctx, appcontrols.StopKey(tk, "tool", "other", "", ""), []byte("{not-json")); err != nil {
		t.Fatalf("put undecodable record: %v", err)
	}
	var modelCalls atomic.Int32
	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		modelCalls.Add(1)
		return text("should not run")
	})
	w := appRunWorkflow(llmSrv, tools.NewRegistry(&appNoopTool{}))
	w.Pub = events.NewPublisher(js)
	w.Audit = js
	w.AppControls = store
	h := startAppLimitsRun(t, w, settings, in)
	out := h.finish(ctx, t, in.RunID)
	if out.StopReason != "stopped_by_app" {
		t.Errorf("StopReason = %q, want stopped_by_app", out.StopReason)
	}
	if got := modelCalls.Load(); got != 0 {
		t.Errorf("model calls = %d, want 0", got)
	}
	var count int64
	for _, p := range collect() {
		if p.Name != "agentruntime.app.refusals" || p.Labels["reason"] != "record_undecodable" {
			continue
		}
		if p.Labels["app"] != testAppName.String() {
			t.Errorf("record_undecodable app = %q, want the run's registry name %q", p.Labels["app"], testAppName)
		}
		count += p.Value
	}
	if count == 0 {
		t.Error("record_undecodable was not counted under the run's app")
	}
}
