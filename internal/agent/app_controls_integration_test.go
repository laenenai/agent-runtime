package agent_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/events"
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
			if _, err := store.ApplyStop(ctx, tk, cmd, time.Now().UTC()); err != nil {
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

// TestAppViewNotReadyRefusesStart proves an App run does not start when the
// controls view that carries the Kin keys has not loaded its first snapshot.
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
