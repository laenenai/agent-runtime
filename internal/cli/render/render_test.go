package render_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/cli/render"
	"github.com/laenenai/agent-runtime/internal/events"
)

// base is the instant every test event is relative to, so the RUN_FINISHED
// duration is a readable constant.
var base = time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

// event builds one wire event. payload is raw JSON; "" means no payload.
func event(t events.Type, stepID, attempt string, at time.Duration, payload string) *v1.RunEvent {
	return &v1.RunEvent{
		Type:        string(t),
		StepId:      stepID,
		Attempt:     attempt,
		PayloadJson: payload,
		Ts:          timestamppb.New(base.Add(at)),
	}
}

// renderRun feeds events through a renderer and returns what it wrote.
func renderRun(t *testing.T, evs []*v1.RunEvent, opts render.Options) (string, *render.Renderer) {
	t.Helper()
	var b strings.Builder
	rd := render.New(&b, opts)
	for _, e := range evs {
		rd.Event(e)
	}
	return b.String(), rd
}

// requireGolden compares got with testdata/<name>.golden.
func requireGolden(t *testing.T, got, name string) {
	t.Helper()
	path := filepath.Join("testdata", name+".golden")
	// #nosec G304 -- name is a literal in this file, not external input.
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if got != string(want) {
		t.Errorf("output mismatch\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

// happyPath is two model steps that activate a skill, show a plan, run python
// and answer.
func happyPath() []*v1.RunEvent {
	return []*v1.RunEvent{
		event(events.StepStarted, "m1", "a1", 0, ""),
		event(events.TextMessageStart, "m1", "a1", 100*time.Millisecond, ""),
		event(events.TextMessageContent, "m1", "a1", 200*time.Millisecond, `{"delta":"I'll load the CSV first."}`),
		event(events.TextMessageEnd, "m1", "a1", 300*time.Millisecond, ""),
		event(events.ToolCallStart, "m1", "", 400*time.Millisecond, `{"tool_call_id":"c1","name":"activate_skill"}`),
		event(events.ToolCallEnd, "m1", "", 500*time.Millisecond, `{"tool_call_id":"c1"}`),
		event(events.ToolCallResult, "m1", "", 600*time.Millisecond,
			`{"tool_call_id":"c1","content":"<skill name=\"data-analyst\">load a csv</skill>"}`),
		event(events.StateSnapshot, "m1", "", 700*time.Millisecond,
			`{"plan":[{"title":"load","status":"done"},{"title":"chart","status":"in_progress"},{"title":"report","status":"pending"}]}`),
		event(events.ToolCallStart, "m1", "", 800*time.Millisecond, `{"tool_call_id":"c2","name":"python"}`),
		event(events.ToolCallEnd, "m1", "", 900*time.Millisecond, `{"tool_call_id":"c2"}`),
		event(events.ToolCallResult, "m1", "", time.Second,
			`{"tool_call_id":"c2","content":"exit_code: 0\n--- stdout ---\nregion rows\nnorth 250\n--- stderr ---\n"}`),
		event(events.StepStarted, "m2", "a2", 2*time.Second, ""),
		event(events.TextMessageStart, "m2", "a2", 2100*time.Millisecond, ""),
		event(events.TextMessageContent, "m2", "a2", 2200*time.Millisecond,
			`{"delta":"north=250, south=250, east=250, west=250"}`),
		event(events.TextMessageEnd, "m2", "a2", 2300*time.Millisecond, ""),
		event(events.RunFinished, "", "", 3*time.Second, `{"final":"north=250, south=250, east=250, west=250"}`),
	}
}

func TestRenderHappyPath(t *testing.T) {
	t.Parallel()
	got, rd := renderRun(t, happyPath(), render.Options{})
	requireGolden(t, got, "happy_path")

	steps, finished, errMsg := rd.Summary()
	if steps != 2 {
		t.Errorf("steps = %d, want 2", steps)
	}
	if !finished {
		t.Error("finished = false, want true")
	}
	if errMsg != "" {
		t.Errorf("errMsg = %q, want empty", errMsg)
	}
}

func TestRenderToolResultTruncated(t *testing.T) {
	t.Parallel()
	e := []*v1.RunEvent{
		event(events.ToolCallStart, "m1", "", 0, `{"tool_call_id":"c1","name":"python"}`),
		event(events.ToolCallResult, "m1", "", time.Second,
			`{"tool_call_id":"c1","content":"exit_code: 0\n--- stdout ---\nline 1\nline 2\nline 3\nline 4\nline 5\nline 6\nline 7\nline 8\nline 9\nline 10\n--- stderr ---\n"}`),
	}
	got, _ := renderRun(t, e, render.Options{})
	requireGolden(t, got, "tool_result_truncated")

	const want = "    … 7 more lines"
	if !strings.Contains(got, want) {
		t.Errorf("output lacks %q:\n%s", want, got)
	}
}

func TestRenderRunError(t *testing.T) {
	t.Parallel()
	e := []*v1.RunEvent{
		event(events.RunError, "", "", time.Second, `{"message":"no sandbox capacity"}`),
	}
	got, rd := renderRun(t, e, render.Options{})
	requireGolden(t, got, "run_error")

	if !strings.Contains(got, "  ✗ run failed: no sandbox capacity") {
		t.Errorf("output lacks the run error:\n%s", got)
	}
	if _, _, errMsg := rd.Summary(); errMsg != "no sandbox capacity" {
		t.Errorf("Summary().errMsg = %q, want %q", errMsg, "no sandbox capacity")
	}
}

func TestRenderRetriedStep(t *testing.T) {
	t.Parallel()
	e := []*v1.RunEvent{
		event(events.StepStarted, "m1", "a1", 0, ""),
		event(events.TextMessageStart, "m1", "a1", 100*time.Millisecond, ""),
		event(events.TextMessageContent, "m1", "a1", 200*time.Millisecond, `{"delta":"Hel"}`),
		event(events.StepStarted, "m1", "a2", 300*time.Millisecond, ""),
		event(events.TextMessageContent, "m1", "a2", 400*time.Millisecond, `{"delta":"Hello"}`),
	}
	got, _ := renderRun(t, e, render.Options{})
	requireGolden(t, got, "retried_step")

	if !strings.Contains(got, "↻ retrying m1") {
		t.Errorf("output lacks the retry marker:\n%s", got)
	}
}

// TestRenderUnexported lists the files the run changed but did not export:
// those are the files the user cannot download.
func TestRenderUnexported(t *testing.T) {
	t.Parallel()
	e := []*v1.RunEvent{
		event(events.StepStarted, "m1", "a1", 0, ""),
		event(events.TextMessageContent, "m1", "a1", 100*time.Millisecond, `{"delta":"done"}`),
		event(events.RunFinished, "", "", time.Second,
			`{"final":"done","unexported":["a.pdf","report.html"]}`),
	}
	got, _ := renderRun(t, e, render.Options{})
	requireGolden(t, got, "unexported")
	if !strings.Contains(got, "  ⚠ not exported: a.pdf, report.html — ask the agent to export them") {
		t.Errorf("output lacks the unexported warning:\n%s", got)
	}
}

// TestRenderApprovalRequest prints the write-approval question with the tool
// and its arguments, and `(auto-approved)` instead of the prompt in --yes mode.
func TestRenderApprovalRequest(t *testing.T) {
	t.Parallel()
	e := []*v1.RunEvent{
		event(events.Custom, "t1-0", "", 0,
			`{"name":"approval.requested","approval_id":"aw-1","tool":"mcp_notes_create","arguments":{"title":"test","body":"hello"},"timeout_sec":600}`),
	}
	got, _ := renderRun(t, e, render.Options{})
	requireGolden(t, got, "approval")

	auto, _ := renderRun(t, e, render.Options{AutoApprove: true})
	if !strings.Contains(auto, "(auto-approved)") {
		t.Errorf("auto-approve output lacks the marker:\n%s", auto)
	}
	if strings.Contains(auto, "[y/N]") {
		t.Errorf("auto-approve output still asks:\n%s", auto)
	}
}

// TestRenderApprovalDouble prints the typed-phrase prompt a destructive tool
// needs, and proves --yes alone does not treat it as approved.
func TestRenderApprovalDouble(t *testing.T) {
	t.Parallel()
	e := []*v1.RunEvent{
		event(events.Custom, "t1-0", "", 0,
			`{"name":"approval.requested","approval_id":"aw-2","tool":"mcp_notes_delete","level":"double","phrase":"delete 7","arguments":{"id":"7"},"args":{"id":"7"},"args_sha256":"abc","timeout_sec":600}`),
	}
	got, _ := renderRun(t, e, render.Options{})
	requireGolden(t, got, "approval_double")

	auto, _ := renderRun(t, e, render.Options{AutoApprove: true})
	if strings.Contains(auto, "[y/N]") || strings.Contains(auto, "to confirm") {
		t.Errorf("--yes prompted for a destructive action:\n%s", auto)
	}
	if !strings.Contains(auto, "not auto-approved") {
		t.Errorf("--yes output does not say the destructive action was not approved:\n%s", auto)
	}

	destructive, _ := renderRun(t, e, render.Options{AutoApprove: true, AutoApproveDestructive: true})
	if !strings.Contains(destructive, "(auto-approved)") {
		t.Errorf("--yes-destructive output lacks the auto-approval marker:\n%s", destructive)
	}
}

// TestRenderControlApplied proves a control.applied event is rendered as the
// operator's stop, with the switch's name and reason.
func TestRenderControlApplied(t *testing.T) {
	t.Parallel()
	e := []*v1.RunEvent{
		event(events.Custom, "m1", "", time.Second,
			`{"name":"control.applied","kind":"tool","target":"python","scope":"tenant","reason":"INC-2041 duplicate bookings"}`),
	}
	got, _ := renderRun(t, e, render.Options{})
	requireGolden(t, got, "control_applied")
	if !strings.Contains(got, "⛔ python stopped by an operator: INC-2041 duplicate bookings") {
		t.Errorf("output lacks the control marker:\n%s", got)
	}
}

func TestRenderNoColorHasNoANSI(t *testing.T) {
	t.Parallel()
	got, _ := renderRun(t, happyPath(), render.Options{Color: false})
	if strings.Contains(got, "\x1b[") {
		t.Errorf("colour-free output contains ANSI escapes:\n%q", got)
	}
}

func TestRenderVerboseShowsArgsAndSandboxOutput(t *testing.T) {
	t.Parallel()
	e := []*v1.RunEvent{
		event(events.ToolCallStart, "m1", "", 0, `{"tool_call_id":"c1","name":"python"}`),
		event(events.ToolCallArgs, "m1", "", 100*time.Millisecond, `{"tool_call_id":"c1","delta":"{\"code\":\"print(1)\"}"}`),
		event(events.Custom, "m1", "", 200*time.Millisecond,
			`{"name":"sandbox.output","job_id":"r-1","stream":"stdout","data":"1\n"}`),
		event(events.ToolCallResult, "m1", "", 300*time.Millisecond,
			`{"tool_call_id":"c1","content":"exit_code: 0\n--- stdout ---\n1\n--- stderr ---\n"}`),
	}
	got, _ := renderRun(t, e, render.Options{Verbose: true})
	requireGolden(t, got, "verbose")

	for _, want := range []string{`print(1)`, "1\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("verbose output lacks %q:\n%s", want, got)
		}
	}

	// The default mode hides both.
	quiet, _ := renderRun(t, e, render.Options{})
	if strings.Contains(quiet, "print(1)") {
		t.Errorf("default output shows tool arguments:\n%s", quiet)
	}
}
