package agent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	restate "github.com/restatedev/sdk-go"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// startTelemetryRun starts one legacy run against a scripted model and returns
// its run id. Telemetry must already be installed by the caller.
func startTelemetryRun(t *testing.T, script func(int32) []string, prompt string, registered ...tools.Tool) string {
	t.Helper()
	if testing.Short() {
		t.Skip("run telemetry test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)

	llmSrv := scriptedLiteLLM(t, script)
	_, js := testenv.NATS(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: tools.NewRegistry(registered...),
		Pub:      events.NewPublisher(js),
		Audit:    js,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
	)
	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send",
		withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages(prompt), AppName: telemetryTestApp(t)}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	return send.RunID
}

// telemetryTestApp is the registry name the gateway would copy onto the run:
// the dev issuer's.
func telemetryTestApp(t *testing.T) telemetry.AppName {
	t.Helper()
	app, err := telemetry.NewAppName("dev")
	if err != nil {
		t.Fatalf("NewAppName: %v", err)
	}
	return app
}

// TestRunSpanTree checks the run -> run.step -> llm.chat / tool.call tree and
// the run span's identity attributes.
func TestRunSpanTree(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	restore := telemetry.InstallTestExporter(exp)
	t.Cleanup(restore)

	runID := startTelemetryRun(t, func(n int32) []string {
		if n == 1 {
			return toolCall("no_such_tool", `{}`)
		}
		return withUsage(text("done"))
	}, "hello")

	spans := exp.GetSpans()
	var runSpans []tracetest.SpanStub
	steps := map[trace.SpanID]tracetest.SpanStub{}
	for _, s := range spans {
		switch s.Name {
		case "run":
			runSpans = append(runSpans, s)
		case "run.step":
			steps[s.SpanContext.SpanID()] = s
		}
	}
	if len(runSpans) != 1 {
		t.Fatalf("run spans = %d, want 1", len(runSpans))
	}
	run := runSpans[0]
	if got := stringAttr(run, telemetry.AttrRunID); got != runID {
		t.Errorf("run %s = %q, want %q", telemetry.AttrRunID, got, runID)
	}
	if got := stringAttr(run, telemetry.AttrOutcome); got != string(telemetry.OutcomeFinal) {
		t.Errorf("run %s = %q, want %q", telemetry.AttrOutcome, got, telemetry.OutcomeFinal)
	}
	if got := stringAttr(run, telemetry.AttrCorrelationID); got != runID {
		t.Errorf("run %s = %q, want the event correlation id %q", telemetry.AttrCorrelationID, got, runID)
	}

	if len(steps) != 2 {
		t.Fatalf("run.step spans = %d, want one per model step (2)", len(steps))
	}
	for id, step := range steps {
		if step.Parent.SpanID() != run.SpanContext.SpanID() {
			t.Errorf("run.step %s parent = %s, want run %s", id, step.Parent.SpanID(), run.SpanContext.SpanID())
		}
	}

	chats := 0
	usageSeen := false
	for _, s := range spans {
		switch s.Name {
		case "llm.chat":
			chats++
			if _, ok := steps[s.Parent.SpanID()]; !ok {
				t.Errorf("llm.chat parent = %s, want a run.step", s.Parent.SpanID())
			}
			if in, ok := intAttr(s, "gen_ai.usage.input_tokens"); ok && in == 10 {
				usageSeen = true
			}
		case "tool.call":
			if _, ok := steps[s.Parent.SpanID()]; !ok {
				t.Errorf("tool.call parent = %s, want a run.step", s.Parent.SpanID())
			}
			// The model named an unregistered tool: its name is the model's
			// free text, so only the kind is exported.
			if got := stringAttr(s, telemetry.AttrToolName); got != "" {
				t.Errorf("tool.call %s = %q for an unknown tool, want none", telemetry.AttrToolName, got)
			}
			if got := stringAttr(s, telemetry.AttrToolKind); got != string(telemetry.ToolKindOther) {
				t.Errorf("tool.call %s = %q, want %q", telemetry.AttrToolKind, got, telemetry.ToolKindOther)
			}
		}
	}
	if chats != 2 {
		t.Errorf("llm.chat spans = %d, want 2", chats)
	}
	if !usageSeen {
		t.Error("no llm.chat span carried gen_ai.usage.input_tokens from the response")
	}
	toolsSeen := 0
	for _, s := range spans {
		if s.Name == "tool.call" {
			toolsSeen++
		}
	}
	if toolsSeen != 1 {
		t.Errorf("tool.call spans = %d, want 1", toolsSeen)
	}
}

func stringAttr(s tracetest.SpanStub, key string) string {
	for _, kv := range s.Attributes {
		if string(kv.Key) == key {
			return kv.Value.AsString()
		}
	}
	return ""
}

func intAttr(s tracetest.SpanStub, key string) (int64, bool) {
	for _, kv := range s.Attributes {
		if string(kv.Key) == key {
			return kv.Value.AsInt64(), true
		}
	}
	return 0, false
}

// TestRunSpanNoContent proves prompts and tool arguments never leave through
// exported span attributes, span events or status descriptions.
func TestRunSpanNoContent(t *testing.T) {
	const prompt = "CANARY-PROMPT-7"
	const arg = "CANARY-ARG-7"

	exp := tracetest.NewInMemoryExporter()
	restore := telemetry.InstallTestExporter(exp)
	t.Cleanup(restore)

	_ = startTelemetryRun(t, func(n int32) []string {
		if n == 1 {
			return toolCall("no_such_tool", `{"value":"`+arg+`"}`)
		}
		return text("done")
	}, prompt)

	for _, s := range exp.GetSpans() {
		checkNoCanary(t, s.Name, prompt)
		checkNoCanary(t, s.Name, arg)
		for _, kv := range s.Attributes {
			checkNoCanary(t, kv.Value.String(), prompt)
			checkNoCanary(t, kv.Value.String(), arg)
		}
		for _, ev := range s.Events {
			checkNoCanary(t, ev.Name, prompt)
			checkNoCanary(t, ev.Name, arg)
			for _, kv := range ev.Attributes {
				checkNoCanary(t, kv.Value.String(), prompt)
				checkNoCanary(t, kv.Value.String(), arg)
			}
		}
		checkNoCanary(t, s.Status.Description, prompt)
		checkNoCanary(t, s.Status.Description, arg)
	}
}

func checkNoCanary(t *testing.T, got, canary string) {
	t.Helper()
	if strings.Contains(got, canary) {
		t.Errorf("exported span data contains %q: %q", canary, got)
	}
}

// TestRunMetrics checks the run and model-call counters after one completed
// run.
func TestRunMetrics(t *testing.T) {
	collect, restoreMeter := telemetry.InstallTestMetricReader()
	t.Cleanup(restoreMeter)

	const modelCalls = 2
	_ = startTelemetryRun(t, func(n int32) []string {
		if n == 1 {
			return toolCall("no_such_tool", `{}`)
		}
		return text("done")
	}, "hello")

	var finalRuns, totalCalls int64
	for _, p := range collect() {
		for k, v := range p.Labels {
			if telemetry.LooksLikeID(v) {
				t.Errorf("%s label %s=%q looks like an id", p.Name, k, v)
			}
		}
		switch p.Name {
		case "agentruntime.runs":
			if p.Labels["outcome"] == string(telemetry.OutcomeFinal) && p.Labels["app"] == "dev" {
				finalRuns += p.Value
			}
		case "agentruntime.model.calls":
			totalCalls += p.Value
		}
	}
	if finalRuns != 1 {
		t.Errorf("agentruntime.runs{outcome=final,app=dev} = %d, want 1", finalRuns)
	}
	if totalCalls != modelCalls {
		t.Errorf("agentruntime.model.calls = %d, want %d", totalCalls, modelCalls)
	}
}

// idTool is an MCP-kind tool whose model-facing name embeds a connection id,
// the shape a qualified MCP tool name takes.
type idTool struct{ name string }

func (t idTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: t.name, Description: "test tool", Parameters: json.RawMessage(`{"type":"object"}`)}
}
func (idTool) Kind() tools.Kind { return tools.KindMCP }
func (idTool) Approval() bool   { return false }
func (idTool) Invoke(context.Context, tools.Env, json.RawMessage) (tools.Result, error) {
	return tools.Result{Content: "ok"}, nil
}

// TestToolTelemetryCarriesNoIDs runs an MCP tool whose name carries a
// connection id and a builtin tool, then checks that no metric data point has
// an id-shaped label value, that the MCP tool.call span exports only its kind,
// and that the builtin's allow-listed name is exported.
func TestToolTelemetryCarriesNoIDs(t *testing.T) {
	const mcpName = "mcp_con_01J9ZQ3W4X5Y6Z7A8B9C0D1E2F_search"

	exp := tracetest.NewInMemoryExporter()
	restore := telemetry.InstallTestExporter(exp)
	t.Cleanup(restore)
	collect, restoreMeter := telemetry.InstallTestMetricReader()
	t.Cleanup(restoreMeter)

	var plan tools.Tool
	for _, b := range tools.Builtins() {
		if b.Spec().Name == "update_plan" {
			plan = b
		}
	}
	if plan == nil {
		t.Fatal("no update_plan builtin")
	}
	runID := startTelemetryRun(t, func(n int32) []string {
		switch n {
		case 1:
			return toolCall(mcpName, `{}`)
		case 2:
			return toolCall("update_plan", `{"items":[]}`)
		}
		return text("done")
	}, "hello", idTool{name: mcpName}, plan)

	var kinds []string
	for _, s := range exp.GetSpans() {
		for _, kv := range s.Attributes {
			if kv.Key == telemetry.AttrRunID || kv.Key == telemetry.AttrCorrelationID {
				continue
			}
			if v := kv.Value.String(); strings.Contains(v, "con_") {
				t.Errorf("span %s %s = %q carries a connection id", s.Name, kv.Key, v)
			}
		}
		if s.Name != "tool.call" {
			continue
		}
		kind := stringAttr(s, telemetry.AttrToolKind)
		kinds = append(kinds, kind)
		name := stringAttr(s, telemetry.AttrToolName)
		switch kind {
		case string(telemetry.ToolKindMCP):
			if name != "" {
				t.Errorf("mcp tool.call %s = %q, want none", telemetry.AttrToolName, name)
			}
		case string(telemetry.ToolKindBuiltin):
			if name != "update_plan" {
				t.Errorf("builtin tool.call %s = %q, want update_plan", telemetry.AttrToolName, name)
			}
		}
	}
	slices.Sort(kinds)
	if want := []string{"builtin", "mcp"}; !slices.Equal(kinds, want) {
		t.Errorf("tool.call kinds = %v, want %v", kinds, want)
	}

	points := collect()
	toolCalls := map[string]int64{}
	for _, p := range points {
		for k, v := range p.Labels {
			if telemetry.LooksLikeID(v) || v == runID {
				t.Errorf("%s label %s=%q looks like an id", p.Name, k, v)
			}
		}
		if p.Name == "agentruntime.tool.calls" {
			toolCalls[p.Labels["tool_kind"]] += p.Value
			for k, v := range p.Labels {
				if k != "tool_kind" && k != "outcome" && k != "app" {
					t.Errorf("agentruntime.tool.calls has label %q", k)
				}
				// The app label is the registry name the run carries (TEL-1).
				if k == "app" && v != "dev" {
					t.Errorf("agentruntime.tool.calls app = %q, want the registry name dev", v)
				}
			}
		}
	}
	if toolCalls["mcp"] != 1 || toolCalls["builtin"] != 1 || len(toolCalls) != 2 {
		t.Errorf("agentruntime.tool.calls by tool_kind = %v, want mcp=1 builtin=1", toolCalls)
	}
}

// lockedBuffer is a log sink the SDK's goroutines and the test share.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *lockedBuffer) lines(t *testing.T) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(b.buf.Bytes()), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var fields map[string]any
		if err := json.Unmarshal(line, &fields); err != nil {
			t.Fatalf("decode log line %q: %v", line, err)
		}
		out = append(out, fields)
	}
	return out
}

// TestRunLogsCarryTraceContext proves the log lines of a traced run, ours and
// the Restate SDK's, carry the run's trace_id, span_id and correlation_id, and
// that no line carries a key outside the log allow-list or the prompt.
func TestRunLogsCarryTraceContext(t *testing.T) {
	const prompt = "CANARY-PROMPT-LOG-3"
	exp := tracetest.NewInMemoryExporter()
	restore := telemetry.InstallTestExporter(exp)
	t.Cleanup(restore)
	sink := &lockedBuffer{}
	prev := slog.Default()
	// The Restate server built by startTelemetryRun captures the default
	// handler, so it must be installed first.
	slog.SetDefault(slog.New(telemetry.NewLogHandler(slog.NewJSONHandler(sink, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	t.Cleanup(func() { slog.SetDefault(prev) })

	runID := startTelemetryRun(t, func(int32) []string { return withUsage(text("done")) }, prompt)

	var runSpan, stepSpan tracetest.SpanStub
	for _, s := range exp.GetSpans() {
		switch s.Name {
		case "run":
			runSpan = s
		case "run.step":
			stepSpan = s
		}
	}
	if !runSpan.SpanContext.IsValid() || !stepSpan.SpanContext.IsValid() {
		t.Fatalf("missing run or run.step span")
	}
	traceID := runSpan.SpanContext.TraceID().String()

	base := map[string]bool{"time": true, "level": true, "msg": true, "trace_id": true, "span_id": true}
	// This is a legacy run: its correlation_id is its run id, which (R3
	// Task 16h) leaves on DEBUG lines only. Its INFO lines are found by the
	// run's trace_id and must carry neither the run id nor the
	// correlation_id; its DEBUG lines carry the correlation_id.
	seen := map[string]map[string]any{}
	debugCorrelated := false
	// runLog writes each line once at INFO, without ids, and (DEBUG enabled
	// here) one DEBUG line with only the ids.
	infoCount, debugCount := map[string]int{}, map[string]int{}
	for _, fields := range sink.lines(t) {
		for key, value := range fields {
			if !base[key] && !telemetry.Allowed(telemetry.SignalLogs, key) {
				t.Errorf("log line carries disallowed key %q: %v", key, fields)
			}
			if s, ok := value.(string); ok && strings.Contains(s, prompt) {
				t.Errorf("log line carries the prompt: %v", fields)
			}
		}
		if fields["level"] == "DEBUG" {
			debugCorrelated = debugCorrelated || fields["correlation_id"] == runID
			if fields["run"] == runID {
				msg, _ := fields["msg"].(string)
				debugCount[msg]++
				if _, extra := fields[telemetry.AttrOutcome]; extra {
					t.Errorf("the DEBUG id line repeats the INFO line's attributes: %v", fields)
				}
			}
			continue
		}
		if fields["trace_id"] != traceID {
			continue
		}
		if _, ok := fields["correlation_id"]; ok {
			t.Errorf("an INFO-or-above line of the legacy run carries correlation_id: %v", fields)
		}
		msg, _ := fields["msg"].(string)
		infoCount[msg]++
		if _, dup := seen[msg]; !dup {
			seen[msg] = fields
		}
		if got := fields["trace_id"]; got != traceID {
			t.Errorf("%q trace_id = %v, want the run's %s", msg, got, traceID)
		}
	}

	want := map[string]string{
		"run started":                       runSpan.SpanContext.SpanID().String(),
		"run step started":                  stepSpan.SpanContext.SpanID().String(),
		"run step finished":                 stepSpan.SpanContext.SpanID().String(),
		"run finished":                      runSpan.SpanContext.SpanID().String(),
		"Invocation completed successfully": runSpan.SpanContext.SpanID().String(),
	}
	for msg, spanID := range want {
		fields, ok := seen[msg]
		if !ok {
			t.Errorf("no %q line in the run's trace %s", msg, traceID)
			continue
		}
		if got := fields["span_id"]; got != spanID {
			t.Errorf("%q span_id = %v, want %s", msg, got, spanID)
		}
	}
	if f := seen["run finished"]; f != nil {
		// R3 Task 16h: the INFO line carries no run id or at_ key; it
		// correlates through correlation_id (checked above) and trace_id.
		if _, named := f["run"]; named || f["at"] != nil || f[telemetry.AttrOutcome] != string(telemetry.OutcomeFinal) {
			t.Errorf("run finished = %v, want outcome %s and no run or at", f, telemetry.OutcomeFinal)
		}
	}
	for _, msg := range []string{"run started", "run finished"} {
		if infoCount[msg] != 1 || debugCount[msg] != 1 {
			t.Errorf("%q written %d time(s) at INFO and %d at DEBUG with the run id, want once each", msg, infoCount[msg], debugCount[msg])
		}
	}
	if !debugCorrelated {
		t.Errorf("no DEBUG line carries the run's correlation_id %s", runID)
	}
	if f := seen["run step finished"]; f != nil && f[telemetry.AttrStep] == nil {
		t.Errorf("run step finished has no %s: %v", telemetry.AttrStep, f)
	}
}
