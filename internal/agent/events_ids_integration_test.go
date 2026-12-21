package agent_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// assertCausationChain checks the id contract for one run's replayed events.
func assertCausationChain(t *testing.T, evs []events.Event, correlation string) {
	t.Helper()

	var runStarted, firstStep events.Event
	starts := map[string]string{}
	matched := 0
	for _, e := range evs {
		if e.EventID == "" {
			t.Errorf("%s event has an empty event_id", e.Type)
		}
		if e.CorrelationID != correlation {
			t.Errorf("%s event correlation_id = %q, want %q", e.Type, e.CorrelationID, correlation)
		}
		switch e.Type {
		case events.RunStarted:
			if runStarted.EventID == "" {
				runStarted = e
			}
		case events.StepStarted:
			if firstStep.EventID == "" {
				firstStep = e
			}
		case events.ToolCallStart:
			var p struct {
				ToolCallID string `json:"tool_call_id"`
			}
			if json.Unmarshal(e.Payload, &p) == nil {
				starts[p.ToolCallID] = e.EventID
			}
		case events.ToolCallResult:
			var p struct {
				ToolCallID string `json:"tool_call_id"`
			}
			if json.Unmarshal(e.Payload, &p) == nil {
				if want := starts[p.ToolCallID]; want != e.CausationID {
					t.Errorf("TOOL_CALL_RESULT %s causation_id = %q, want its start %q", p.ToolCallID, e.CausationID, want)
				}
				matched++
			}
		}
	}
	if runStarted.EventID == "" {
		t.Fatal("no RUN_STARTED event")
	}
	if runStarted.CausationID != correlation {
		t.Errorf("RUN_STARTED causation_id = %q, want %q", runStarted.CausationID, correlation)
	}
	if firstStep.EventID == "" {
		t.Fatal("no STEP_STARTED event")
	}
	if firstStep.CausationID != runStarted.EventID {
		t.Errorf("first STEP_STARTED causation_id = %q, want RUN_STARTED %q", firstStep.CausationID, runStarted.EventID)
	}
	if matched == 0 {
		t.Error("no TOOL_CALL_RESULT matched a TOOL_CALL_START")
	}
}

// TestCausationChain proves RUN_STARTED is caused by the correlation id, the
// first STEP_STARTED by RUN_STARTED, and a TOOL_CALL_RESULT by its
// TOOL_CALL_START, for a legacy run and for a App thread.
func TestCausationChain(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}

	t.Run("legacy", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		llmSrv := scriptedLiteLLM(t, func(n int32) []string {
			if n == 1 {
				return toolCall("no_such_tool", `{}`)
			}
			return text("done")
		})
		nc, js := testenv.NATS(t)
		w := &agent.RunWorkflow{
			Issuers:  anyIssuer{},
			LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
			Model:    "test-model",
			Models:   []string{"test-model"},
			MaxSteps: 5,
			Registry: tools.NewRegistry(),
			Pub:      events.NewPublisher(js),
			Audit:    js,
		}
		ing := testenv.RestateEndpoint(t,
			restate.Reflect(w),
			restate.Reflect(&agent.ThreadObject{}),
		)
		var send agent.SendOutput
		if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send",
			withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("run a tool")}), &send); err != nil {
			t.Fatalf("Send: %v", err)
		}
		var out agent.RunOutput
		if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
			t.Fatalf("WorkflowOutput: %v", err)
		}
		_ = nc
		evs := replayEvents(ctx, t, js, send.RunID)
		assertCausationChain(t, evs, send.RunID)
	})

	t.Run("app", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		llmSrv := scriptedLiteLLM(t, func(n int32) []string {
			if n == 1 {
				return toolCall("no_such_tool", `{}`)
			}
			return text("done")
		})
		_, js := testenv.NATS(t)
		settings := appLimitSettings("t1", "s1")
		w := &agent.RunWorkflow{
			Issuers:      anyIssuer{},
			LLM:          llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
			Model:        "test-model",
			Models:       []string{"test-model"},
			ModelClasses: map[string]string{"test-model": agent.ModelClassLocal},
			MaxSteps:     5,
			Registry:     tools.NewRegistry(),
			Pub:          events.NewPublisher(js),
			Audit:        js,
		}
		ing := testenv.RestateEndpoint(t,
			restate.Reflect(w),
			restate.Reflect(&appSettingsThread{}),
		)
		key := agent.ThreadKey(tenancy.KeyFor(settings.Iss, settings.Tenant), settings.Thread)
		var put agent.PutResult
		if err := ing.Call(ctx, "Thread", key, "PutSettings", settings, &put); err != nil {
			t.Fatalf("PutSettings: %v", err)
		}
		in := agent.RunInput{
			Tenant:          settings.Tenant,
			TenantKey:       tenancy.KeyFor(settings.Iss, settings.Tenant),
			ThreadID:        settings.Thread,
			RunID:           "krun1",
			Model:           "test-model",
			MJTI:            "msg_test_mjti",
			MessageIAT:      time.Now().Unix(),
			StartLabel:      labels.Label{Level: "internal"},
			StartedSettings: settings,
			AppName:         testAppName,
		}
		if err := testenv.RelaySend(ctx, &ing, testenv.RelayWorkflow, "Run", in.RunID, "Run", in); err != nil {
			t.Fatalf("start run: %v", err)
		}
		var out agent.RunOutput
		if err := waitWorkflowOutput(ctx, t, &ing, in.RunID, &out); err != nil {
			t.Fatalf("WorkflowOutput: %v", err)
		}
		evs := replayEvents(ctx, t, js, in.RunID)
		assertCausationChain(t, evs, "msg_test_mjti")
	})
}

// TestEventIDStableAcrossReplay starts a run whose first model attempt fails so
// Restate retries the model step: the re-published STEP_STARTED keeps the same
// event_id, and distinct events keep distinct ids.
func TestEventIDStableAcrossReplay(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var calls atomic.Int32
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		if calls.Add(1) == 1 {
			http.Error(w, "try again", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE(w, text("done")...)
	}))
	t.Cleanup(llmSrv.Close)

	nc, js := testenv.NATS(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: tools.NewRegistry(),
		Pub:      events.NewPublisher(js),
		Audit:    js,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
	)
	_ = nc
	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send",
		withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("hello")}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	evs := replayEvents(ctx, t, js, send.RunID)

	var starts []events.Event
	byID := map[string]events.Event{}
	republished := 0
	for _, e := range evs {
		if e.Type == events.StepStarted {
			starts = append(starts, e)
		}
		if prev, ok := byID[e.EventID]; ok {
			if prev.Type != e.Type || prev.StepID != e.StepID {
				t.Errorf("event_id %q shared by %s/%s and %s/%s", e.EventID, prev.Type, prev.StepID, e.Type, e.StepID)
			} else {
				republished++
			}
			continue
		}
		byID[e.EventID] = e
	}
	if republished == 0 {
		t.Error("no step event was re-published with the same event_id")
	}
	if len(starts) < 2 {
		t.Fatalf("STEP_STARTED events = %d, want the failed attempt and its retry", len(starts))
	}
	if starts[0].EventID != starts[1].EventID {
		t.Errorf("re-published STEP_STARTED event_id = %q, want %q", starts[1].EventID, starts[0].EventID)
	}
}

// TestAuditRecordIDs proves the run's audit record has event_id run/<run_id>
// and the run's correlation_id.
func TestAuditRecordIDs(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	llmSrv := scriptedLiteLLM(t, func(int32) []string {
		return withUsage(text("done"))
	})
	nc, js := testenv.NATS(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 5,
		Registry: tools.NewRegistry(),
		Audit:    js,
		Pub:      events.NewPublisher(js),
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
	)
	_ = nc
	var send agent.SendOutput
	if err := ing.Call(ctx, "Thread", testThreadKey("t1", "s1"), "Send",
		withTenantKey(testThreadKey("t1", "s1"), agent.SendInput{Tenant: "t1", Messages: userMessages("hello")}), &send); err != nil {
		t.Fatalf("Send: %v", err)
	}
	var out agent.RunOutput
	if err := waitWorkflowOutput(ctx, t, &ing, send.RunID, &out); err != nil {
		t.Fatalf("WorkflowOutput: %v", err)
	}
	rec, _ := waitAuditRecord(ctx, t, js, testTenantKey("t1"), send.RunID)
	if want := "run/" + send.RunID; rec.EventID != want {
		t.Errorf("audit event_id = %q, want %q", rec.EventID, want)
	}
	if rec.CorrelationID != send.RunID {
		t.Errorf("audit correlation_id = %q, want %q", rec.CorrelationID, send.RunID)
	}
}
