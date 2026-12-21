package apigw_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	restate "github.com/restatedev/sdk-go"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// TestSendMessageIsOneTrace drives a SendMessage through the real gateway, a
// real Restate server (whose own tracing is off, as in dev), the Thread object
// and the Run workflow, and checks that the gateway's RPC span, the run, its
// step and the model call form one trace with the right parents: the trace
// context crosses both Restate hops in our own payloads.
func TestSendMessageIsOneTrace(t *testing.T) {
	if testing.Short() {
		t.Skip("one-trace test needs Docker for Restate")
	}
	exp, _ := installInboundTelemetry(t)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w,
			"data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"done\"}}]}\n\n"+
				"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n"+
				"data: [DONE]\n\n")
	}))
	t.Cleanup(llmSrv.Close)

	_, js := testenv.NATS(t)
	keys := testenv.Keys(t)
	w := &agent.RunWorkflow{
		Issuers:  anyIssuer{},
		LLM:      llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:    "test-model",
		Models:   []string{"test-model"},
		MaxSteps: 2,
		Registry: tools.NewRegistry(),
		Pub:      events.NewPublisher(js),
		Audit:    js,
		Keys:     keys,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&agent.ThreadObject{}),
		restate.Reflect(&agent.ThreadGate{Callers: callerauthtest.Verifier()}),
	)
	c := newClients(t, apigw.Config{DevAuth: true, Keys: keys}, js, &ing)

	res, err := c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
		ThreadId: "s1",
		Messages: userMessages("hello"),
	}), "t1"))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	runID := res.Msg.GetRunId()
	if err := waitRunOutput(ctx, &ing, runID); err != nil {
		t.Fatalf("run output: %v", err)
	}

	spans := exp.GetSpans()
	var gateway, run, step, chat *tracetest.SpanStub
	for i := range spans {
		s := &spans[i]
		switch {
		case s.SpanKind == trace.SpanKindServer && hasAttr(*s, "rpc.method", "laenenai.agentruntime.v1.ThreadService/SendMessage"):
			gateway = s
		case s.Name == "run":
			run = s
		case s.Name == "run.step":
			step = s
		case s.Name == "llm.chat":
			chat = s
		}
	}
	for name, s := range map[string]*tracetest.SpanStub{"gateway rpc": gateway, "run": run, "run.step": step, "llm.chat": chat} {
		if s == nil {
			t.Fatalf("no %s span among %d exported spans", name, len(spans))
		}
	}

	traceID := gateway.SpanContext.TraceID()
	for name, s := range map[string]*tracetest.SpanStub{"run": run, "run.step": step, "llm.chat": chat} {
		if got := s.SpanContext.TraceID(); got != traceID {
			t.Errorf("%s trace = %s, want the gateway's %s", name, got, traceID)
		}
	}
	if run.Parent.SpanID() != gateway.SpanContext.SpanID() {
		t.Errorf("run parent = %s, want the gateway rpc span %s", run.Parent.SpanID(), gateway.SpanContext.SpanID())
	}
	if !run.Parent.IsRemote() {
		t.Error("run parent is not the remote context carried through Restate")
	}
	if step.Parent.SpanID() != run.SpanContext.SpanID() {
		t.Errorf("run.step parent = %s, want run %s", step.Parent.SpanID(), run.SpanContext.SpanID())
	}
	if chat.Parent.SpanID() != step.SpanContext.SpanID() {
		t.Errorf("llm.chat parent = %s, want run.step %s", chat.Parent.SpanID(), step.SpanContext.SpanID())
	}
}

// hasAttr reports whether s carries key with the string value want.
func hasAttr(s tracetest.SpanStub, key, want string) bool {
	for _, kv := range s.Attributes {
		if string(kv.Key) == key && kv.Value.AsString() == want {
			return true
		}
	}
	return false
}

// waitRunOutput waits for the Run workflow's output, retrying while Restate
// reports it is not finished yet. The run span has ended once it returns.
func waitRunOutput(ctx context.Context, ing *restatex.Ingress, runID string) error {
	var out agent.RunOutput
	for {
		err := ing.WorkflowOutput(ctx, "Run", runID, &out)
		if err == nil {
			return nil
		}
		var httpErr *restatex.HTTPError
		if !errors.As(err, &httpErr) {
			return err
		}
		notReady := httpErr.Status == 470 ||
			(httpErr.Status == http.StatusNotFound && strings.Contains(httpErr.Debug(), "invocation not found"))
		if !notReady {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
