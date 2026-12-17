package session

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"go.opentelemetry.io/otel/trace"

	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestSessionPublishesCommandsWithTraceHeaders proves a SandboxSession command
// carries the active trace context in its NATS headers so the node can parent
// its server span to it.
func TestSessionPublishesCommandsWithTraceHeaders(t *testing.T) {
	nc, js := testenv.NATS(t)
	o := &Object{NC: nc, JS: js}

	got := make(chan nats.Header, 1)
	sub, err := nc.Subscribe(proto.SubjCmd("n1", "s1"), func(m *nats.Msg) {
		got <- cloneHeader(m.Header)
		b, _ := json.Marshal(proto.Ack{Accepted: true})
		_ = m.Respond(b)
	})
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	if err := nc.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}

	traceID, err := trace.TraceIDFromHex(strings.Repeat("3", 32))
	if err != nil {
		t.Fatalf("TraceIDFromHex: %v", err)
	}
	spanID, err := trace.SpanIDFromHex(strings.Repeat("4", 16))
	if err != nil {
		t.Fatalf("SpanIDFromHex: %v", err)
	}
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
	})
	ctx := trace.ContextWithSpanContext(context.Background(), sc)

	body, err := proto.EncodeCommand(proto.Command{JobID: "j1", Op: proto.OpExec, Exec: &proto.ExecRequest{Lang: "bash", Code: "true"}})
	if err != nil {
		t.Fatalf("encode command: %v", err)
	}
	if err := o.request(ctx, proto.SubjCmd("n1", "s1"), body); err != nil {
		t.Fatalf("request: %v", err)
	}

	select {
	case h := <-got:
		want := "00-" + traceID.String() + "-" + spanID.String() + "-01"
		if got := h.Get("traceparent"); got != want {
			t.Errorf("traceparent = %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("node did not receive the command")
	}
}

// TestCreatePublishCarriesTraceHeaders proves the create message that asks a
// node for a VM carries the active trace context in its publish headers.
func TestCreatePublishCarriesTraceHeaders(t *testing.T) {
	nc, js := testenv.NATS(t)
	o := &Object{NC: nc, JS: js, Keys: testenv.Keys(t)}

	got := make(chan nats.Header, 1)
	sub, err := nc.Subscribe(proto.SubjCreate, func(m *nats.Msg) {
		got <- cloneHeader(m.Header)
	})
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	if err := nc.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}

	traceID, err := trace.TraceIDFromHex(strings.Repeat("5", 32))
	if err != nil {
		t.Fatalf("TraceIDFromHex: %v", err)
	}
	spanID, err := trace.SpanIDFromHex(strings.Repeat("6", 16))
	if err != nil {
		t.Fatalf("SpanIDFromHex: %v", err)
	}
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
	})
	ctx := trace.ContextWithSpanContext(context.Background(), sc)

	create := proto.CreateMsg{
		SessionID:   "s1",
		TenantKey:   tenancy.KeyFor("https://issuer.test", "t1"),
		Thread:      "th1",
		Image:       "base",
		AwakeableID: "aw1",
	}
	if err := o.publishCreate(ctx, create); err != nil {
		t.Fatalf("publishCreate: %v", err)
	}

	select {
	case h := <-got:
		want := "00-" + traceID.String() + "-" + spanID.String() + "-01"
		if got := h.Get("traceparent"); got != want {
			t.Errorf("traceparent = %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("create message was not published")
	}
}

func cloneHeader(h nats.Header) nats.Header {
	out := make(nats.Header, len(h))
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}
