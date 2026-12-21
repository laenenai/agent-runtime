package node_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestDaemonSpanParentFromNATS proves a sandbox command carries its NATS trace
// context into the daemon: a command published with a sampled parent yields a
// sandbox.exec server span whose parent is that sampled span, and the span
// identifies the node, backend and image.
func TestDaemonSpanParentFromNATS(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	restore := telemetry.InstallTestExporter(exp)
	t.Cleanup(restore)

	nc, js := testenv.NATS(t)
	startDaemon(t, nc, js, node.Config{NodeID: "n1", Capacity: 1})
	createSession(t, js, proto.CreateMsg{SessionID: "s1", TenantKey: testTenantKey, Thread: "th1", Image: "base", CommandID: "aw1"})

	parentCtx, parent := otel.Tracer("test").Start(context.Background(), "parent")
	cmd := proto.Command{
		JobID: "j1", Op: proto.OpExec,
		Exec: &proto.ExecRequest{Lang: "bash", Code: "echo traced"},
	}
	res := commandWithTrace(parentCtx, t, nc, "n1", "s1", cmd)
	parent.End()
	if res.Error != "" {
		t.Fatalf("exec error = %q", res.Error)
	}

	exported := exp.GetSpans()
	var execSpan *tracetest.SpanStub
	for i := range exported {
		if exported[i].Name == "sandbox.exec" {
			sp := exported[i]
			execSpan = &sp
			break
		}
	}
	if execSpan == nil {
		t.Fatalf("no sandbox.exec span exported; got %v", spanNames(exported))
	}
	if execSpan.SpanKind != trace.SpanKindServer {
		t.Errorf("sandbox.exec span kind = %v, want server", execSpan.SpanKind)
	}
	if execSpan.Parent.TraceID() != parent.SpanContext().TraceID() ||
		execSpan.Parent.SpanID() != parent.SpanContext().SpanID() {
		t.Errorf("sandbox.exec parent = %s/%s, want %s/%s",
			execSpan.Parent.TraceID(), execSpan.Parent.SpanID(),
			parent.SpanContext().TraceID(), parent.SpanContext().SpanID())
	}

	attrs := map[attribute.Key]string{}
	for _, kv := range execSpan.Attributes {
		attrs[kv.Key] = kv.Value.String()
	}
	for key, want := range map[string]string{
		telemetry.AttrNode:           "n1",
		telemetry.AttrSandboxBackend: "local",
		telemetry.AttrImage:          "base",
	} {
		if got := attrs[attribute.Key(key)]; got != want {
			t.Errorf("sandbox.exec attribute %s = %q, want %q", key, got, want)
		}
	}
}

// TestSandboxSpanNoContent proves the sandbox spans never carry command
// content: an exec whose code contains a canary exports no span attribute,
// event or status containing it.
func TestSandboxSpanNoContent(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	restore := telemetry.InstallTestExporter(exp)
	t.Cleanup(restore)

	nc, js := testenv.NATS(t)
	startDaemon(t, nc, js, node.Config{NodeID: "n1", Capacity: 1})
	createSession(t, js, proto.CreateMsg{SessionID: "s1", TenantKey: testTenantKey, Thread: "th1", Image: "base", CommandID: "aw1"})

	const canary = "CANARY-CODE-9"
	res := command(t, nc, "n1", "s1", proto.Command{
		JobID: "j1", Op: proto.OpExec,
		Exec: &proto.ExecRequest{Lang: "bash", Code: "echo " + canary},
	})
	if res.Error != "" {
		t.Fatalf("exec error = %q", res.Error)
	}
	if !strings.Contains(res.Stdout, canary) {
		t.Fatalf("stdout = %q, want it to contain %q", res.Stdout, canary)
	}

	spans := exp.GetSpans()
	if !hasSpan(spans, "sandbox.exec") {
		t.Fatalf("no sandbox.exec span exported; got %v", spanNames(spans))
	}
	for _, sp := range spans {
		for _, kv := range sp.Attributes {
			if strings.Contains(kv.Value.String(), canary) {
				t.Errorf("span %q attribute %s = %q contains the canary", sp.Name, kv.Key, kv.Value.String())
			}
		}
		for _, ev := range sp.Events {
			for _, kv := range ev.Attributes {
				if strings.Contains(kv.Value.String(), canary) {
					t.Errorf("span %q event %q attribute %s contains the canary", sp.Name, ev.Name, kv.Key)
				}
			}
		}
		if strings.Contains(sp.Status.Description, canary) {
			t.Errorf("span %q status description contains the canary", sp.Name)
		}
	}
}

// commandWithTrace sends a command carrying the sampled trace context in ctx as
// NATS trace headers and waits for its result.
func commandWithTrace(ctx context.Context, t *testing.T, nc *nats.Conn, nodeID, sid string, cmd proto.Command) proto.Result {
	t.Helper()
	cmd.SessionID = sid
	cmd = versioned(cmd)

	sub, err := nc.SubscribeSync(proto.SubjResult(nodeID, sid))
	must(t, err)
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	must(t, nc.Flush())

	b, err := proto.EncodeCommand(cmd)
	must(t, err)
	msg := nats.NewMsg(proto.SubjCmd(nodeID, sid))
	msg.Data = b
	natsx.InjectTrace(ctx, msg.Header)
	reply, err := nc.RequestMsg(msg, 5*time.Second)
	if err != nil {
		t.Fatalf("command %s: %v", cmd.JobID, err)
	}
	var ack proto.Ack
	must(t, json.Unmarshal(reply.Data, &ack))
	if !ack.Accepted {
		t.Fatalf("command %s not accepted: %s", cmd.JobID, ack.Error)
	}

	deadline := time.Now().Add(15 * time.Second)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			t.Fatalf("no result for job %s", cmd.JobID)
		}
		m, err := sub.NextMsg(remaining)
		if err != nil {
			t.Fatalf("result for job %s: %v", cmd.JobID, err)
		}
		var r proto.Result
		if json.Unmarshal(m.Data, &r) != nil {
			continue
		}
		if r.Kind == proto.ResultCommand && r.JobID == cmd.JobID {
			return r
		}
	}
}

func hasSpan(spans tracetest.SpanStubs, name string) bool {
	for _, sp := range spans {
		if sp.Name == name {
			return true
		}
	}
	return false
}

func spanNames(spans tracetest.SpanStubs) []string {
	names := make([]string, 0, len(spans))
	for _, sp := range spans {
		names = append(names, sp.Name)
	}
	return names
}
