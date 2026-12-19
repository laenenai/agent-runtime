package agent_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/restatex"
)

// idIngress fails the handlers chosen by failing with an ingress error whose
// body names the target, and answers GetAssignment with a waiting command.
type idIngress struct {
	failing map[string]bool
}

func (i idIngress) Call(_ context.Context, service, key, handler string, _, out any) error {
	if i.failing[handler] {
		return &restatex.HTTPError{Status: 503, Body: "unavailable: /" + service + "/" + key + "/" + handler}
	}
	if handler == "GetAssignment" {
		return json.Unmarshal([]byte(`{"cancel_awakeable":"awk"}`), out)
	}
	return nil
}

func (i idIngress) ResolveAwakeable(context.Context, string, any) error {
	if i.failing["ResolveAwakeable"] {
		return errors.New("resolve failed for an id")
	}
	return nil
}

// CallIdempotent forwards to Call; the key is not modelled.
func (x idIngress) CallIdempotent(ctx context.Context, service, key, handler, _ string, in, out any) error {
	return x.Call(ctx, service, key, handler, in, out)
}

// TestInflightStopLogsCarryNoIDs (R3 Task 16, M3): the in-flight stopper's
// failure logs are fixed messages with a bounded reason; neither the run id nor
// the sandbox id, nor the ingress error naming them, reaches the log.
func TestInflightStopLogsCarryNoIDs(t *testing.T) {
	var logs lockedBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	const run, sandbox = "run-CANARY-7f1a", "sbx-CANARY-2c4d"
	ctx := context.Background()
	agent.StopRunForTest(ctx, run, idIngress{failing: map[string]bool{"Cancel": true}})
	agent.StopSandboxForTest(ctx, sandbox, idIngress{failing: map[string]bool{"GetAssignment": true}})
	agent.StopSandboxForTest(ctx, sandbox, idIngress{failing: map[string]bool{"ResolveAwakeable": true}})
	agent.StopSandboxForTest(ctx, sandbox, idIngress{failing: map[string]bool{"Interrupt": true}})

	out := logs.String()
	for _, id := range []string{run, sandbox, "CANARY"} {
		if strings.Contains(out, id) {
			t.Fatalf("in-flight stop log carried %q: %s", id, out)
		}
	}
	for _, msg := range []string{"agent: stop run: ingress", "agent: stop sandbox: assignment", "agent: stop sandbox: cancel awakeable", "agent: stop sandbox: interrupt"} {
		if !strings.Contains(out, msg) {
			t.Errorf("log = %s, want %q", out, msg)
		}
	}
	if !strings.Contains(out, `"reason":"http_5xx"`) {
		t.Errorf("log = %s, want the bounded reason http_5xx", out)
	}
}
