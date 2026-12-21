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
// body names the target, and records every call.
type idIngress struct {
	failing map[string]bool
	calls   *[]string
}

func (i idIngress) Call(_ context.Context, service, key, handler string, in, out any) error {
	if i.calls != nil {
		body, _ := json.Marshal(in)
		*i.calls = append(*i.calls, service+"/"+key+"/"+handler+" "+string(body))
	}
	if i.failing[handler] {
		return restatex.NewHTTPError(503, "unavailable: /"+service+"/"+key+"/"+handler)
	}
	if handler == "GetAssignment" {
		return json.Unmarshal([]byte(`{"cancel_awakeable":"awk"}`), out)
	}
	return nil
}

func (i idIngress) ResolveAwakeable(context.Context, string, any) error {
	if i.calls != nil {
		*i.calls = append(*i.calls, "ResolveAwakeable")
	}
	if i.failing["ResolveAwakeable"] {
		return errors.New("resolve failed for an id")
	}
	return nil
}

// CallIdempotent forwards to Call; the key is not modelled.
func (i idIngress) CallIdempotent(ctx context.Context, service, key, handler, _ string, in, out any) error {
	return i.Call(ctx, service, key, handler, in, out)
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
	agent.StopRunForTest(ctx, testTenantKey("t1").String(), run, idIngress{failing: map[string]bool{"Cancel": true}})
	agent.StopSandboxForTest(ctx, sandbox, idIngress{failing: map[string]bool{"StopCommand": true}})

	out := logs.String()
	for _, id := range []string{run, sandbox, "CANARY"} {
		if strings.Contains(out, id) {
			t.Fatalf("in-flight stop log carried %q: %s", id, out)
		}
	}
	for _, msg := range []string{"agent: stop run: ingress", "agent: stop sandbox: stop command"} {
		if !strings.Contains(out, msg) {
			t.Errorf("log = %s, want %q", out, msg)
		}
	}
	if !strings.Contains(out, `"reason":"http_5xx"`) {
		t.Errorf("log = %s, want the bounded reason http_5xx", out)
	}
}

// TestStopSandboxUsesSignedGate (R3 Task 16c): the in-flight stopper stops a
// sandbox command with one call to the signed SandboxGate/StopCommand, keyed
// by the sandbox id in its input. It reads no assignment and resolves no
// awakeable through the ingress.
func TestStopSandboxUsesSignedGate(t *testing.T) {
	var calls []string
	agent.StopSandboxForTest(context.Background(), "sbx1", idIngress{calls: &calls})
	want := `SandboxGate//StopCommand {"session_id":"sbx1"}`
	if len(calls) != 1 || calls[0] != want {
		t.Fatalf("stopper calls = %q, want only %q", calls, want)
	}
}

// TestStopRunUsesSignedGate (R3 Task 16g): the in-flight stopper cancels a run
// with one call to the signed RunGate/Cancel, naming the run and the tenant
// key its entry holds the run under; an entry whose tenant is not a valid key
// calls nothing.
func TestStopRunUsesSignedGate(t *testing.T) {
	var calls []string
	tk := testTenantKey("t1")
	agent.StopRunForTest(context.Background(), tk.String(), "run1", idIngress{calls: &calls})
	want := `RunGate//Cancel {"tenant_key":"` + tk.String() + `","run_id":"run1"}`
	if len(calls) != 1 || calls[0] != want {
		t.Fatalf("stopper calls = %q, want only %q", calls, want)
	}
	calls = nil
	agent.StopRunForTest(context.Background(), "not a key", "run1", idIngress{calls: &calls})
	if len(calls) != 0 {
		t.Fatalf("stopper with an invalid tenant called %q", calls)
	}
}
