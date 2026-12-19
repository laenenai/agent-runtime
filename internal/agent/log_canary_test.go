package agent_test

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// canaryIngress fails every Call with an error shaped like a restatex ingress
// error carrying a canary path, so a test can prove the log does not carry it.
type canaryIngress struct{ canary string }

func (c canaryIngress) Call(context.Context, string, string, string, any, any) error {
	return fmt.Errorf("restatex: POST /RunSignals/%s/invoke: %w", c.canary, context.DeadlineExceeded)
}

func (c canaryIngress) ResolveAwakeable(context.Context, string, any) error { return nil }

// CallIdempotent forwards to Call; the key is not modelled.
func (x canaryIngress) CallIdempotent(ctx context.Context, service, key, handler, _ string, in, out any) error {
	return x.Call(ctx, service, key, handler, in, out)
}

// TestAppStopTransitionLogStripsIngressPath proves the in-flight app-stop
// transition log is a fixed message: an ingress error carrying the tenant key
// and run id (here a canary path) never reaches the log.
func TestAppStopTransitionLogStripsIngressPath(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var logs lockedBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	agent.ResetInflightForTest()
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 10,
		regTools: []tools.Tool{tool},
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	waitApprovalRequest(w.ctx, t, w.js, runID)

	const canary = "INGRESS-PATH-CANARY-3e9b"
	stop := controls.AppStop{Tenant: w.tk, Kind: "run", Name: runID, Reason: "test"}
	agent.StopInFlight(w.ctx, controls.Switch{App: &stop}, canaryIngress{canary: canary})

	if strings.Contains(logs.String(), canary) {
		t.Errorf("in-flight log carried the ingress path canary: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "agent: cancel app-stopped approval: transition failed") {
		t.Errorf("in-flight log = %s, want the fixed transition failure message", logs.String())
	}
}
