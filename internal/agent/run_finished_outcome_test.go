package agent_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/nats-io/nats.go/jetstream"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// runFinishedPayloads returns every RUN_FINISHED payload the run published.
func runFinishedPayloads(ctx context.Context, t *testing.T, js jetstream.JetStream, runID string) []map[string]json.RawMessage {
	t.Helper()
	ch, err := events.Replay(ctx, js, runID, 0)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	var out []map[string]json.RawMessage
	for e := range ch {
		if e.Type != events.RunFinished {
			continue
		}
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(e.Payload, &payload); err != nil {
			t.Fatalf("decode RUN_FINISHED %q: %v", e.Payload, err)
		}
		out = append(out, payload)
	}
	return out
}

// TestRunFinishedOutcomeOnlyWhenHeld proves RUN_FINISHED.outcome is carried only
// by a run that ended awaiting_approval (§9a): a normal finish, a stopped run
// and a cancelled run carry no outcome field.
func TestRunFinishedOutcomeOnlyWhenHeld(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	t.Run("normal finish", func(t *testing.T) {
		w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10})
		mjti := w.newMJTI()
		runID := w.start(mjti)
		out := w.waitRunOutput(t, runID)
		if out.StopReason != "final" {
			t.Fatalf("StopReason = %q, want final", out.StopReason)
		}
		payloads := runFinishedPayloads(w.ctx, t, w.js, runID)
		if len(payloads) != 1 {
			t.Fatalf("RUN_FINISHED events = %d, want 1", len(payloads))
		}
		if _, ok := payloads[0]["outcome"]; ok {
			t.Errorf("normal finish RUN_FINISHED carries outcome %s, want none", payloads[0]["outcome"])
		}
	})
	t.Run("stopped run", func(t *testing.T) {
		tool := &approvalTool{}
		w := newCancelWorld(t, cancelWorldOpts{
			waitSecs: 1,
			holdSecs: 0,
			regTools: []tools.Tool{tool},
			configureSettings: func(s *appauth.Settings) {
				s.Limits.MaxApprovalsPerRun = 1
			},
			script: func(n int32) []string {
				if n <= 2 {
					return toolCall("write_note", `{"title":"test"}`)
				}
				return text("done")
			},
		})
		mjti := w.newMJTI()
		runID := w.start(mjti)
		out := w.waitRunOutput(t, runID)
		if out.StopReason != "stopped" {
			t.Fatalf("StopReason = %q, want stopped", out.StopReason)
		}
		payloads := runFinishedPayloads(w.ctx, t, w.js, runID)
		if len(payloads) != 1 {
			t.Fatalf("RUN_FINISHED events = %d, want 1", len(payloads))
		}
		if _, ok := payloads[0]["outcome"]; ok {
			t.Errorf("stopped run RUN_FINISHED carries outcome %s, want none", payloads[0]["outcome"])
		}
	})
	t.Run("cancelled run", func(t *testing.T) {
		tool := &approvalTool{}
		w := newCancelWorld(t, cancelWorldOpts{
			waitSecs: 600,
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
		if res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1); err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
			t.Fatalf("cancel = %v, %v; want applied", res, err)
		}
		w.waitRunCancelled(t, runID)
		// A cancelled run ends with RUN_ERROR, never RUN_FINISHED; if any
		// RUN_FINISHED were emitted it must carry no outcome.
		for _, payload := range runFinishedPayloads(w.ctx, t, w.js, runID) {
			if _, ok := payload["outcome"]; ok {
				t.Errorf("cancelled run RUN_FINISHED carries outcome %s, want none", payload["outcome"])
			}
		}
	})
	t.Run("held run", func(t *testing.T) {
		tool := &approvalTool{}
		w := newCancelWorld(t, cancelWorldOpts{
			waitSecs: 1,
			holdSecs: 60,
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
		w.waitHeld(t, runID)
		out := w.waitRunOutput(t, runID)
		if out.StopReason != "awaiting_approval" {
			t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
		}
		payloads := runFinishedPayloads(w.ctx, t, w.js, runID)
		if len(payloads) != 1 {
			t.Fatalf("RUN_FINISHED events = %d, want 1", len(payloads))
		}
		outcome, ok := payloads[0]["outcome"]
		if !ok || string(outcome) != `"awaiting_approval"` {
			t.Errorf("held run RUN_FINISHED outcome = %s, present %v; want \"awaiting_approval\"", outcome, ok)
		}
	})
}
