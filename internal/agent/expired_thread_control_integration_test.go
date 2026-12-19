package agent_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// expiredHeldWorld starts a cancel world whose thread state expires after a
// short TTL, runs one turn into a held approval and waits until the Thread
// object's state is gone. It returns the world, the held run and its mjti.
func expiredHeldWorld(t *testing.T, configure ...func(*appauth.Settings)) (*cancelWorld, string, string, approvalAsked) {
	t.Helper()
	// Not parallel: overrides the process-global thread state TTL. Long enough
	// that the run reaches held before its thread state expires.
	restore := agent.SetThreadStateTTLForTest(10 * time.Second)
	t.Cleanup(restore)

	tool := &approvalTool{}
	var configureSettings func(*appauth.Settings)
	if len(configure) > 0 {
		configureSettings = configure[0]
	}
	w := newCancelWorld(t, cancelWorldOpts{
		configureSettings: configureSettings,
		waitSecs:          1,
		holdSecs:          600,
		regTools:          []tools.Tool{tool},
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := w.waitHeld(t, runID)
	if out := w.waitRunOutput(t, runID); out.StopReason != "awaiting_approval" {
		t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
	}
	w.waitThreadStateExpired(t)
	return w, runID, mjti, asked
}

// waitThreadStateExpired waits until the Thread object holds no state keys,
// as after threadStateTTL of idleness.
func (w *cancelWorld) waitThreadStateExpired(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(waitBound)
	for {
		var keys []string
		if err := testenv.RelayCall(w.ctx, w.ing, testenv.RelayObject, "Thread", w.threadKey, "StateKeys", nil, &keys); err != nil {
			t.Fatalf("StateKeys: %v", err)
		}
		if len(keys) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("thread state keys = %v after the TTL, want none", keys)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (w *cancelWorld) endThreadCommand(tenant string, seq uint64) string {
	w.t.Helper()
	w.ctlSeq++
	now := time.Now()
	return w.app.SignControl(map[string]any{
		"tenant":           tenant,
		"action":           "end_thread",
		"reason":           "",
		"seq":              seq,
		"decided":          now.Unix(),
		"duration_seconds": 0,
		"jti":              fmt.Sprintf("end_%d_%d", now.UnixNano(), w.ctlSeq),
		"iat":              now.Unix(),
		"exp":              now.Unix() + 300,
		"target":           map[string]any{"kind": "thread", "id": "s1"},
	})
}

// TestEndThreadAfterThreadStateExpired proves end_thread on a thread idle past
// threadStateTTL (its Thread object state cleared) still answers applied,
// writes the tombstone, cancels the held run and discards its sealed state,
// and a later SendMessage answers thread_ended instead of reviving the thread.
func TestEndThreadAfterThreadStateExpired(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, runID, _, asked := expiredHeldWorld(t)
	hs := w.heldStore(t)
	if _, err := hs.Peek(w.ctx, w.at, runID, time.Now()); err != nil {
		t.Fatalf("held state before end_thread: %v", err)
	}

	res, err := w.controlA.ApplyAppControl(w.ctx, connect.NewRequest(&v1.ApplyAppControlRequest{
		Command: w.endThreadCommand("t1", 1),
	}))
	if err != nil {
		t.Fatalf("end_thread after state expiry: %v", err)
	}
	if got := res.Msg.GetResult(); got != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("end_thread result = %v, want applied", got)
	}
	if ended, err := w.store.Ended(w.ctx, tenancy.IssuerKeyFor(appTestIssuer), w.at); err != nil || !ended {
		t.Fatalf("Ended = %v, %v; want true", ended, err)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled {
		t.Errorf("held run state = %q, want cancelled", rec.State)
	}
	if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", rec.State)
	}
	if _, err := hs.Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Peek after end_thread = %v, want ErrExpired", err)
	}

	_, err = w.sendMessage(w.gwA, w.messageToken(w.newMJTI(), "hi"))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "thread_ended") {
		t.Fatalf("SendMessage after end_thread = %v (code %v), want FailedPrecondition thread_ended", err, connect.CodeOf(err))
	}
}

// TestCancelRunAfterThreadStateExpired proves cancel_run still finds and
// cancels a held run whose thread state expired, and that another tenant of
// the same app still gets not found for that thread.
func TestCancelRunAfterThreadStateExpired(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, runID, mjti, _ := expiredHeldWorld(t)

	now := time.Now()
	otherTenant := w.app.SignControl(map[string]any{
		"tenant":           "t2",
		"action":           "cancel_run",
		"reason":           "",
		"seq":              1,
		"decided":          now.Unix(),
		"duration_seconds": 0,
		"jti":              fmt.Sprintf("ctl_t2_%d", now.UnixNano()),
		"iat":              now.Unix(),
		"exp":              now.Unix() + 300,
		"target":           map[string]any{"kind": "thread", "id": "s1", "mjti": mjti},
	})
	if _, err := w.controlA.ApplyAppControl(w.ctx, connect.NewRequest(&v1.ApplyAppControlRequest{Command: otherTenant})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("other tenant cancel_run code = %v, want NotFound (err: %v)", connect.CodeOf(err), err)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateHeld {
		t.Fatalf("run state after refused cancel = %q, want held", rec.State)
	}

	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel_run after state expiry = %v, %v; want applied", res, err)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled {
		t.Errorf("run state = %q, want cancelled", rec.State)
	}
	if _, err := w.heldStore(t).Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Peek after cancel = %v, want ErrExpired", err)
	}
}

// expiredSpace is the thread's space in the space-carrying expiry tests.
const expiredSpace = "spc_expired"

func withExpiredSpace(s *appauth.Settings) { s.Space = expiredSpace }

// signedControlCommand signs one control command for this world's app.
func (w *cancelWorld) signedControlCommand(tenant, action string, seq uint64, target map[string]any) string {
	w.t.Helper()
	w.ctlSeq++
	now := time.Now()
	reason := ""
	if action == "stop" {
		reason = "stopped"
	}
	return w.app.SignControl(map[string]any{
		"tenant":           tenant,
		"action":           action,
		"reason":           reason,
		"seq":              seq,
		"decided":          now.Unix(),
		"duration_seconds": 0,
		"jti":              fmt.Sprintf("ctl_%s_%d_%d", action, now.UnixNano(), w.ctlSeq),
		"iat":              now.Unix(),
		"exp":              now.Unix() + 300,
		"target":           target,
	})
}

// TestCancelRunWithSpaceAfterThreadStateExpired proves a cancel_run whose
// thread target carries a space is still applied after the thread state
// expired (the space cannot be checked then, E-4): the held run is cancelled
// and its held state discarded. Another tenant still gets not found.
func TestCancelRunWithSpaceAfterThreadStateExpired(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, runID, mjti, _ := expiredHeldWorld(t, withExpiredSpace)
	target := map[string]any{"kind": "thread", "id": "s1", "mjti": mjti, "space": expiredSpace}

	_, err := w.controlA.ApplyAppControl(w.ctx, connect.NewRequest(&v1.ApplyAppControlRequest{
		Command: w.signedControlCommand("t2", "cancel_run", 1, target),
	}))
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("other tenant cancel_run with space code = %v, want NotFound (err: %v)", connect.CodeOf(err), err)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateHeld {
		t.Fatalf("run state after refused cancel = %q, want held", rec.State)
	}

	res, err := w.controlA.ApplyAppControl(w.ctx, connect.NewRequest(&v1.ApplyAppControlRequest{
		Command: w.signedControlCommand("t1", "cancel_run", 1, target),
	}))
	if err != nil || res.Msg.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel_run with space after state expiry = %v, %v; want applied", res, err)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateCancelled {
		t.Errorf("run state = %q, want cancelled", rec.State)
	}
	if _, err := w.heldStore(t).Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Peek after cancel = %v, want ErrExpired", err)
	}
}

// TestRunTargetWithSpaceAfterThreadStateExpired proves a run target that
// carries a space is accepted after its thread's state expired: ownership is
// proven by the run record and the ThreadIndex owner, and the space cannot be
// checked (E-4). Another tenant still gets not found and writes nothing.
func TestRunTargetWithSpaceAfterThreadStateExpired(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, runID, _, _ := expiredHeldWorld(t, withExpiredSpace)
	target := map[string]any{"kind": "run", "id": runID, "space": expiredSpace}

	_, err := w.controlA.ApplyAppControl(w.ctx, connect.NewRequest(&v1.ApplyAppControlRequest{
		Command: w.signedControlCommand("t2", "stop", 1, target),
	}))
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("other tenant run-target stop code = %v, want NotFound (err: %v)", connect.CodeOf(err), err)
	}

	res, err := w.controlA.ApplyAppControl(w.ctx, connect.NewRequest(&v1.ApplyAppControlRequest{
		Command: w.signedControlCommand("t1", "stop", 1, target),
	}))
	if err != nil || res.Msg.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("run-target stop with space after state expiry = %v, %v; want applied", res, err)
	}
}
