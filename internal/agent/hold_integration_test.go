package agent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/callerauth/callerauthtest"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runkeys"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// recordingLander records every held run an app was told about.
type recordingLander struct {
	mu    sync.Mutex
	calls []landerCall
}

type landerCall struct {
	run string
	p   agent.Pending
}

func (l *recordingLander) LandAwaitingApproval(_ context.Context, run string, p agent.Pending) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, landerCall{run: run, p: p})
	return nil
}

func (l *recordingLander) snapshot() []landerCall {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]landerCall(nil), l.calls...)
}

// resolvedPayload is the subset of approval.resolved a test reads.
type resolvedPayload struct {
	Name       string `json:"name"`
	ApprovalID string `json:"approval_id"`
	Approved   bool   `json:"approved"`
	Reason     string `json:"reason"`
	HeldUntil  int64  `json:"held_until"`
}

// resolvedEvents returns every approval.resolved payload published for runID.
func resolvedEvents(ctx context.Context, t *testing.T, js jetstream.JetStream, runID string) []resolvedPayload {
	t.Helper()
	var out []resolvedPayload
	for _, e := range replayEvents(ctx, t, js, runID) {
		if e.Type != events.Custom {
			continue
		}
		var p resolvedPayload
		if json.Unmarshal(e.Payload, &p) == nil && p.Name == "approval.resolved" {
			out = append(out, p)
		}
	}
	return out
}

// historyResolvedEvents returns every approval.resolved payload in the run's
// event stream so far, including one published after the terminal event.
func historyResolvedEvents(ctx context.Context, t *testing.T, js jetstream.JetStream, runID string) []resolvedPayload {
	t.Helper()
	evs, err := events.History(ctx, js, runID)
	if err != nil {
		t.Fatalf("events.History: %v", err)
	}
	var out []resolvedPayload
	for _, e := range evs {
		if e.Type != events.Custom {
			continue
		}
		var p resolvedPayload
		if json.Unmarshal(e.Payload, &p) == nil && p.Name == "approval.resolved" {
			out = append(out, p)
		}
	}
	return out
}

// finishedOutcome returns the final RUN_FINISHED outcome for runID.
func finishedOutcome(ctx context.Context, t *testing.T, js jetstream.JetStream, runID string) string {
	t.Helper()
	evs := replayEvents(ctx, t, js, runID)
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Type != events.RunFinished {
			continue
		}
		var p struct {
			Outcome string `json:"outcome"`
		}
		if err := json.Unmarshal(evs[i].Payload, &p); err != nil {
			t.Fatalf("decode RUN_FINISHED: %v", err)
		}
		return p.Outcome
	}
	t.Fatalf("run %s published no RUN_FINISHED", runID)
	return ""
}

func (w *cancelWorld) approvalKey(t *testing.T, runID, approvalID string) string {
	t.Helper()
	key, err := approvalstate.Key(w.tk, runID, approvalID)
	if err != nil {
		t.Fatalf("approvalstate.Key: %v", err)
	}
	return key
}

// waitHeld waits until the run has moved to held and returns its approval.
func (w *cancelWorld) waitHeld(t *testing.T, runID string) approvalAsked {
	t.Helper()
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	waitRunState(w.ctx, t, w.records, w.tk, runID, runrecord.StateHeld)
	return asked
}

// TestHoldOnTimeout proves a timeout with approval_hold_seconds > 0 ends the run
// awaiting approval: the state is sealed under the run key, the approval moves
// pending -> held, approval.resolved{held} is published, the run record is held,
// Lander receives the pending action and RUN_FINISHED reports awaiting_approval.
func TestHoldOnTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	lander := &recordingLander{}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 1,
		holdSecs: 60,
		regTools: []tools.Tool{tool},
		lander:   lander,
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
	})
	startedAt := time.Now().Unix()
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := w.waitHeld(t, runID)
	out := w.waitRunOutput(t, runID)
	if out.StopReason != "awaiting_approval" {
		t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}

	approvalKey := w.approvalKey(t, runID, asked.ApprovalID)
	rec := w.approvalRecord(t, approvalKey)
	if rec.State != approvalstate.StateHeld {
		t.Errorf("approval state = %q, want held", rec.State)
	}
	if rec.Author != "run:"+runID {
		t.Errorf("approval author = %q, want run:<run id>", rec.Author)
	}
	runRec := w.runRecord(t, runID)
	if runRec.State != runrecord.StateHeld {
		t.Errorf("run record state = %q, want held", runRec.State)
	}
	if runRec.PendingApproval != asked.ApprovalID {
		t.Errorf("run record pending approval = %q, want %q", runRec.PendingApproval, asked.ApprovalID)
	}

	resolved := resolvedEvents(w.ctx, t, w.js, runID)
	var heldEvent resolvedPayload
	heldFound := false
	for _, p := range resolved {
		if p.ApprovalID != asked.ApprovalID {
			continue
		}
		if p.Reason == "held" {
			heldFound = true
			heldEvent = p
			if p.HeldUntil < startedAt+60 || p.HeldUntil > time.Now().Unix()+60 {
				t.Errorf("approval.resolved held_until = %d, want landing time + 60 (test started at %d)", p.HeldUntil, startedAt)
			}
		}
		if p.Reason == "expired" {
			t.Errorf("approval.resolved unexpectedly carried reason expired")
		}
	}
	if !heldFound {
		t.Errorf("events lack approval.resolved reason held: %+v", resolved)
	}

	hs := w.heldStore(t)
	st, err := hs.Peek(w.ctx, w.at, runID, time.Now())
	if err != nil {
		t.Fatalf("held state Peek: %v", err)
	}
	if st.PrevRunID != runID || st.MJTI != mjti || st.ApprovalID != asked.ApprovalID {
		t.Errorf("held state identity = prev %q mjti %q approval %q", st.PrevRunID, st.MJTI, st.ApprovalID)
	}
	if st.Tool != "write_note" || string(st.Arguments) != `{"title":"test"}` || st.ActionHash != asked.ActionHash {
		t.Errorf("held state action = tool %q args %s hash %q", st.Tool, st.Arguments, st.ActionHash)
	}
	if st.Label.Level != "confidential" {
		t.Errorf("held state label = %+v, want confidential", st.Label)
	}
	if st.Approvals != 1 {
		t.Errorf("held state approvals = %d, want 1", st.Approvals)
	}
	sawUser := false
	for _, m := range st.Messages {
		if m.Role == "user" && strings.Contains(m.Content, "hi") {
			sawUser = true
		}
	}
	if !sawUser {
		t.Errorf("held state messages = %+v, want the conversation so far", st.Messages)
	}
	if heldFound && heldEvent.HeldUntil != st.HeldUntil {
		t.Errorf("held state HeldUntil = %d, want event held_until %d", st.HeldUntil, heldEvent.HeldUntil)
	}

	calls := lander.snapshot()
	if len(calls) != 1 {
		t.Fatalf("Lander calls = %d, want 1", len(calls))
	}
	p := calls[0].p
	if calls[0].run != runID || p.ApprovalID != asked.ApprovalID || p.Tool != "write_note" ||
		p.ActionHash != asked.ActionHash || p.HeldUntil != st.HeldUntil || p.Label.Level != "confidential" {
		t.Errorf("Lander call = run %q pending %+v, want the held action", calls[0].run, p)
	}

	if got := finishedOutcome(w.ctx, t, w.js, runID); got != "awaiting_approval" {
		t.Errorf("RUN_FINISHED outcome = %q, want awaiting_approval", got)
	}
	auditRec, _ := waitAuditRecord(w.ctx, t, w.js, w.tk, runID)
	if auditRec.Outcome != "awaiting_approval" {
		t.Errorf("audit outcome = %q, want awaiting_approval", auditRec.Outcome)
	}
}

// TestIssuerRefusalAtTimeoutExpiresApproval proves an issuer refusal at the
// timeout still resolves the pending approval first: it expires, clears the run
// record's pending field, publishes approval.resolved with the refusal reason,
// writes no held state and never lands.
func TestIssuerRefusalAtTimeoutExpiresApproval(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	caps := map[appauth.Capability]appauth.Endpoint{
		appauth.CapSignals: capabilityEndpoint(appauth.CapSignals),
		appauth.CapLanding: capabilityEndpoint(appauth.CapLanding),
	}
	source := &scriptedIssuerSource{
		issuer: appauth.Issuer{
			Iss:          appTestIssuer,
			DeploymentID: appTestDeploymentID,
			Name:         "app",
			Capabilities: caps,
		},
		sequence: []error{nil, appauth.ErrRemoved},
	}
	h := newHoldHarness(t, holdHarnessOpts{waitSecs: 1, holdSecs: 600, issuerSource: source})
	asked := waitApprovalRequest(h.ctx, t, h.js, h.in.RunID)
	out := h.finish()
	if out.StopReason != "policy" {
		t.Fatalf("StopReason = %q, want policy", out.StopReason)
	}
	if got := h.tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
	if got := len(h.lander.snapshot()); got != 0 {
		t.Errorf("Lander calls = %d, want 0", got)
	}
	if _, err := h.heldStore().Peek(h.ctx, h.in.ThreadID, h.in.RunID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Peek = %v, want ErrExpired (no hold)", err)
	}
	rec := waitApprovalRecState(h.ctx, t, h.approvals, capabilityKey(h, asked.ApprovalID), approvalstate.StateExpired)
	if rec.Author != "run:"+h.in.RunID {
		t.Errorf("approval author = %q, want run:%s", rec.Author, h.in.RunID)
	}
	runRec, err := h.records.Get(h.ctx, h.tk, h.in.RunID)
	if err != nil {
		t.Fatalf("records.Get: %v", err)
	}
	if runRec.State != runrecord.StateFinished || runRec.PendingApproval != "" {
		t.Errorf("run record = state %q pending %q, want finished with no pending approval", runRec.State, runRec.PendingApproval)
	}
	evs := resolvedEvents(h.ctx, t, h.js, h.in.RunID)
	if !hasResolvedReason(evs, asked.ApprovalID, "policy") {
		t.Errorf("events lack approval.resolved reason policy: %+v", evs)
	}
	if hasResolvedReason(evs, asked.ApprovalID, "held") {
		t.Errorf("events published approval.resolved held after the issuer refusal")
	}
	if hasResolvedReason(evs, asked.ApprovalID, "expired") {
		t.Errorf("events faked approval.resolved expired for the issuer refusal")
	}
}

// TestNoHoldWhenZero proves approval_hold_seconds = 0 keeps the old timeout
// behaviour: the approval expires, no held state is written and no Lander runs.
func TestNoHoldWhenZero(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	lander := &recordingLander{}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 1,
		holdSecs: 0,
		regTools: []tools.Tool{tool},
		lander:   lander,
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	out := w.waitRunOutput(t, runID)
	if out.StopReason != "final" {
		t.Fatalf("StopReason = %q, want final", out.StopReason)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
	rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID))
	if rec.State != approvalstate.StateExpired {
		t.Errorf("approval state = %q, want expired", rec.State)
	}
	if runRec := w.runRecord(t, runID); runRec.State != runrecord.StateFinished {
		t.Errorf("run record state = %q, want finished", runRec.State)
	}
	if _, err := w.heldStore(t).Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Peek = %v, want ErrExpired", err)
	}
	if got := len(lander.snapshot()); got != 0 {
		t.Errorf("Lander calls = %d, want 0", got)
	}
	evs := resolvedEvents(w.ctx, t, w.js, runID)
	if !hasResolvedReason(evs, asked.ApprovalID, "timeout") {
		t.Errorf("events lack approval.resolved reason timeout: %+v", evs)
	}
	for _, p := range evs {
		if p.Reason == "held" {
			t.Errorf("events published approval.resolved reason held with hold 0")
		}
	}
}

// TestHoldUsesTightenedHold proves tightening approval_hold_seconds to 0 during
// the wait makes the request expire instead of holding.
func TestHoldUsesTightenedHold(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	lander := &recordingLander{}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 2,
		holdSecs: 600,
		regTools: []tools.Tool{tool},
		lander:   lander,
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	tighter := w.settings
	tighter.Version = 2
	tighter.ApprovalHoldSeconds = 0
	var put agent.PutResult
	if err := w.ing.Call(w.ctx, "Thread", w.threadKey, "PutSettings", tighter, &put); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
	out := w.waitRunOutput(t, runID)
	if out.StopReason != "final" {
		t.Fatalf("StopReason = %q, want final", out.StopReason)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
	rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID))
	if rec.State != approvalstate.StateExpired {
		t.Errorf("approval state = %q, want expired after tightening", rec.State)
	}
	if _, err := w.heldStore(t).Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Peek = %v, want ErrExpired (nothing stored)", err)
	}
	if got := len(lander.snapshot()); got != 0 {
		t.Errorf("Lander calls = %d, want 0", got)
	}
	for _, p := range resolvedEvents(w.ctx, t, w.js, runID) {
		if p.ApprovalID == asked.ApprovalID && p.Reason == "held" {
			t.Errorf("events published approval.resolved held after tightening")
		}
	}
}

func hasResolvedReason(payloads []resolvedPayload, approvalID, reason string) bool {
	for _, p := range payloads {
		if p.ApprovalID == approvalID && p.Reason == reason {
			return true
		}
	}
	return false
}

// TestApproveAfterHoldRefused proves an Approve for a held approval is refused
// with FailedPrecondition approval_not_pending and the held state is untouched.
func TestApproveAfterHoldRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 1,
		holdSecs: 600,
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
	asked := w.waitHeld(t, runID)
	if out := w.waitRunOutput(t, runID); out.StopReason != "awaiting_approval" {
		t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
	}
	err := w.approveOnGateway(w.ctx, runID, mjti, asked)
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("Approve after hold code = %v, want FailedPrecondition (err: %v)", connect.CodeOf(err), err)
	}
	if !strings.Contains(err.Error(), "approval_not_pending") {
		t.Errorf("Approve after hold error = %q, want approval_not_pending", err)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
	if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateHeld {
		t.Errorf("approval state after refused Approve = %q, want held", rec.State)
	}
}

// TestApproveRacingTimeout drives both deterministic orderings around the hold
// decision: an Approve that wins before the pending -> held CAS runs the tool
// once and stores nothing, while an Approve after the hold wins gets
// approval_not_pending and the tool never runs.
func TestApproveRacingTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}

	t.Run("approve before hold CAS", func(t *testing.T) {
		tool := &approvalTool{}
		lander := &recordingLander{}
		var w *cancelWorld
		var asked approvalAsked
		var runID, mjti string
		hookErr := make(chan error, 1)
		var once sync.Once
		restore := agent.SetBeforeApprovalTimeoutTransitionForTest(func(id string) {
			once.Do(func() {
				if id != asked.ApprovalID {
					hookErr <- fmt.Errorf("hook approval = %q, want %q", id, asked.ApprovalID)
					return
				}
				hookErr <- w.approveOnGateway(w.ctx, runID, mjti, asked)
			})
		})
		t.Cleanup(restore)
		w = newCancelWorld(t, cancelWorldOpts{
			waitSecs: 2,
			holdSecs: 600,
			regTools: []tools.Tool{tool},
			lander:   lander,
			script: func(n int32) []string {
				if n == 1 {
					return toolCall("write_note", `{"title":"test"}`)
				}
				return text("done")
			},
		})
		mjti = w.newMJTI()
		runID = w.start(mjti)
		asked = waitApprovalRequest(w.ctx, t, w.js, runID)
		out := w.waitRunOutput(t, runID)
		if out.StopReason != "final" {
			t.Errorf("StopReason = %q, want final", out.StopReason)
		}
		select {
		case err := <-hookErr:
			if err != nil {
				t.Fatalf("racing Approve: %v", err)
			}
		default:
			t.Fatal("the before-timeout hook never ran")
		}
		if got := tool.calls.Load(); got != 1 {
			t.Errorf("write_note ran %d times, want 1", got)
		}
		if _, err := w.heldStore(t).Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
			t.Errorf("held state Peek = %v, want ErrExpired (the losing hold discards its state)", err)
		}
		if got := len(lander.snapshot()); got != 0 {
			t.Errorf("Lander calls = %d, want 0", got)
		}
		if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateDecided {
			t.Errorf("approval state = %q, want decided", rec.State)
		}
	})

	t.Run("hold before Approve", func(t *testing.T) {
		tool := &approvalTool{}
		lander := &recordingLander{}
		w := newCancelWorld(t, cancelWorldOpts{
			waitSecs: 1,
			holdSecs: 600,
			regTools: []tools.Tool{tool},
			lander:   lander,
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
		err := w.approveOnGateway(w.ctx, runID, mjti, asked)
		if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "approval_not_pending") {
			t.Fatalf("Approve after hold = %v, want FailedPrecondition approval_not_pending", err)
		}
		if got := tool.calls.Load(); got != 0 {
			t.Errorf("write_note ran %d times, want 0", got)
		}
		if _, err := w.heldStore(t).Peek(w.ctx, w.at, runID, time.Now()); err != nil {
			t.Errorf("held state Peek = %v, want the sealed held state", err)
		}
		if got := len(lander.snapshot()); got != 1 {
			t.Errorf("Lander calls = %d, want 1", got)
		}
	})
}

// TestCancelledRunNeverHeld proves a cancel found after the wait returns but
// before the hold decision ends the run cancelled with no Put and no Lander.
func TestCancelledRunNeverHeld(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	lander := &recordingLander{}
	tool := &approvalTool{}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs: 1,
		holdSecs: 600,
		regTools: []tools.Tool{tool},
		lander:   lander,
		script: func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		},
	})
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	hookErr := make(chan error, 1)
	var once sync.Once
	restore := agent.SetBeforeApprovalTimeoutTransitionForTest(func(id string) {
		once.Do(func() {
			if id != asked.ApprovalID {
				hookErr <- fmt.Errorf("hook approval = %q, want %q", id, asked.ApprovalID)
				return
			}
			res, err := w.store.ApplyCancel(w.ctx, w.tk, w.at, w.cancelStoreCommand(mjti, 1), time.Now().UTC())
			if err != nil {
				hookErr <- err
				return
			}
			if res != appcontrols.Applied {
				hookErr <- fmt.Errorf("ApplyCancel = %q, want applied", res)
				return
			}
			hookErr <- nil
		})
	})
	t.Cleanup(restore)
	w.waitRunCancelled(t, runID)
	select {
	case err := <-hookErr:
		if err != nil {
			t.Fatalf("cancel hook: %v", err)
		}
	default:
		t.Fatal("the before-timeout hook never ran")
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
	if got := len(lander.snapshot()); got != 0 {
		t.Errorf("Lander calls = %d, want 0", got)
	}
	if _, err := w.heldStore(t).Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Peek = %v, want ErrExpired (no Put before the cancel)", err)
	}
	if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", rec.State)
	}
	if runRec := w.runRecord(t, runID); runRec.State != runrecord.StateCancelled {
		t.Errorf("run record state = %q, want cancelled", runRec.State)
	}
	for _, p := range resolvedEvents(w.ctx, t, w.js, runID) {
		if p.ApprovalID == asked.ApprovalID && p.Reason == "held" {
			t.Errorf("events published approval.resolved reason held for a cancelled run")
		}
	}
}

// TestApproveResignedSameDecisionIdempotent proves erratum E-3: a re-signed
// copy of the same decision answers success and the approved action runs once.
func TestApproveResignedSameDecisionIdempotent(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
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
	asked := waitApprovalRequest(w.ctx, t, w.js, runID)
	if err := w.approveOnGateway(w.ctx, runID, mjti, asked); err != nil {
		t.Fatalf("first Approve: %v", err)
	}
	if err := w.approveOnGateway(w.ctx, runID, mjti, asked); err != nil {
		t.Fatalf("re-signed same decision Approve: %v", err)
	}
	out := w.waitRunOutput(t, runID)
	if out.StopReason != "final" {
		t.Errorf("StopReason = %q, want final", out.StopReason)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("write_note ran %d times, want 1", got)
	}
	rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID))
	if rec.State != approvalstate.StateDecided || rec.Decision != "approve" || rec.Approver != destructiveApprover {
		t.Errorf("approval record = %+v, want decided approve by approver", rec)
	}
	count := 0
	for _, p := range resolvedEvents(w.ctx, t, w.js, runID) {
		if p.ApprovalID == asked.ApprovalID && p.Approved {
			count++
		}
	}
	if count != 1 {
		t.Errorf("approval.resolved approved events = %d, want 1 (no second resolve)", count)
	}
}

// holdHarness drives the Run workflow directly with a real settings thread and
// the RunSignals object, for scenarios the gateway does not need to be in.
type holdHarness struct {
	t         *testing.T
	ctx       context.Context
	js        jetstream.JetStream
	ing       *restatex.Ingress
	w         *agent.RunWorkflow
	records   *runrecord.Store
	approvals *approvalstate.Store
	keys      keyring.KeyManager
	tool      *approvalTool
	lander    *recordingLander
	settings  appauth.Settings
	in        agent.RunInput
	tk        tenancy.Key
	reg       *appauth.Registry
}

type holdHarnessOpts struct {
	waitSecs     uint32
	holdSecs     uint32
	history      []llm.Message
	script       func(n int32) []string
	kvRegistry   bool
	issuerSource agent.IssuerRegistry
}

func newHoldHarness(t *testing.T, opts holdHarnessOpts) *holdHarness {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)

	_, js := testenv.NATS(t)
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	approvals, err := approvalstate.Open(ctx, js)
	if err != nil {
		t.Fatalf("approvalstate.Open: %v", err)
	}
	keys := testenv.Keys(t)
	caps := map[appauth.Capability]appauth.Endpoint{
		appauth.CapSignals: capabilityEndpoint(appauth.CapSignals),
		appauth.CapLanding: capabilityEndpoint(appauth.CapLanding),
	}
	var (
		issuerSource agent.IssuerRegistry
		reg          *appauth.Registry
	)
	switch {
	case opts.issuerSource != nil:
		issuerSource = opts.issuerSource
	case opts.kvRegistry:
		path := writeCapabilityRegistryFile(t, capabilityRegistryDoc(caps))
		fileReg, err := appauth.LoadIssuers(path, false)
		if err != nil {
			t.Fatalf("LoadIssuers: %v", err)
		}
		if err := appauth.ApplyIssuers(ctx, js, fileReg, false, io.Discard); err != nil {
			t.Fatalf("ApplyIssuers: %v", err)
		}
		reg, err = appauth.LoadIssuersFromKV(ctx, js, false)
		if err != nil {
			t.Fatalf("LoadIssuersFromKV: %v", err)
		}
		issuerSource = reg
	default:
		issuerSource = &scriptedIssuerSource{issuer: appauth.Issuer{
			Iss:          appTestIssuer,
			DeploymentID: appTestDeploymentID,
			Name:         "app",
			Capabilities: caps,
		}}
	}

	script := opts.script
	if script == nil {
		script = func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", `{"title":"test"}`)
			}
			return text("done")
		}
	}
	llmSrv := scriptedLiteLLM(t, script)
	tool := &approvalTool{}
	lander := &recordingLander{}
	w := &agent.RunWorkflow{
		LLM:          llm.NewOpenAICompatible(llmSrv.URL, "test-key", nil),
		Model:        "test-model",
		Models:       []string{"test-model"},
		ModelClasses: map[string]string{"test-model": agent.ModelClassLocal},
		MaxSteps:     5,
		Registry:     tools.NewRegistry(tool),
		Pub:          events.NewPublisher(js),
		Audit:        js,
		JS:           js,
		Keys:         keys,
		Records:      records,
		Approvals:    approvals,
		Issuers:      issuerSource,
		Lander:       lander,
	}
	ing := testenv.RestateEndpoint(t,
		restate.Reflect(w),
		restate.Reflect(&appSettingsThread{}),
		restate.Reflect(&runsignals.Object{Approvals: approvals}),
		restate.Reflect(&runsignals.Gate{Callers: callerauthtest.Verifier()}),
	)
	w.Ingress = &ing

	settings := appLimitSettings("t1", "s1")
	settings.ApprovalWaitSeconds = opts.waitSecs
	settings.ApprovalHoldSeconds = opts.holdSecs
	const runID = "run-hold"
	tk := tenancy.KeyFor(appTestIssuer, "t1")
	at := appauth.InternalThreadID(appTestIssuer, "s1")
	in := appRunInput(settings, runID, time.Now().Unix())
	in.RunID = runID
	in.ThreadID = at
	in.MJTI = "mjti-hold-1"
	in.Capabilities = caps
	if opts.history != nil {
		in.History = opts.history
	}
	var put agent.PutResult
	if err := ing.Call(ctx, "Thread", agent.ThreadKey(tk, at), "PutSettings", settings, &put); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
	if err := testenv.RelaySend(ctx, &ing, testenv.RelayWorkflow, "Run", runID, "Run", in); err != nil {
		t.Fatalf("start run: %v", err)
	}
	return &holdHarness{
		t: t, ctx: ctx, js: js, ing: &ing, w: w,
		records: records, approvals: approvals, keys: keys, tool: tool,
		lander: lander, settings: settings, in: in, tk: tk, reg: reg,
	}
}

func (h *holdHarness) finish() agent.RunOutput {
	h.t.Helper()
	var out agent.RunOutput
	if err := waitWorkflowOutput(h.ctx, h.t, h.ing, h.in.RunID, &out); err != nil {
		h.t.Fatalf("WorkflowOutput: %v", err)
	}
	return out
}

func (h *holdHarness) heldStore() *heldstate.Store {
	h.t.Helper()
	rk, err := runkeys.Open(h.ctx, h.js, h.keys, h.tk)
	if err != nil {
		h.t.Fatalf("runkeys.Open: %v", err)
	}
	hs, err := heldstate.Open(h.ctx, h.js, rk, h.tk)
	if err != nil {
		h.t.Fatalf("heldstate.Open: %v", err)
	}
	return hs
}

// capabilityRegistryDoc renders an issuer registry file with caps enabled.
func capabilityRegistryDoc(caps map[appauth.Capability]appauth.Endpoint) string {
	var b strings.Builder
	fmt.Fprintf(&b, "deployment_id: %s\nissuers:\n  - iss: %s\n    name: app\n    jwks_url: %s\n    dev: true\n",
		appTestDeploymentID, appTestIssuer, appTestIssuer+"/jwks.json")
	if len(caps) > 0 {
		b.WriteString("    capabilities:\n")
		for _, c := range []appauth.Capability{appauth.CapSignals, appauth.CapLanding} {
			ep, ok := caps[c]
			if !ok {
				continue
			}
			fmt.Fprintf(&b, "      %s:\n        endpoint: %s\n        audience: %s\n", c, ep.URL, ep.Audience)
		}
	}
	return b.String()
}

func capabilityKey(h *holdHarness, approvalID string) string {
	key, err := approvalstate.Key(h.tk, h.in.RunID, approvalID)
	if err != nil {
		h.t.Fatalf("approvalstate.Key: %v", err)
	}
	return key
}

func waitApprovalRecState(ctx context.Context, t *testing.T, approvals *approvalstate.Store, key, want string) approvalstate.Record {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		rec, err := approvals.Get(ctx, key)
		if err == nil && rec.State == want {
			return rec
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for approval state %s: %v", want, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatalf("approval never reached state %s", want)
	return approvalstate.Record{}
}

// TestHoldStateTooLargeRefused proves a hold whose state exceeds the named
// limit is refused before sealing: no held object is written, the approval is
// not faked as expired, the audit record says refused/hold_state_too_large with
// no content and the tool does not run.
func TestHoldStateTooLargeRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	collect, restoreMetrics := telemetry.InstallTestMetricReader()
	t.Cleanup(restoreMetrics)
	const canary = "HOLD-STATE-CANARY-9f2c"
	history := []llm.Message{
		{Role: "assistant", Content: canary + strings.Repeat("x", agent.MaxHeldStateBytes+1024)},
		{Role: "user", Content: "hi"},
	}
	h := newHoldHarness(t, holdHarnessOpts{waitSecs: 1, holdSecs: 600, history: history})
	asked := waitApprovalRequest(h.ctx, t, h.js, h.in.RunID)
	out := h.finish()
	if out.StopReason != "hold_state_too_large" {
		t.Fatalf("StopReason = %q, want hold_state_too_large", out.StopReason)
	}
	if got := h.tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
	if got := len(h.lander.snapshot()); got != 0 {
		t.Errorf("Lander calls = %d, want 0", got)
	}
	rec := waitApprovalRecState(h.ctx, t, h.approvals, capabilityKey(h, asked.ApprovalID), approvalstate.StateExpired)
	if rec.State != approvalstate.StateExpired {
		t.Errorf("approval state = %q, want expired", rec.State)
	}
	if _, err := h.heldStore().Peek(h.ctx, h.in.ThreadID, h.in.RunID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Peek = %v, want ErrExpired (no held record written)", err)
	}
	objects, err := h.js.ObjectStore(h.ctx, "held-"+h.tk.String())
	if err != nil {
		t.Fatalf("ObjectStore: %v", err)
	}
	if _, err := objects.GetInfo(h.ctx, h.in.ThreadID+"/"+h.in.RunID); err == nil {
		t.Errorf("held object exists after an oversize refusal")
	}
	evs := resolvedEvents(h.ctx, t, h.js, h.in.RunID)
	if hasResolvedReason(evs, asked.ApprovalID, "expired") {
		t.Errorf("events faked approval.resolved reason expired")
	}
	if hasResolvedReason(evs, asked.ApprovalID, "held") {
		t.Errorf("events published approval.resolved reason held for an oversize refusal")
	}
	auditRec, raw := waitAuditRecord(h.ctx, t, h.js, h.tk, h.in.RunID)
	if auditRec.Outcome != "refused" || auditRec.RefusalReason != "hold_state_too_large" {
		t.Errorf("audit outcome = %q refusal_reason = %q, want refused / hold_state_too_large", auditRec.Outcome, auditRec.RefusalReason)
	}
	if strings.Contains(raw, canary) {
		t.Errorf("audit record contains held-state content")
	}
	var refusals int64
	for _, p := range collect() {
		if p.Name != "agentruntime.app.refusals" || p.Labels["reason"] != "hold_state_too_large" {
			continue
		}
		if p.Labels["app"] != testAppName.String() || p.Labels["typ"] != "run" {
			t.Errorf("hold_state_too_large refusal labels = %v, want app=%q typ=run", p.Labels, testAppName)
		}
		refusals += p.Value
	}
	if refusals != 1 {
		t.Errorf("hold_state_too_large refusals = %d, want 1", refusals)
	}
}

// TestCapabilityRemovalExpiresHeld proves removing the signals capability moves
// a held approval to expired through RunSignals/Transition (author
// capability_off) and ends the run record; a later continuation would see
// continuation_expired and GetRunStatus ended.
func TestCapabilityRemovalExpiresHeld(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	h := newHoldHarness(t, holdHarnessOpts{waitSecs: 1, holdSecs: 600, kvRegistry: true})
	asked := waitApprovalRequest(h.ctx, t, h.js, h.in.RunID)
	waitRunState(h.ctx, t, h.records, h.tk, h.in.RunID, runrecord.StateHeld)
	if out := h.finish(); out.StopReason != "awaiting_approval" {
		t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
	}
	watchCtx, stopWatch := context.WithCancel(h.ctx)
	t.Cleanup(stopWatch)
	go agent.WatchIssuerCapabilityRemovals(watchCtx, h.reg, h.w)
	// Let the watcher subscribe before the registry change.
	time.Sleep(200 * time.Millisecond)

	// Remove signals while keeping landing.
	denied := map[appauth.Capability]appauth.Endpoint{
		appauth.CapLanding: capabilityEndpoint(appauth.CapLanding),
	}
	path := writeCapabilityRegistryFile(t, capabilityRegistryDoc(denied))
	desired, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("LoadIssuers(removal): %v", err)
	}
	if err := appauth.ApplyIssuers(h.ctx, h.js, desired, true, io.Discard); err != nil {
		t.Fatalf("ApplyIssuers(removal): %v", err)
	}
	rec := waitApprovalRecState(h.ctx, t, h.approvals, capabilityKey(h, asked.ApprovalID), approvalstate.StateExpired)
	if rec.Author != "capability_off" {
		t.Errorf("approval author = %q, want capability_off", rec.Author)
	}
	waitRunState(h.ctx, t, h.records, h.tk, h.in.RunID, runrecord.StateFinished)
	if _, err := h.heldStore().Peek(h.ctx, h.in.ThreadID, h.in.RunID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state after capability removal = %v, want ErrExpired (Discard)", err)
	}
	found := false
	for _, p := range historyResolvedEvents(h.ctx, t, h.js, h.in.RunID) {
		if p.ApprovalID == asked.ApprovalID && p.Reason == "capability_off" {
			found = true
			if p.Approved {
				t.Errorf("approval.resolved capability_off approved = true, want false")
			}
		}
	}
	if !found {
		t.Errorf("events lack approval.resolved reason capability_off: %+v", historyResolvedEvents(h.ctx, t, h.js, h.in.RunID))
	}
}

// TestCapabilitySuspensionKeepsHeld proves an endpoint or audience change that
// suspends a capability leaves a held approval held (SIG-25).
func TestCapabilitySuspensionKeepsHeld(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	h := newHoldHarness(t, holdHarnessOpts{waitSecs: 1, holdSecs: 600, kvRegistry: true})
	asked := waitApprovalRequest(h.ctx, t, h.js, h.in.RunID)
	waitRunState(h.ctx, t, h.records, h.tk, h.in.RunID, runrecord.StateHeld)
	if out := h.finish(); out.StopReason != "awaiting_approval" {
		t.Fatalf("StopReason = %q, want awaiting_approval", out.StopReason)
	}
	watchCtx, stopWatch := context.WithCancel(h.ctx)
	t.Cleanup(stopWatch)
	go agent.WatchIssuerCapabilityRemovals(watchCtx, h.reg, h.w)
	time.Sleep(200 * time.Millisecond)

	changes, stopChanges := h.reg.Subscribe()
	t.Cleanup(stopChanges)
	applyAndWait := func(name string, caps map[appauth.Capability]appauth.Endpoint) {
		t.Helper()
		path := writeCapabilityRegistryFile(t, capabilityRegistryDoc(caps))
		desired, err := appauth.LoadIssuers(path, false)
		if err != nil {
			t.Fatalf("LoadIssuers(%s): %v", name, err)
		}
		if err := appauth.ApplyIssuers(h.ctx, h.js, desired, false, io.Discard); err != nil {
			t.Fatalf("ApplyIssuers(%s): %v", name, err)
		}
		select {
		case <-changes:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: registry change did not propagate", name)
		}
		// Give the capability watcher time to process the same change.
		time.Sleep(300 * time.Millisecond)
		rec := waitApprovalRecState(h.ctx, t, h.approvals, capabilityKey(h, asked.ApprovalID), approvalstate.StateHeld)
		if rec.Author != "run:"+h.in.RunID {
			t.Errorf("%s: approval author = %q, want the run author", name, rec.Author)
		}
		if runRec := h.runRecordState(); runRec != runrecord.StateHeld {
			t.Errorf("%s: run record state = %q, want held", name, runRec)
		}
	}
	// Endpoint change on signals suspends it; audience change on landing
	// suspends that one.
	applyAndWait("endpoint", map[appauth.Capability]appauth.Endpoint{
		appauth.CapSignals: {URL: appTestIssuer + "/svc2", Audience: "signals-aud"},
		appauth.CapLanding: capabilityEndpoint(appauth.CapLanding),
	})
	applyAndWait("audience", map[appauth.Capability]appauth.Endpoint{
		appauth.CapSignals: {URL: appTestIssuer + "/svc2", Audience: "signals-aud"},
		appauth.CapLanding: {URL: appTestIssuer + "/svc", Audience: "landing-aud2"},
	})
	if _, err := h.heldStore().Peek(h.ctx, h.in.ThreadID, h.in.RunID, time.Now()); err != nil {
		t.Errorf("held state after suspension = %v, want the state kept", err)
	}
}

func (h *holdHarness) runRecordState() string {
	h.t.Helper()
	rec, err := h.records.Get(h.ctx, h.tk, h.in.RunID)
	if err != nil {
		h.t.Fatalf("records.Get: %v", err)
	}
	return rec.State
}

// scriptedExpiryIngress is a test Ingress for capability-expiry sweeps. It
// records every Transition call and can fail a prefix of them with a scripted
// error, so a test can prove retries and error aggregation without Restate.
type scriptedExpiryIngress struct {
	mu     sync.Mutex
	calls  int
	failed int
	fail   func(service, key string) error
}

func (f *scriptedExpiryIngress) Call(_ context.Context, service, key, _ string, in, out any) error {
	f.mu.Lock()
	f.calls++
	fail := f.fail
	f.mu.Unlock()
	// A transition goes through the gate, which is unkeyed: the object it
	// targets is in the input.
	if gi, ok := in.(runsignals.GateInput); ok {
		key = gi.ObjectKey
	}
	if fail != nil {
		if err := fail(service, key); err != nil {
			f.mu.Lock()
			f.failed++
			f.mu.Unlock()
			return err
		}
	}
	if res, ok := out.(*runsignals.TransitionResult); ok {
		gi, _ := in.(runsignals.GateInput)
		ti := gi.Transition
		*res = runsignals.TransitionResult{
			Won:     true,
			Current: approvalstate.Record{State: ti.To, Author: ti.Author},
		}
	}
	return nil
}

func (f *scriptedExpiryIngress) ResolveAwakeable(context.Context, string, any) error { return nil }

// CallIdempotent forwards to Call; the key is not modelled.
func (f *scriptedExpiryIngress) CallIdempotent(ctx context.Context, service, key, handler, _ string, in, out any) error {
	return f.Call(ctx, service, key, handler, in, out)
}

func (f *scriptedExpiryIngress) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *scriptedExpiryIngress) failedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failed
}

// capabilityHarness is a Restate-free capability-expiry harness: a real NATS
// run-record store and held-state store with a scripted ingress.
type capabilityHarness struct {
	t       *testing.T
	ctx     context.Context
	js      jetstream.JetStream
	records *runrecord.Store
	w       *agent.RunWorkflow
	ing     *scriptedExpiryIngress
	tk      tenancy.Key
	at      string
}

func newCapabilityHarness(t *testing.T) *capabilityHarness {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	_, js := testenv.NATS(t)
	records, err := runrecord.Open(ctx, js)
	if err != nil {
		t.Fatalf("runrecord.Open: %v", err)
	}
	ing := &scriptedExpiryIngress{}
	w := &agent.RunWorkflow{
		Records: records,
		Ingress: ing,
		JS:      js,
		Keys:    testenv.Keys(t),
		Pub:     events.NewPublisher(js),
	}
	return &capabilityHarness{
		t: t, ctx: ctx, js: js, records: records, w: w, ing: ing,
		tk: tenancy.KeyFor(appTestIssuer, "t1"),
		at: appauth.InternalThreadID(appTestIssuer, "s1"),
	}
}

func (h *capabilityHarness) seedHeld(run, approvalID, mjti string) {
	h.t.Helper()
	if err := h.records.Put(h.ctx, run, runrecord.Record{
		TenantKey:       h.tk,
		IssuerKey:       tenancy.IssuerKeyFor(appTestIssuer),
		AT:              h.at,
		MJTI:            mjti,
		State:           runrecord.StateHeld,
		PendingApproval: approvalID,
	}); err != nil {
		h.t.Fatalf("records.Put(%s): %v", run, err)
	}
}

func (h *capabilityHarness) state(run string) string {
	h.t.Helper()
	rec, err := h.records.Get(h.ctx, h.tk, run)
	if err != nil {
		h.t.Fatalf("records.Get(%s): %v", run, err)
	}
	return rec.State
}

// TestCapabilityExpiryContinuesPastErrorsAndAggregates proves one run's expiry
// failure does not stop the sweep: the remaining runs are still expired, the
// failures are returned aggregated, and a retry finishes the failed ones.
func TestCapabilityExpiryContinuesPastErrorsAndAggregates(t *testing.T) {
	h := newCapabilityHarness(t)
	h.seedHeld("run_cap_a", "aw_cap_a", "mjti_cap_a")
	h.seedHeld("run_cap_b", "aw_cap_b", "mjti_cap_b")
	h.seedHeld("run_cap_c", "aw_cap_c", "mjti_cap_c")
	errA := errors.New("expire run_cap_a failed")
	errB := errors.New("expire run_cap_b failed")
	var mu sync.Mutex
	failed := map[string]bool{}
	restore := agent.SetBeforeCapabilityExpiryForTest(func(run string) error {
		mu.Lock()
		defer mu.Unlock()
		if failed[run] {
			return nil
		}
		switch run {
		case "run_cap_a":
			failed[run] = true
			return errA
		case "run_cap_b":
			failed[run] = true
			return errB
		}
		return nil
	})
	t.Cleanup(restore)

	err := h.w.ExpireOnCapabilityRemoval(h.ctx, appTestIssuer)
	if err == nil {
		t.Fatal("ExpireOnCapabilityRemoval = nil, want the two per-run errors")
	}
	if !errors.Is(err, errA) || !errors.Is(err, errB) {
		t.Errorf("ExpireOnCapabilityRemoval error = %v, want both errA and errB aggregated", err)
	}
	if got := h.state("run_cap_c"); got != runrecord.StateFinished {
		t.Errorf("run_cap_c state = %q, want finished (the sweep continued past errors)", got)
	}
	if got := h.state("run_cap_a"); got != runrecord.StateHeld {
		t.Errorf("run_cap_a state = %q, want held after its failed attempt", got)
	}
	if got := h.state("run_cap_b"); got != runrecord.StateHeld {
		t.Errorf("run_cap_b state = %q, want held after its failed attempt", got)
	}
	if err := h.w.ExpireOnCapabilityRemoval(h.ctx, appTestIssuer); err != nil {
		t.Fatalf("retry ExpireOnCapabilityRemoval: %v", err)
	}
	for _, run := range []string{"run_cap_a", "run_cap_b"} {
		if got := h.state(run); got != runrecord.StateFinished {
			t.Errorf("%s state after retry = %q, want finished", run, got)
		}
	}
}

// TestCapabilityRemovalStartupSweep proves a held run whose issuer lost its
// hold capability while the watcher was down is expired at startup, without any
// registry change event.
func TestCapabilityRemovalStartupSweep(t *testing.T) {
	h := newCapabilityHarness(t)
	h.seedHeld("run_sweep", "aw_sweep", "mjti_sweep")
	// The registry has landing only: signals was removed while the node was down.
	reg := newCapabilityRegistry(t, appTestIssuer+"/jwks.json", appauth.CapLanding)
	agent.WatchIssuerCapabilityRemovals(h.ctx, reg, h.w)
	if got := h.state("run_sweep"); got != runrecord.StateFinished {
		t.Fatalf("run_sweep state = %q, want finished from the startup sweep", got)
	}
	found := false
	for _, p := range historyResolvedEvents(h.ctx, t, h.js, "run_sweep") {
		if p.ApprovalID == "aw_sweep" && p.Reason == "capability_off" && !p.Approved {
			found = true
		}
	}
	if !found {
		t.Errorf("startup sweep published no approval.resolved capability_off: %+v", historyResolvedEvents(h.ctx, t, h.js, "run_sweep"))
	}
}

// TestCapabilityRemovalRetriesWithBackoff proves a failed expiry is retried
// with exponential backoff until it succeeds, and the watcher log carries a
// fixed message rather than the ingress error path.
func TestCapabilityRemovalRetriesWithBackoff(t *testing.T) {
	h := newCapabilityHarness(t)
	h.seedHeld("run_retry", "aw_retry", "mjti_retry")
	const canary = "INGRESS-PATH-CANARY-4a7e"
	var callMu sync.Mutex
	callN := 0
	h.ing.fail = func(_, _ string) error {
		callMu.Lock()
		callN++
		n := callN
		callMu.Unlock()
		if n > 2 {
			return nil
		}
		return fmt.Errorf("restatex: POST /RunSignals/%s/invoke: %w", canary, errors.New("unavailable"))
	}
	var mu sync.Mutex
	var delays []time.Duration
	restore := agent.SetCapabilityRetryForTest(25*time.Millisecond, 40*time.Millisecond, func(_ context.Context, d time.Duration) error {
		mu.Lock()
		delays = append(delays, d)
		mu.Unlock()
		return nil
	})
	t.Cleanup(restore)
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	reg := newCapabilityRegistry(t, appTestIssuer+"/jwks.json", appauth.CapLanding)
	watchCtx, stopWatch := context.WithCancel(h.ctx)
	t.Cleanup(stopWatch)
	done := make(chan struct{})
	go func() {
		defer close(done)
		agent.WatchIssuerCapabilityRemovals(watchCtx, reg, h.w)
	}()
	// Let two attempts fail, then let the third succeed.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if h.ing.failedCount() >= 2 && h.state("run_retry") == runrecord.StateFinished {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	stopWatch()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("capability watcher did not stop")
	}
	if got := h.state("run_retry"); got != runrecord.StateFinished {
		t.Fatalf("run_retry state = %q, want finished after retries", got)
	}
	if got := h.ing.callCount(); got < 3 {
		t.Errorf("Transition calls = %d, want at least 3 (two failures then a retry)", got)
	}
	mu.Lock()
	gotDelays := append([]time.Duration(nil), delays...)
	mu.Unlock()
	if len(gotDelays) < 2 || gotDelays[0] != 25*time.Millisecond || gotDelays[1] != 40*time.Millisecond {
		// First delay is initial (25ms); the second is doubled and capped at 40ms.
		t.Errorf("retry delays = %v, want [25ms, 40ms]", gotDelays)
	}
	if strings.Contains(logs.String(), canary) {
		t.Errorf("watcher log carried the ingress path canary: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "agent: expire held approvals at startup failed") {
		t.Errorf("watcher log = %s, want the fixed capability failure message", logs.String())
	}
}

// TestCapabilityRemovalChangeLogStripsIngressPath proves the removal-change
// watcher log is a fixed message: an ingress error carrying the tenant key and
// run id (here a canary path) never reaches the log.
func TestCapabilityRemovalChangeLogStripsIngressPath(t *testing.T) {
	h := newCapabilityHarness(t)
	h.seedHeld("run_cap_log", "aw_cap_log", "mjti_cap_log")
	caps := map[appauth.Capability]appauth.Endpoint{
		appauth.CapSignals: capabilityEndpoint(appauth.CapSignals),
		appauth.CapLanding: capabilityEndpoint(appauth.CapLanding),
	}
	initialPath := writeCapabilityRegistryFile(t, capabilityRegistryDoc(caps))
	initial, err := appauth.LoadIssuers(initialPath, false)
	if err != nil {
		t.Fatalf("LoadIssuers(initial): %v", err)
	}
	if err := appauth.ApplyIssuers(h.ctx, h.js, initial, false, io.Discard); err != nil {
		t.Fatalf("ApplyIssuers(initial): %v", err)
	}
	reg, err := appauth.LoadIssuersFromKV(h.ctx, h.js, false)
	if err != nil {
		t.Fatalf("LoadIssuersFromKV: %v", err)
	}
	const canary = "INGRESS-PATH-CANARY-7c2d"
	var callMu sync.Mutex
	callN := 0
	h.ing.fail = func(_, _ string) error {
		callMu.Lock()
		callN++
		n := callN
		callMu.Unlock()
		if n > 1 {
			return nil
		}
		return fmt.Errorf("restatex: POST /RunSignals/%s/invoke: %w", canary, errors.New("unavailable"))
	}
	restore := agent.SetCapabilityRetryForTest(5*time.Millisecond, 10*time.Millisecond, func(context.Context, time.Duration) error {
		return nil
	})
	t.Cleanup(restore)
	var logs lockedBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	watchCtx, stopWatch := context.WithCancel(h.ctx)
	t.Cleanup(stopWatch)
	go agent.WatchIssuerCapabilityRemovals(watchCtx, reg, h.w)
	time.Sleep(200 * time.Millisecond)
	denied := map[appauth.Capability]appauth.Endpoint{
		appauth.CapLanding: capabilityEndpoint(appauth.CapLanding),
	}
	deniedPath := writeCapabilityRegistryFile(t, capabilityRegistryDoc(denied))
	desired, err := appauth.LoadIssuers(deniedPath, false)
	if err != nil {
		t.Fatalf("LoadIssuers(denied): %v", err)
	}
	if err := appauth.ApplyIssuers(h.ctx, h.js, desired, true, io.Discard); err != nil {
		t.Fatalf("ApplyIssuers(denied): %v", err)
	}
	waitRunState(h.ctx, t, h.records, h.tk, "run_cap_log", runrecord.StateFinished)
	stopWatch()
	if strings.Contains(logs.String(), canary) {
		t.Errorf("capability watcher log carried the ingress path canary: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "agent: expire held approvals after capability removal failed") {
		t.Errorf("capability watcher log = %s, want the fixed removal failure message", logs.String())
	}
}
