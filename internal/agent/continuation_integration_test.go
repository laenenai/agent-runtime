package agent_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	restate "github.com/restatedev/sdk-go"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/heldstate"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// heldArgs are the arguments of the action every continuation test holds.
const heldArgs = `{"title":"test"}`

// contTool is the held write tool. It counts its calls, records the model calls
// made before each one and the arguments it ran with, and can block until a
// test releases it.
type contTool struct {
	calls      atomic.Int32
	modelCalls *atomic.Int32
	mu         sync.Mutex
	seenModel  []int32
	seenArgs   []string
	started    chan struct{}
	release    chan struct{}
	// failTerminal makes every call fail with a terminal error after it ran.
	failTerminal bool
}

func (t *contTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "write_note",
		Description: "Write a note.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{"title":{"type":"string"}}}`),
	}
}

func (t *contTool) Kind() tools.Kind { return tools.KindLocal }

func (t *contTool) Approval() bool { return true }

func (t *contTool) Invoke(ctx context.Context, _ tools.Env, args json.RawMessage) (tools.Result, error) {
	t.calls.Add(1)
	t.mu.Lock()
	t.seenModel = append(t.seenModel, t.modelCalls.Load())
	t.seenArgs = append(t.seenArgs, string(args))
	t.mu.Unlock()
	if t.started != nil {
		select {
		case t.started <- struct{}{}:
		default:
		}
	}
	if t.release != nil {
		select {
		case <-t.release:
		case <-ctx.Done():
			return tools.Result{}, ctx.Err()
		}
	}
	if t.failTerminal {
		return tools.Result{}, restate.TerminalErrorf("write_note failed for good")
	}
	return tools.Result{Content: "note created"}, nil
}

func (t *contTool) snapshot() ([]int32, []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]int32(nil), t.seenModel...), append([]string(nil), t.seenArgs...)
}

type contOpts struct {
	holdSecs          uint32
	script            func(n int32) []string
	configureSettings func(*appauth.Settings)
	block             bool
	failTerminal      bool
}

// newContinuationWorld builds a two-gateway world whose first model call asks
// for write_note (held after a 1 s wait) and whose later calls answer "done",
// unless opts names another script.
func newContinuationWorld(t *testing.T, opts contOpts) (*cancelWorld, *contTool, *atomic.Int32) {
	t.Helper()
	var modelCalls atomic.Int32
	tool := &contTool{modelCalls: &modelCalls, failTerminal: opts.failTerminal}
	if opts.block {
		tool.started = make(chan struct{}, 1)
		tool.release = make(chan struct{})
	}
	script := opts.script
	if script == nil {
		script = func(n int32) []string {
			if n == 1 {
				return toolCall("write_note", heldArgs)
			}
			return text("done")
		}
	}
	hold := opts.holdSecs
	if hold == 0 {
		hold = 600
	}
	w := newCancelWorld(t, cancelWorldOpts{
		waitSecs:          1,
		holdSecs:          hold,
		regTools:          []tools.Tool{tool},
		configureSettings: opts.configureSettings,
		script: func(n int32) []string {
			modelCalls.Add(1)
			return script(n)
		},
	})
	return w, tool, &modelCalls
}

// holdRun starts a run and waits until it has ended awaiting approval.
func (w *cancelWorld) holdRun(t *testing.T) (string, string, approvalAsked) {
	t.Helper()
	mjti := w.newMJTI()
	runID := w.start(mjti)
	asked := w.waitHeld(t, runID)
	if out := w.waitRunOutput(t, runID); out.StopReason != "awaiting_approval" {
		t.Fatalf("held run StopReason = %q, want awaiting_approval", out.StopReason)
	}
	return runID, mjti, asked
}

// continuationToken signs a fresh message token over the empty message list
// (README §2.4: a continuation carries no new message).
func (w *cancelWorld) continuationToken(mjti string) string {
	w.t.Helper()
	digest, err := appauth.MessagesDigest(nil)
	if err != nil {
		w.t.Fatalf("MessagesDigest: %v", err)
	}
	now := time.Now()
	return w.app.SignMessage(appauth.MessageToken{
		Iss:             appTestIssuer,
		Sub:             "u1",
		Tenant:          "t1",
		Thread:          "s1",
		SettingsVersion: 1,
		Messages:        digest,
		JTI:             mjti,
		IAT:             now.Unix(),
		EXP:             now.Unix() + 900,
	})
}

// contCommand names the approval command a continuation carries.
type contCommand struct {
	thread, mjti, run, approval, actionHash, decision string
}

// continuationApproval signs one app-approval+jwt for a held approval. Each
// call has a fresh jti, as Kin's outbox re-signs.
func (w *cancelWorld) continuationApproval(c contCommand) string {
	w.t.Helper()
	w.approveSeq++
	thread := c.thread
	if thread == "" {
		thread = "s1"
	}
	decision := c.decision
	if decision == "" {
		decision = "approve"
	}
	now := time.Now()
	return w.app.SignApproval(map[string]any{
		"tenant": "t1", "thread": thread, "mjti": c.mjti,
		"run": c.run, "approval": c.approval, "action_hash": c.actionHash,
		"approver": destructiveApprover, "decision": decision, "confirmation": "",
		"jti": fmt.Sprintf("cont_approval_%d_%d", now.UnixNano(), w.approveSeq),
		"iat": now.Unix(), "exp": now.Unix() + 300,
	})
}

// sendContinuation sends one continuation through gw and returns the new run.
func (w *cancelWorld) sendContinuation(gw threadsv1connect.ThreadServiceClient, token, prevRun, command string) (string, error) {
	req := connect.NewRequest(&threadsv1.SendMessageRequest{
		ThreadId: "s1",
		Continuation: &threadsv1.Continuation{
			PrevRunId:   prevRun,
			AppApproval: command,
		},
	})
	req.Header().Set("Authorization", "Bearer "+token)
	res, err := gw.SendMessage(w.ctx, req)
	if err != nil {
		return "", err
	}
	return res.Msg.GetRunId(), nil
}

// continueHeld continues a held run with a fresh mjti and the given decision.
func (w *cancelWorld) continueHeld(runID, mjti string, asked approvalAsked, decision string) (string, string, error) {
	newMJTI := w.newMJTI()
	cmd := w.continuationApproval(contCommand{
		mjti: mjti, run: runID, approval: asked.ApprovalID, actionHash: asked.ActionHash, decision: decision,
	})
	newRun, err := w.sendContinuation(w.gwA, w.continuationToken(newMJTI), runID, cmd)
	return newRun, newMJTI, err
}

// requireRefusal asserts a FailedPrecondition RPC error carrying code.
func requireRefusal(t *testing.T, err error, code string) {
	t.Helper()
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("SendMessage code = %v (err %v), want FailedPrecondition %s", connect.CodeOf(err), err, code)
	}
	if !strings.Contains(err.Error(), code) {
		t.Fatalf("SendMessage error = %v, want %s", err, code)
	}
}

// requireHeldUnclaimed asserts the held state of runID is still there and
// unclaimed, so a later continuation can claim it.
func (w *cancelWorld) requireHeldUnclaimed(t *testing.T, runID string) {
	t.Helper()
	if _, err := w.heldStore(t).Peek(w.ctx, w.at, runID, time.Now()); err != nil {
		t.Fatalf("held state Peek = %v, want the state unclaimed", err)
	}
}

// requireNoRunFor asserts no run was started for the continuation's mjti.
func (w *cancelWorld) requireNoRunFor(t *testing.T, mjti string) {
	t.Helper()
	if run, err := w.records.RunForMJTI(w.ctx, w.tk, w.at, mjti); !errors.Is(err, runrecord.ErrNotFound) {
		t.Fatalf("RunForMJTI(%s) = %q, %v; want no run", mjti, run, err)
	}
}

// TestContinuationExpired (CON-1) proves a continuation after held_until, or of
// a run with no held state, is refused by SendMessage itself with
// failed_precondition continuation_expired, and starts nothing.
func TestContinuationExpired(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{holdSecs: 2})
	runID, mjti, asked := w.holdRun(t)
	rec := w.runRecord(t, runID)
	if wait := time.Until(time.Unix(rec.HeldUntil+1, 0)); wait > 0 {
		time.Sleep(wait)
	}
	_, newMJTI, err := w.continueHeld(runID, mjti, asked, "approve")
	requireRefusal(t, err, "continuation_expired")
	w.requireNoRunFor(t, newMJTI)

	// A run with no held state at all answers the same.
	absent := w.continuationApproval(contCommand{
		mjti: mjti, run: "no_such_run", approval: asked.ApprovalID, actionHash: asked.ActionHash,
	})
	_, err = w.sendContinuation(w.gwA, w.continuationToken(w.newMJTI()), "no_such_run", absent)
	requireRefusal(t, err, "continuation_expired")
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
}

// TestContinuationMismatch (CON-2) proves a command whose action_hash differs
// from the held action's is refused with approval_mismatch and leaves the held
// state and the approval untouched.
func TestContinuationMismatch(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{})
	runID, mjti, asked := w.holdRun(t)
	other, err := appauth.ActionHash("write_note", json.RawMessage(`{"title":"other"}`))
	if err != nil {
		t.Fatalf("ActionHash: %v", err)
	}
	newMJTI := w.newMJTI()
	cmd := w.continuationApproval(contCommand{mjti: mjti, run: runID, approval: asked.ApprovalID, actionHash: other})
	_, err = w.sendContinuation(w.gwA, w.continuationToken(newMJTI), runID, cmd)
	requireRefusal(t, err, "approval_mismatch")
	w.requireNoRunFor(t, newMJTI)
	w.requireHeldUnclaimed(t, runID)
	if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateHeld {
		t.Errorf("approval state = %q, want held", rec.State)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
}

// TestContinuationApprovalIDMismatchRefused (Kin's Task 3 review) proves a
// command naming another approval than the held one is refused with
// approval_mismatch and the held state stays unclaimed.
func TestContinuationApprovalIDMismatchRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{})
	runID, mjti, asked := w.holdRun(t)
	newMJTI := w.newMJTI()
	cmd := w.continuationApproval(contCommand{mjti: mjti, run: runID, approval: "aw_other_approval", actionHash: asked.ActionHash})
	_, err := w.sendContinuation(w.gwA, w.continuationToken(newMJTI), runID, cmd)
	requireRefusal(t, err, "approval_mismatch")
	w.requireNoRunFor(t, newMJTI)
	w.requireHeldUnclaimed(t, runID)
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
}

// TestContinuationLabelAboveCeiling proves a held run whose label the thread's
// current ceiling no longer covers is refused by SendMessage with
// label_above_ceiling.
func TestContinuationLabelAboveCeiling(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{})
	runID, mjti, asked := w.holdRun(t)
	w.lowerCeiling(t)
	_, newMJTI, err := w.continueHeld(runID, mjti, asked, "approve")
	requireRefusal(t, err, "label_above_ceiling")
	w.requireNoRunFor(t, newMJTI)
	w.requireHeldUnclaimed(t, runID)
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
}

// lowerCeiling stores settings version 2 whose ceiling (internal) no longer
// covers the held run's label (confidential).
func (w *cancelWorld) lowerCeiling(t *testing.T) {
	t.Helper()
	s := w.settings
	s.Version = 2
	s.IAT = time.Now().Unix()
	s.Ceiling = labels.Label{Level: "internal"}
	var put agent.PutResult
	if err := w.ing.Call(w.ctx, "Thread", w.threadKey, "PutSettings", s, &put); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
}

// TestContinuationRunsHeldActionFirst (CON-3) proves an approved continuation
// runs the held action, with the stored arguments, before any model call of
// its own; the approval moves held -> decided with the continuation's author,
// the held state is released and the previous run's record ends.
func TestContinuationRunsHeldActionFirst(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, modelCalls := newContinuationWorld(t, contOpts{})
	runID, mjti, asked := w.holdRun(t)
	newRun, newMJTI, err := w.continueHeld(runID, mjti, asked, "approve")
	if err != nil {
		t.Fatalf("continuation SendMessage: %v", err)
	}
	if newRun == "" || newRun == runID {
		t.Fatalf("continuation run id = %q, want a new run", newRun)
	}
	out := w.waitRunOutput(t, newRun)
	if out.StopReason != "final" || out.Final != "done" {
		t.Fatalf("continuation output = %+v, want final done", out)
	}
	// The held call's result comes first in the run's new messages, so the
	// app's transcript answers the held assistant turn (§9a.7).
	if len(out.Messages) < 2 || out.Messages[0].Role != "tool" || out.Messages[0].ToolCallID != "call_1" ||
		out.Messages[0].Content != "note created" || out.Messages[1].Role != "assistant" {
		t.Errorf("continuation messages = %+v, want the held tool result first, then the model's answer", out.Messages)
	}
	if !finishedCarriesToolResult(t, w, newRun, "call_1") {
		t.Error("RUN_FINISHED new_messages lack the held call's tool result")
	}
	seenModel, seenArgs := tool.snapshot()
	if len(seenModel) != 1 || seenModel[0] != 1 {
		t.Errorf("model calls before the held action = %v, want [1]: only the held run's call", seenModel)
	}
	if len(seenArgs) != 1 || seenArgs[0] != heldArgs {
		t.Errorf("held action arguments = %v, want [%s]", seenArgs, heldArgs)
	}
	if got := modelCalls.Load(); got != 2 {
		t.Errorf("model calls = %d, want 2", got)
	}
	approval := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID))
	if approval.State != approvalstate.StateDecided || approval.Decision != "approve" ||
		approval.Approver != destructiveApprover || approval.Author != "continuation:"+newRun {
		t.Errorf("approval record = %+v, want decided by continuation:%s", approval, newRun)
	}
	if rec := w.runRecord(t, newRun); rec.MJTI != newMJTI || rec.State != runrecord.StateFinished {
		t.Errorf("continuation run record = %+v, want finished with its own mjti", rec)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateFinished {
		t.Errorf("held run record state = %q, want finished after the continuation", rec.State)
	}
	if _, err := w.heldStore(t).Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
		t.Errorf("held state Peek = %v, want ErrExpired after Release", err)
	}
	evs := replayEvents(w.ctx, t, w.js, newRun)
	firstTool, firstStep := -1, -1
	for i, e := range evs {
		if e.Type == events.ToolCallStart && firstTool < 0 {
			firstTool = i
		}
		if e.Type == events.StepStarted && firstStep < 0 {
			firstStep = i
		}
	}
	if firstTool < 0 || firstStep < 0 || firstTool > firstStep {
		t.Errorf("continuation events: first tool start at %d, first step at %d; want the held action first", firstTool, firstStep)
	}
}

// TestContinuationReject proves a rejecting continuation never runs the held
// action: the model is told and carries on.
func TestContinuationReject(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{})
	runID, mjti, asked := w.holdRun(t)
	newRun, _, err := w.continueHeld(runID, mjti, asked, "reject")
	if err != nil {
		t.Fatalf("continuation SendMessage: %v", err)
	}
	out := w.waitRunOutput(t, newRun)
	if out.StopReason != "final" {
		t.Fatalf("continuation StopReason = %q, want final", out.StopReason)
	}
	if len(out.Messages) == 0 || out.Messages[0].Role != "tool" || out.Messages[0].ToolCallID != "call_1" ||
		!strings.Contains(out.Messages[0].Content, "denied") {
		t.Errorf("continuation messages = %+v, want the denial for the held call first", out.Messages)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times after a reject, want 0", got)
	}
	approval := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID))
	if approval.State != approvalstate.StateDecided || approval.Decision != "reject" {
		t.Errorf("approval record = %+v, want decided reject", approval)
	}
	found := false
	for _, e := range replayEvents(w.ctx, t, w.js, newRun) {
		if e.Type != events.ToolCallResult {
			continue
		}
		var p struct {
			Content string `json:"content"`
			IsError bool   `json:"is_error"`
		}
		if json.Unmarshal(e.Payload, &p) == nil && p.IsError && strings.Contains(p.Content, "denied") {
			found = true
		}
	}
	if !found {
		t.Error("the continuation published no denied tool result for the held call")
	}
}

// TestApprovalsCountAcrossChain (CON-4) proves max_approvals_per_run counts the
// held run's approvals: with a limit of 1, the continuation's next approval
// request ends the run (policy) instead of asking again.
func TestApprovalsCountAcrossChain(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{
		configureSettings: func(s *appauth.Settings) { s.Limits.MaxApprovalsPerRun = 1 },
		script: func(n int32) []string {
			if n <= 2 {
				return toolCall("write_note", heldArgs)
			}
			return text("done")
		},
	})
	runID, mjti, asked := w.holdRun(t)
	newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
	if err != nil {
		t.Fatalf("continuation SendMessage: %v", err)
	}
	out := w.waitRunOutput(t, newRun)
	if out.StopReason != "stopped" {
		t.Fatalf("continuation StopReason = %q, want stopped: the chain's approvals are spent", out.StopReason)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("write_note ran %d times, want 1 (the held action only)", got)
	}
}

// TestSecondContinuationRefused (CON-5) proves a held run continues at most
// once: a second continuation after the first finished is refused.
func TestSecondContinuationRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{})
	runID, mjti, asked := w.holdRun(t)
	newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
	if err != nil {
		t.Fatalf("first continuation: %v", err)
	}
	w.waitRunOutput(t, newRun)
	_, secondMJTI, err := w.continueHeld(runID, mjti, asked, "approve")
	requireRefusal(t, err, "continuation_expired")
	w.requireNoRunFor(t, secondMJTI)
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("write_note ran %d times, want 1", got)
	}
}

// TestContinuationClaimsWithVerifiedMJTI (Kin's Task 3 review) proves the held
// state is claimed by the continuation the gateway verified (its run id, never
// a request value): while the first continuation holds the claim, a second one
// with another mjti cannot claim it.
func TestContinuationClaimsWithVerifiedMJTI(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{block: true})
	runID, mjti, asked := w.holdRun(t)
	firstRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
	if err != nil {
		t.Fatalf("first continuation: %v", err)
	}
	select {
	case <-tool.started:
	case <-w.ctx.Done():
		t.Fatalf("the held action never started: %v", w.ctx.Err())
	}
	claims, err := w.js.KeyValue(w.ctx, "heldclaim-"+w.tk.String())
	if err != nil {
		t.Fatalf("claim bucket: %v", err)
	}
	entry, err := claims.Get(w.ctx, w.at+"."+runID)
	if err != nil {
		t.Fatalf("claim entry: %v", err)
	}
	if got := string(entry.Value()); got != firstRun {
		t.Errorf("claimant = %q, want the verified continuation run %q", got, firstRun)
	}
	_, secondMJTI, err := w.continueHeld(runID, mjti, asked, "approve")
	requireRefusal(t, err, "continuation_expired")
	w.requireNoRunFor(t, secondMJTI)
	close(tool.release)
	if out := w.waitRunOutput(t, firstRun); out.StopReason != "final" {
		t.Errorf("first continuation StopReason = %q, want final", out.StopReason)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("write_note ran %d times, want 1", got)
	}
}

// TestContinuationToolStopped proves a held action whose tool an app stop now
// covers is refused by SendMessage with tool_not_allowed (§9a.6; R3 checks the
// app's stops, R4 adds GetRunContext's allowed_tools).
func TestContinuationToolStopped(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{})
	runID, mjti, asked := w.holdRun(t)
	cmd := appStopCommand(w.settings, appauth.ControlTarget{Kind: "tool", Name: "write_note"}, "incident")
	if _, _, err := w.store.ApplyStop(w.ctx, w.tk, cmd, time.Now().UTC()); err != nil {
		t.Fatalf("ApplyStop: %v", err)
	}
	_, newMJTI, err := w.continueHeld(runID, mjti, asked, "approve")
	requireRefusal(t, err, "tool_not_allowed")
	w.requireNoRunFor(t, newMJTI)
	w.requireHeldUnclaimed(t, runID)
	if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateHeld {
		t.Errorf("approval state = %q, want held", rec.State)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
}

// TestContinuationOtherThreadRefused (finding 13) proves a continuation is
// refused when the request's prev_run_id differs from the command's run, when
// the command's mjti is not the held run's, or when the command names another
// thread than the message token. Nothing starts and the held state stays.
func TestContinuationOtherThreadRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{})
	runID, mjti, asked := w.holdRun(t)
	cases := []struct {
		name    string
		prevRun string
		cmd     contCommand
		code    connect.Code
	}{
		{
			name:    "prev_run_id differs from the command's run",
			prevRun: "other_run",
			cmd:     contCommand{mjti: mjti, run: runID, approval: asked.ApprovalID, actionHash: asked.ActionHash},
			code:    connect.CodeInvalidArgument,
		},
		{
			name:    "command mjti is not the held run's",
			prevRun: runID,
			cmd:     contCommand{mjti: "mjti_other", run: runID, approval: asked.ApprovalID, actionHash: asked.ActionHash},
			code:    connect.CodePermissionDenied,
		},
		{
			name:    "command thread differs from the token's",
			prevRun: runID,
			cmd:     contCommand{thread: "s2", mjti: mjti, run: runID, approval: asked.ApprovalID, actionHash: asked.ActionHash},
			code:    connect.CodePermissionDenied,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			newMJTI := w.newMJTI()
			_, err := w.sendContinuation(w.gwA, w.continuationToken(newMJTI), tc.prevRun, w.continuationApproval(tc.cmd))
			if got := connect.CodeOf(err); got != tc.code {
				t.Fatalf("code = %v (err %v), want %v", got, err, tc.code)
			}
			w.requireNoRunFor(t, newMJTI)
			w.requireHeldUnclaimed(t, runID)
		})
	}
	if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateHeld {
		t.Errorf("approval state = %q, want held", rec.State)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
}

// TestContinuationCancelledBeforeClaim (finding 16) proves a continuation whose
// own mjti is already cancelled is refused before anything is claimed or
// decided; a later continuation can still claim the held state.
func TestContinuationCancelledBeforeClaim(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{})
	runID, mjti, asked := w.holdRun(t)
	cancelled := w.newMJTI()
	if res, err := w.applyCancel(w.ctx, w.controlA, cancelled, 1); err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel of the continuation's mjti = %v, %v; want applied", res, err)
	}
	cmd := w.continuationApproval(contCommand{mjti: mjti, run: runID, approval: asked.ApprovalID, actionHash: asked.ActionHash})
	_, err := w.sendContinuation(w.gwA, w.continuationToken(cancelled), runID, cmd)
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("cancelled continuation code = %v (err %v), want FailedPrecondition", connect.CodeOf(err), err)
	}
	w.requireHeldUnclaimed(t, runID)
	if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateHeld {
		t.Fatalf("approval state = %q, want held: nothing was decided", rec.State)
	}
	newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
	if err != nil {
		t.Fatalf("later continuation: %v", err)
	}
	if out := w.waitRunOutput(t, newRun); out.StopReason != "final" {
		t.Errorf("later continuation StopReason = %q, want final", out.StopReason)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("write_note ran %d times, want 1", got)
	}
}

// TestContinuationStopAfterPeekBeforeAction (R3-4) proves the run re-checks
// right before the held action: a Kin tool stop, a ceiling tightening or a
// cancel of the continuation's mjti that lands after the run's start checks
// (inside its claim step) keeps the action from running; the run ends stopped (or cancelled) and the
// held state is left claimable.
func TestContinuationStopAfterPeekBeforeAction(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	cases := []struct {
		name   string
		inject func(t *testing.T, w *cancelWorld, newMJTI string) error
		check  func(t *testing.T, w *cancelWorld, newRun string)
	}{
		{
			name: "tool stop",
			inject: func(_ *testing.T, w *cancelWorld, _ string) error {
				cmd := appStopCommand(w.settings, appauth.ControlTarget{Kind: "tool", Name: "write_note"}, "incident")
				_, _, err := w.store.ApplyStop(w.ctx, w.tk, cmd, time.Now().UTC())
				return err
			},
			check: func(t *testing.T, w *cancelWorld, newRun string) {
				if out := w.waitRunOutput(t, newRun); out.StopReason != "stopped_by_app" {
					t.Errorf("StopReason = %q, want stopped_by_app", out.StopReason)
				}
			},
		},
		{
			name: "ceiling tightened",
			inject: func(t *testing.T, w *cancelWorld, _ string) error {
				w.lowerCeiling(t)
				return nil
			},
			check: func(t *testing.T, w *cancelWorld, newRun string) {
				if out := w.waitRunOutput(t, newRun); out.StopReason != "stopped" {
					t.Errorf("StopReason = %q, want stopped", out.StopReason)
				}
			},
		},
		{
			name: "cancel",
			inject: func(_ *testing.T, w *cancelWorld, newMJTI string) error {
				res, err := w.store.ApplyCancel(w.ctx, w.tk, w.at, w.cancelStoreCommand(newMJTI, 1), time.Now().UTC())
				if err != nil {
					return err
				}
				if res != appcontrols.Applied {
					return fmt.Errorf("cancel result = %v, want applied", res)
				}
				return nil
			},
			check: func(t *testing.T, w *cancelWorld, newRun string) {
				w.waitRunCancelled(t, newRun)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, tool, _ := newContinuationWorld(t, contOpts{})
			runID, mjti, asked := w.holdRun(t)
			newMJTI := w.newMJTI()
			// The stop lands inside the run's claim step, after the run-start
			// checks: only the re-check before the held action can catch it.
			var injected atomic.Bool
			injectErr := make(chan error, 1)
			restore := agent.SetAfterContinuationClaimForTest(func() error {
				if injected.Swap(true) {
					return nil
				}
				injectErr <- tc.inject(t, w, newMJTI)
				return nil
			})
			t.Cleanup(restore)
			cmd := w.continuationApproval(contCommand{mjti: mjti, run: runID, approval: asked.ApprovalID, actionHash: asked.ActionHash})
			newRun, err := w.sendContinuation(w.gwA, w.continuationToken(newMJTI), runID, cmd)
			if err != nil {
				t.Fatalf("continuation SendMessage: %v", err)
			}
			select {
			case err := <-injectErr:
				if err != nil {
					t.Fatalf("inject: %v", err)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("the stop was not injected after the claim")
			}
			tc.check(t, w, newRun)
			if got := tool.calls.Load(); got != 0 {
				t.Errorf("write_note ran %d times, want 0", got)
			}
			w.requireHeldUnclaimed(t, runID)
		})
	}
}

// TestContinuationStartFailureKeepsHeldState (finding 9) proves a failure after
// the claim does not lose the approved action or run it twice: a Restate retry
// of the claim step with the same continuation run id resumes, and a gateway
// whose run start failed after the decision lets the app's retry (a new
// message token, the same decision re-signed) proceed.
func TestContinuationStartFailureKeepsHeldState(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}

	t.Run("restate retries the claim step", func(t *testing.T) {
		w, tool, _ := newContinuationWorld(t, contOpts{})
		runID, mjti, asked := w.holdRun(t)
		var failures atomic.Int32
		restore := agent.SetAfterContinuationClaimForTest(func() error {
			if failures.Add(1) == 1 {
				return errors.New("injected failure after the claim")
			}
			return nil
		})
		t.Cleanup(restore)
		newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
		if err != nil {
			t.Fatalf("continuation SendMessage: %v", err)
		}
		if out := w.waitRunOutput(t, newRun); out.StopReason != "final" {
			t.Fatalf("StopReason = %q, want final", out.StopReason)
		}
		if got := failures.Load(); got < 2 {
			t.Errorf("claim step attempts = %d, want a retry after the injected failure", got)
		}
		if got := tool.calls.Load(); got != 1 {
			t.Errorf("write_note ran %d times, want 1", got)
		}
		if _, err := w.heldStore(t).Peek(w.ctx, w.at, runID, time.Now()); !errors.Is(err, heldstate.ErrExpired) {
			t.Errorf("held state Peek = %v, want ErrExpired after Release", err)
		}
	})

	t.Run("gateway start fails after the decision", func(t *testing.T) {
		w, tool, _ := newContinuationWorld(t, contOpts{})
		runID, mjti, asked := w.holdRun(t)
		var failed atomic.Bool
		w.sender.beforeSend = func(context.Context) error {
			if failed.Swap(true) {
				return nil
			}
			return errors.New("injected start failure")
		}
		if _, _, err := w.continueHeld(runID, mjti, asked, "approve"); err == nil {
			t.Fatal("first continuation succeeded, want the injected start failure")
		}
		if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateDecided {
			t.Fatalf("approval state = %q, want decided by the first continuation", rec.State)
		}
		w.requireHeldUnclaimed(t, runID)
		newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
		if err != nil {
			t.Fatalf("retried continuation: %v", err)
		}
		if out := w.waitRunOutput(t, newRun); out.StopReason != "final" {
			t.Fatalf("StopReason = %q, want final", out.StopReason)
		}
		if got := tool.calls.Load(); got != 1 {
			t.Errorf("write_note ran %d times, want 1", got)
		}
	})
}

// TestCancelHeldRunThenContinuationRefused (deferred from Task 6; CAN-7) proves
// a held run cancelled by cancel_run can no longer be continued: the
// continuation answers continuation_expired and the held action never runs.
func TestCancelHeldRunThenContinuationRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{})
	runID, mjti, asked := w.holdRun(t)
	if res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1); err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_APPLIED {
		t.Fatalf("cancel held run = %v, %v; want applied", res, err)
	}
	_, newMJTI, err := w.continueHeld(runID, mjti, asked, "approve")
	requireRefusal(t, err, "continuation_expired")
	w.requireNoRunFor(t, newMJTI)
	if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateCancelled {
		t.Errorf("approval state = %q, want cancelled", rec.State)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
}

// TestContinuationThenCancelStale (deferred from Task 6; CAN-9) proves a
// cancel_run for the old run after a continuation decided its approval
// answers stale and changes nothing: the approval stays decided and the
// continued run, governed by its own mjti, finishes and runs the action once.
func TestContinuationThenCancelStale(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{block: true})
	runID, mjti, asked := w.holdRun(t)
	newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
	if err != nil {
		t.Fatalf("continuation SendMessage: %v", err)
	}
	select {
	case <-tool.started:
	case <-w.ctx.Done():
		t.Fatalf("the held action never started: %v", w.ctx.Err())
	}
	res, err := w.applyCancel(w.ctx, w.controlA, mjti, 1)
	if err != nil || res.GetResult() != v1.ApplyAppControlResponse_RESULT_STALE {
		t.Fatalf("cancel of the continued run's predecessor = %v, %v; want stale", res, err)
	}
	if rec := w.approvalRecord(t, w.approvalKey(t, runID, asked.ApprovalID)); rec.State != approvalstate.StateDecided {
		t.Errorf("approval state = %q, want decided unchanged", rec.State)
	}
	close(tool.release)
	if out := w.waitRunOutput(t, newRun); out.StopReason != "final" {
		t.Errorf("continued run StopReason = %q, want final", out.StopReason)
	}
	if rec := w.runRecord(t, newRun); rec.State != runrecord.StateFinished {
		t.Errorf("continued run record = %q, want finished", rec.State)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("write_note ran %d times, want 1", got)
	}
}

// waitPastHeldUntil waits until the held run's held_until has passed.
func (w *cancelWorld) waitPastHeldUntil(t *testing.T, runID string) {
	t.Helper()
	rec := w.runRecord(t, runID)
	if rec.HeldUntil == 0 {
		t.Fatalf("run %s has no held_until", runID)
	}
	if wait := time.Until(time.Unix(rec.HeldUntil+1, 0)); wait > 0 {
		time.Sleep(wait)
	}
}

// heldObjectGone reports whether the held run's sealed object was removed.
func (w *cancelWorld) heldObjectGone(t *testing.T, runID string) bool {
	t.Helper()
	os, err := w.js.ObjectStore(w.ctx, "held-"+w.tk.String())
	if err != nil {
		t.Fatalf("ObjectStore: %v", err)
	}
	_, err = os.GetInfo(w.ctx, w.at+"/"+runID)
	return err != nil
}

// TestDecidedUnclaimedHeldRunEndsAtHeldUntil proves a held run whose approval
// a continuation decided but whose held state nobody holds (the run's re-check
// gave the claim back, or the start failed and the app never retried) is not
// stranded: at held_until the hold sweeper discards the held state and ends
// the run record (finished), without an approval_resolved{expired}.
func TestDecidedUnclaimedHeldRunEndsAtHeldUntil(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	cases := []struct {
		name   string
		inject func(w *cancelWorld) error
		after  func(t *testing.T, w *cancelWorld, newRun string, err error)
	}{
		{
			name: "re-check gave the claim back",
			inject: func(w *cancelWorld) error {
				cmd := appStopCommand(w.settings, appauth.ControlTarget{Kind: "tool", Name: "write_note"}, "incident")
				_, _, err := w.store.ApplyStop(w.ctx, w.tk, cmd, time.Now().UTC())
				return err
			},
			after: func(t *testing.T, w *cancelWorld, newRun string, err error) {
				if err != nil {
					t.Fatalf("continuation SendMessage: %v", err)
				}
				if out := w.waitRunOutput(t, newRun); out.StopReason != "stopped_by_app" {
					t.Fatalf("StopReason = %q, want stopped_by_app", out.StopReason)
				}
			},
		},
		{
			name: "start failed and was never retried",
			inject: func(*cancelWorld) error {
				return errors.New("injected start failure")
			},
			after: func(t *testing.T, _ *cancelWorld, _ string, err error) {
				if err == nil {
					t.Fatal("continuation succeeded, want the injected start failure")
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, tool, _ := newContinuationWorld(t, contOpts{holdSecs: 6})
			runID, mjti, asked := w.holdRun(t)
			var injected atomic.Bool
			w.sender.beforeSend = func(context.Context) error {
				if injected.Swap(true) {
					return nil
				}
				return tc.inject(w)
			}
			newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
			tc.after(t, w, newRun, err)
			approvalKey := w.approvalKey(t, runID, asked.ApprovalID)
			if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateDecided {
				t.Fatalf("approval state = %q, want decided", rec.State)
			}
			w.requireHeldUnclaimed(t, runID)
			w.waitPastHeldUntil(t, runID)
			if _, err := w.wf.ExpireHeldPastUntil(w.ctx, time.Now()); err != nil {
				t.Fatalf("ExpireHeldPastUntil: %v", err)
			}
			if rec := w.runRecord(t, runID); rec.State != runrecord.StateFinished {
				t.Errorf("held run record = %q, want finished after held_until", rec.State)
			}
			if !w.heldObjectGone(t, runID) {
				t.Error("held object still present after the sweep")
			}
			if rec := w.approvalRecord(t, approvalKey); rec.State != approvalstate.StateDecided {
				t.Errorf("approval state = %q, want decided unchanged", rec.State)
			}
			if hasResolvedReason(resolvedEvents(w.ctx, t, w.js, runID), asked.ApprovalID, "expired") {
				t.Error("the sweep published approval.resolved{expired} for a decided approval")
			}
			if got := tool.calls.Load(); got != 0 {
				t.Errorf("write_note ran %d times, want 0", got)
			}
		})
	}
}

// TestDecidedClaimedHeldRunNotSwept proves the hold sweeper leaves a decided
// held run alone while a continuation holds its claim past held_until: that
// continuation ends the record, and its Release and record CAS still succeed.
func TestDecidedClaimedHeldRunNotSwept(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{holdSecs: 6, block: true})
	runID, mjti, asked := w.holdRun(t)
	newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
	if err != nil {
		t.Fatalf("continuation SendMessage: %v", err)
	}
	select {
	case <-tool.started:
	case <-w.ctx.Done():
		t.Fatalf("the held action never started: %v", w.ctx.Err())
	}
	w.waitPastHeldUntil(t, runID)
	if _, err := w.wf.ExpireHeldPastUntil(w.ctx, time.Now()); err != nil {
		t.Fatalf("ExpireHeldPastUntil: %v", err)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateHeld {
		t.Errorf("held run record = %q, want held while the continuation owns the claim", rec.State)
	}
	if w.heldObjectGone(t, runID) {
		t.Error("the sweep removed a held object a continuation has claimed")
	}
	claims, err := w.js.KeyValue(w.ctx, "heldclaim-"+w.tk.String())
	if err != nil {
		t.Fatalf("claim bucket: %v", err)
	}
	if entry, err := claims.Get(w.ctx, w.at+"."+runID); err != nil || string(entry.Value()) != newRun {
		t.Errorf("claim after the sweep = %v; want the continuation's claim kept", err)
	}
	close(tool.release)
	if out := w.waitRunOutput(t, newRun); out.StopReason != "final" {
		t.Errorf("continuation StopReason = %q, want final", out.StopReason)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateFinished {
		t.Errorf("held run record = %q, want finished by the continuation", rec.State)
	}
	if !w.heldObjectGone(t, runID) {
		t.Error("held object still present after the continuation released it")
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("write_note ran %d times, want 1", got)
	}
}

// finishedCarriesToolResult reports whether the run's RUN_FINISHED lists a tool
// message for callID among its new_messages.
func finishedCarriesToolResult(t *testing.T, w *cancelWorld, runID, callID string) bool {
	t.Helper()
	for _, e := range replayEvents(w.ctx, t, w.js, runID) {
		if e.Type != events.RunFinished {
			continue
		}
		var p struct {
			NewMessages []struct {
				Role       string `json:"role"`
				ToolCallID string `json:"toolCallId"`
			} `json:"new_messages"`
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			t.Fatalf("decode RUN_FINISHED: %v", err)
		}
		return len(p.NewMessages) > 0 && p.NewMessages[0].Role == "tool" && p.NewMessages[0].ToolCallID == callID
	}
	return false
}

// twoToolCalls returns the SSE chunks of one assistant turn asking write_note
// twice, with ids call_1 and call_2.
func twoToolCalls(first, second string) []string {
	return []string{
		`{"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[` +
			`{"index":0,"id":"call_1","type":"function","function":{"name":"write_note","arguments":` + jsonQuote(first) + `}},` +
			`{"index":1,"id":"call_2","type":"function","function":{"name":"write_note","arguments":` + jsonQuote(second) + `}}]}}]}`,
		`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
	}
}

func jsonQuote(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}

// TestContinuationSiblingCallsAnswered proves every call of the held assistant
// turn gets a tool message in the continuation's new messages, in call order:
// the held call's result, then a "not run" result for the call after it that
// never ran because the run was held first.
func TestContinuationSiblingCallsAnswered(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{
		script: func(n int32) []string {
			if n == 1 {
				return twoToolCalls(heldArgs, `{"title":"second"}`)
			}
			return text("done")
		},
	})
	runID, mjti, asked := w.holdRun(t)
	newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
	if err != nil {
		t.Fatalf("continuation SendMessage: %v", err)
	}
	out := w.waitRunOutput(t, newRun)
	if len(out.Messages) < 3 ||
		out.Messages[0].Role != "tool" || out.Messages[0].ToolCallID != "call_1" || out.Messages[0].Content != "note created" ||
		out.Messages[1].Role != "tool" || out.Messages[1].ToolCallID != "call_2" || !strings.Contains(out.Messages[1].Content, "not run") {
		t.Fatalf("continuation messages = %+v, want call_1's result then call_2's not-run result", out.Messages)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("write_note ran %d times, want 1 (the held call only)", got)
	}
}

// sweepAfterHeldUntil waits past the held run's held_until, runs the hold
// sweeper once and asserts the held run ended (finished) with its sealed state
// gone.
func (w *cancelWorld) sweepAfterHeldUntil(t *testing.T, runID string) {
	t.Helper()
	w.waitPastHeldUntil(t, runID)
	if _, err := w.wf.ExpireHeldPastUntil(w.ctx, time.Now()); err != nil {
		t.Fatalf("ExpireHeldPastUntil: %v", err)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateFinished {
		t.Errorf("held run record = %q, want finished at held_until", rec.State)
	}
	if !w.heldObjectGone(t, runID) {
		t.Error("held object still present after held_until")
	}
}

// TestContinuationClaimAfterHeldUntilEndsHeld (Kin review, item 1 scenario A)
// proves a continuation that passed the gateway just before held_until but
// claims after it leaves no claim marker behind: its run fails
// continuation_expired and the held run ends finished at held_until.
func TestContinuationClaimAfterHeldUntilEndsHeld(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{holdSecs: 6})
	runID, mjti, asked := w.holdRun(t)
	heldUntil := w.runRecord(t, runID).HeldUntil
	restore := agent.SetBeforeContinuationClaimForTest(func() {
		if wait := time.Until(time.Unix(heldUntil+1, 0)); wait > 0 {
			time.Sleep(wait)
		}
	})
	t.Cleanup(restore)
	newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
	if err != nil {
		t.Fatalf("continuation SendMessage: %v", err)
	}
	waitRunState(w.ctx, t, w.records, w.tk, newRun, runrecord.StateFinished)
	w.sweepAfterHeldUntil(t, runID)
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
}

// TestContinuationHeldToolTerminalErrorEndsHeld (Kin review, item 1 scenario
// B) proves a held action that fails for good after the claim consumes the
// held state: the continuation fails, nothing can run the action again, and
// the held run ends finished by held_until.
func TestContinuationHeldToolTerminalErrorEndsHeld(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{holdSecs: 6, failTerminal: true})
	runID, mjti, asked := w.holdRun(t)
	newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
	if err != nil {
		t.Fatalf("continuation SendMessage: %v", err)
	}
	waitRunState(w.ctx, t, w.records, w.tk, newRun, runrecord.StateFinished)
	_, _, err = w.continueHeld(runID, mjti, asked, "approve")
	requireRefusal(t, err, "continuation_expired")
	w.sweepAfterHeldUntil(t, runID)
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("write_note ran %d times, want 1", got)
	}
}

// TestEndDecidedHeldOrphanClaim (Kin review, item 1d) proves the hold sweeper
// treats a claim whose claimant's run record exists and is no longer running
// as orphaned: the decided held run still ends finished at held_until.
func TestEndDecidedHeldOrphanClaim(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, _, _ := newContinuationWorld(t, contOpts{holdSecs: 6})
	runID, mjti, asked := w.holdRun(t)
	var failed atomic.Bool
	w.sender.beforeSend = func(context.Context) error {
		if failed.Swap(true) {
			return nil
		}
		return errors.New("injected start failure")
	}
	if _, _, err := w.continueHeld(runID, mjti, asked, "approve"); err == nil {
		t.Fatal("continuation succeeded, want the injected start failure")
	}
	const orphan = "orphan_claimant_run"
	w.seedRun(t, orphan, "mjti_orphan", runrecord.StateFinished, "")
	claims, err := w.js.KeyValue(w.ctx, "heldclaim-"+w.tk.String())
	if err != nil {
		t.Fatalf("claim bucket: %v", err)
	}
	if _, err := claims.Create(w.ctx, w.at+"."+runID, []byte(orphan)); err != nil {
		t.Fatalf("seed orphaned claim: %v", err)
	}
	w.sweepAfterHeldUntil(t, runID)
}

// TestContinuationHeldStepStoppedEndsRun (Kin review, item 3) proves a stop
// that the held tool step itself sees (after the re-check) is a failed
// re-check: the action does not run, the run ends stopped, the claim is given
// back and the held state is not released.
func TestContinuationHeldStepStoppedEndsRun(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{})
	runID, mjti, asked := w.holdRun(t)
	var once atomic.Bool
	restore := agent.SetBeforeHeldActionForTest(func() {
		if once.Swap(true) {
			return
		}
		cmd := appStopCommand(w.settings, appauth.ControlTarget{Kind: "tool", Name: "write_note"}, "incident")
		if _, _, err := w.store.ApplyStop(w.ctx, w.tk, cmd, time.Now().UTC()); err != nil {
			t.Errorf("ApplyStop: %v", err)
		}
	})
	t.Cleanup(restore)
	newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
	if err != nil {
		t.Fatalf("continuation SendMessage: %v", err)
	}
	if out := w.waitRunOutput(t, newRun); out.StopReason != "stopped_by_app" {
		t.Errorf("StopReason = %q, want stopped_by_app", out.StopReason)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
	w.requireHeldUnclaimed(t, runID)
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateHeld {
		t.Errorf("held run record = %q, want held (nothing ran)", rec.State)
	}
}

// TestContinuationIssuerRemovedBeforeHeldAction (Kin review, item 4) proves the
// re-check before the held action reads the issuer registry: an issuer removed
// after the gateway's checks stops the run (policy) before the action runs.
func TestContinuationIssuerRemovedBeforeHeldAction(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{})
	runID, mjti, asked := w.holdRun(t)
	issuers, ok := w.wf.Issuers.(*scriptedIssuerSource)
	if !ok {
		t.Fatalf("issuer source is %T, want *scriptedIssuerSource", w.wf.Issuers)
	}
	var once atomic.Bool
	restore := agent.SetAfterContinuationClaimForTest(func() error {
		if !once.Swap(true) {
			issuers.mu.Lock()
			issuers.always = appauth.ErrRemoved
			issuers.mu.Unlock()
		}
		return nil
	})
	t.Cleanup(restore)
	newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
	if err != nil {
		t.Fatalf("continuation SendMessage: %v", err)
	}
	if out := w.waitRunOutput(t, newRun); out.StopReason != "policy" {
		t.Errorf("StopReason = %q, want policy", out.StopReason)
	}
	if got := tool.calls.Load(); got != 0 {
		t.Errorf("write_note ran %d times, want 0", got)
	}
	w.requireHeldUnclaimed(t, runID)
}

// TestContinuationReleaseLostClaimIsTerminal (Kin review, item 5) proves a
// Release that finds another claimant's marker ends the run with a terminal
// error instead of retrying its step forever.
func TestContinuationReleaseLostClaimIsTerminal(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, tool, _ := newContinuationWorld(t, contOpts{block: true})
	runID, mjti, asked := w.holdRun(t)
	newRun, _, err := w.continueHeld(runID, mjti, asked, "approve")
	if err != nil {
		t.Fatalf("continuation SendMessage: %v", err)
	}
	select {
	case <-tool.started:
	case <-w.ctx.Done():
		t.Fatalf("the held action never started: %v", w.ctx.Err())
	}
	claims, err := w.js.KeyValue(w.ctx, "heldclaim-"+w.tk.String())
	if err != nil {
		t.Fatalf("claim bucket: %v", err)
	}
	if _, err := claims.Put(w.ctx, w.at+"."+runID, []byte("someone_else")); err != nil {
		t.Fatalf("overwrite claim: %v", err)
	}
	close(tool.release)
	waitRunState(w.ctx, t, w.records, w.tk, newRun, runrecord.StateFinished)
	var out agent.RunOutput
	if err := w.ing.WorkflowOutput(w.ctx, "Run", newRun, &out); err == nil {
		t.Errorf("continuation finished with %+v, want a terminal failure", out)
	}
	if got := tool.calls.Load(); got != 1 {
		t.Errorf("write_note ran %d times, want 1", got)
	}
}

// TestSweepHeldStatesRemovesOrphans (Kin review, item 1c) proves the hold
// sweeper's held-state pass runs heldstate.Sweep over every tenant's store:
// an object past held_until + 1 h and a claim marker whose object is gone are
// both removed.
func TestSweepHeldStatesRemovesOrphans(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	w, _, _ := newContinuationWorld(t, contOpts{})
	hs := w.heldStore(t)
	const stale, orphan = "stale_held_run", "orphan_claim_run"
	if err := hs.Put(w.ctx, w.at, stale, heldstate.State{
		PrevRunID: stale, MJTI: "mjti_stale", ApprovalID: "aw_stale", Tool: "write_note",
		Arguments: json.RawMessage(heldArgs), HeldUntil: time.Now().Add(-2 * time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	claims, err := w.js.KeyValue(w.ctx, "heldclaim-"+w.tk.String())
	if err != nil {
		t.Fatalf("claim bucket: %v", err)
	}
	if _, err := claims.Create(w.ctx, w.at+"."+orphan, []byte("some_run")); err != nil {
		t.Fatalf("seed orphaned claim: %v", err)
	}
	removed, err := w.wf.SweepHeldStates(w.ctx, time.Now())
	if err != nil {
		t.Fatalf("SweepHeldStates: %v", err)
	}
	if removed < 2 {
		t.Errorf("removed = %d, want at least the stale object and the orphaned marker", removed)
	}
	if !w.heldObjectGone(t, stale) {
		t.Error("stale held object still present")
	}
	if _, err := claims.Get(w.ctx, w.at+"."+orphan); err == nil {
		t.Error("orphaned claim marker still present")
	}
}
