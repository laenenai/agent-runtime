package runsignals_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/runsignals"
)

// TestSignalIDDeterministicUnit pins the signal id recipe (§17): "sg_" + the
// first 32 hex of sha256(run ‖ 0x00 ‖ transition), the same for the same run
// and transition and different otherwise.
func TestSignalIDDeterministicUnit(t *testing.T) {
	t.Parallel()
	sum := sha256.Sum256([]byte("run-1\x00approval_requested/aw_1"))
	want := "sg_" + hex.EncodeToString(sum[:])[:32]
	if got := runsignals.SignalID("run-1", "approval_requested/aw_1"); got != want {
		t.Fatalf("SignalID = %s, want %s", got, want)
	}
	first, second := runsignals.SignalID("run-1", "run_stopped"), runsignals.SignalID("run-1", "run_stopped")
	if first != second {
		t.Fatal("SignalID is not stable")
	}
	if runsignals.SignalID("run-1", "run_stopped") == runsignals.SignalID("run-2", "run_stopped") {
		t.Fatal("two runs share a signal id")
	}
	a, err := runsignals.ApprovalResolved("run-1", "aw_1", runsignals.OutcomeHeld)
	if err != nil {
		t.Fatalf("ApprovalResolved: %v", err)
	}
	if a.ID != runsignals.SignalID("run-1", "approval_resolved/aw_1/held") {
		t.Fatalf("approval_resolved id = %s, want the id of approval_resolved/aw_1/held", a.ID)
	}
	s, err := runsignals.RunStopped("run-1", runsignals.ReasonStoppedByApp)
	if err != nil {
		t.Fatalf("RunStopped: %v", err)
	}
	if s.ID != runsignals.SignalID("run-1", "run_stopped") {
		t.Fatalf("run_stopped id = %s, want the id of run_stopped", s.ID)
	}
}

// TestRunStoppedSignalReasons derives run_stopped's outcome from every reason
// of the closed list (change P-1): cancelled for stopped_by_app, thread_ended
// and stopped_by_operator; failed for failed; stopped otherwise, including
// decision_delivery_failed and controls_unavailable. A reason outside the
// list is refused.
func TestRunStoppedSignalReasons(t *testing.T) {
	t.Parallel()
	want := map[string]struct {
		reason  agentsv1.RunStopReason
		outcome agentsv1.RunStopOutcome
	}{
		runsignals.ReasonStoppedByApp:           {agentsv1.RunStopReason_RUN_STOP_REASON_STOPPED_BY_APP, agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_CANCELLED},
		runsignals.ReasonThreadEnded:            {agentsv1.RunStopReason_RUN_STOP_REASON_THREAD_ENDED, agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_CANCELLED},
		runsignals.ReasonStoppedByOperator:      {agentsv1.RunStopReason_RUN_STOP_REASON_STOPPED_BY_OPERATOR, agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_CANCELLED},
		runsignals.ReasonLimitSteps:             {agentsv1.RunStopReason_RUN_STOP_REASON_LIMIT_STEPS, agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_STOPPED},
		runsignals.ReasonLimitTime:              {agentsv1.RunStopReason_RUN_STOP_REASON_LIMIT_TIME, agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_STOPPED},
		runsignals.ReasonPolicy:                 {agentsv1.RunStopReason_RUN_STOP_REASON_POLICY, agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_STOPPED},
		runsignals.ReasonControlsUnavailable:    {agentsv1.RunStopReason_RUN_STOP_REASON_CONTROLS_UNAVAILABLE, agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_STOPPED},
		runsignals.ReasonDecisionDeliveryFailed: {agentsv1.RunStopReason_RUN_STOP_REASON_DECISION_DELIVERY_FAILED, agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_STOPPED},
		runsignals.ReasonFailed:                 {agentsv1.RunStopReason_RUN_STOP_REASON_FAILED, agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_FAILED},
	}
	if len(runsignals.StopReasons()) != len(want) {
		t.Fatalf("StopReasons() has %d reasons, want %d", len(runsignals.StopReasons()), len(want))
	}
	for _, reason := range runsignals.StopReasons() {
		w, ok := want[reason]
		if !ok {
			t.Fatalf("reason %q is not in the closed list", reason)
		}
		sig, err := runsignals.RunStopped("run-1", reason)
		if err != nil {
			t.Fatalf("RunStopped(%s): %v", reason, err)
		}
		body, ok := sig.Payload.(*agentsv1.RunStoppedSignal)
		if !ok {
			t.Fatalf("RunStopped(%s) payload = %T", reason, sig.Payload)
		}
		if body.GetReason() != w.reason || body.GetOutcome() != w.outcome {
			t.Errorf("RunStopped(%s) = %v/%v, want %v/%v", reason, body.GetReason(), body.GetOutcome(), w.reason, w.outcome)
		}
		if runsignals.StopOutcome(w.reason) != w.outcome {
			t.Errorf("StopOutcome(%v) = %v, want %v", w.reason, runsignals.StopOutcome(w.reason), w.outcome)
		}
	}
	for _, bad := range []string{"", "stopped", "registry_unavailable", "stopped_by_kin", "awaiting_approval"} {
		if _, err := runsignals.RunStopped("run-1", bad); err == nil {
			t.Errorf("RunStopped(%q) succeeded, want a refusal", bad)
		}
	}
}

// TestApprovalRequestedSignalShape builds approval_requested and checks each
// member: the tool name as given, the JCS arguments text, the action hash, the
// run's label, the confirmation (empty for a non-destructive tool) and
// expires_at. No signal carries a transcript: the body has no such field.
func TestApprovalRequestedSignalShape(t *testing.T) {
	t.Parallel()
	expires := time.Unix(1_900_000_000, 0)
	label := labels.Label{Level: "confidential", Compartments: []string{"hr"}}
	sig, err := runsignals.ApprovalRequested("run-1", runsignals.ApprovalRequestedInput{
		ApprovalID:    "aw_1",
		Tool:          "delete_file",
		ArgumentsJSON: `{"path":"/a"}`,
		ActionHash:    actionHashZero,
		Label:         label,
		Confirmation:  "delete /a",
		ExpiresAt:     expires,
	})
	if err != nil {
		t.Fatalf("ApprovalRequested: %v", err)
	}
	body := sig.Payload.(*agentsv1.ApprovalRequestedSignal)
	if body.GetApprovalId() != "aw_1" || body.GetTool() != "delete_file" ||
		body.GetArgumentsJson() != `{"path":"/a"}` || body.GetActionHash() != actionHashZero ||
		body.GetConfirmation() != "delete /a" || !body.GetExpiresAt().AsTime().Equal(expires) {
		t.Fatalf("body = %v", body)
	}
	if body.GetLabel().GetLevel() != "confidential" || len(body.GetLabel().GetCompartments()) != 1 {
		t.Fatalf("label = %v, want confidential/[hr]", body.GetLabel())
	}
	if sig.ID != runsignals.SignalID("run-1", "approval_requested/aw_1") || sig.Kind != runsignals.KindApprovalRequested {
		t.Fatalf("id/kind = %s/%s", sig.ID, sig.Kind)
	}

	plain, err := runsignals.ApprovalRequested("run-1", runsignals.ApprovalRequestedInput{
		ApprovalID: "aw_2", Tool: "write_note", ArgumentsJSON: `{}`, ActionHash: actionHashZero,
	})
	if err != nil {
		t.Fatalf("ApprovalRequested without confirmation: %v", err)
	}
	if plain.Payload.(*agentsv1.ApprovalRequestedSignal).GetConfirmation() != "" {
		t.Fatal("a non-destructive tool carries a confirmation")
	}
	if _, err := runsignals.ApprovalRequested("run-1", runsignals.ApprovalRequestedInput{
		ApprovalID: "aw_3", Tool: "write_note", ArgumentsJSON: `{}`, ActionHash: actionHashZero,
		Confirmation: "delete \u202e/a",
	}); err == nil {
		t.Fatal("a non-ASCII confirmation was accepted")
	}
}

// TestApprovalRequestedRefusesInvalidToolName refuses a tool name outside
// ^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$ (SIG-28): a bidi override, a
// zero-width space, a control character, a leading dot and an over-long name.
// The interim runtime names, §12c names and TG-3 names pass.
func TestApprovalRequestedRefusesInvalidToolName(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{
		"delete\u202efile",
		"write\u200bnote",
		"write\nnote",
		".hidden",
		"",
		string(make([]byte, 129)),
		"wr ite",
	} {
		_, err := runsignals.ApprovalRequested("run-1", runsignals.ApprovalRequestedInput{
			ApprovalID: "aw_1", Tool: bad, ArgumentsJSON: `{}`, ActionHash: actionHashZero,
		})
		if !errors.Is(err, runsignals.ErrInvalidToolName) {
			t.Errorf("tool %q: error = %v, want ErrInvalidToolName", bad, err)
		}
	}
	for _, good := range []string{"write_file", "mcp/con_01JFQ7Z8K3M9X2C4V6B8N0P1R3/search", "github/create_issue", "a"} {
		if !runsignals.ValidToolName(good) {
			t.Errorf("tool %q refused", good)
		}
	}
}

// TestSignalBackoffSchedule pins the retry schedule: 1 s doubling to 5
// minutes.
func TestSignalBackoffSchedule(t *testing.T) {
	t.Parallel()
	o := &runsignals.Object{}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
	for i, w := range want {
		if got := time.Duration(o.Backoff(i + 1)); got != w {
			t.Errorf("Backoff(%d) = %v, want %v", i+1, got, w)
		}
	}
	if got := time.Duration(o.Backoff(20)); got != 5*time.Minute {
		t.Errorf("Backoff(20) = %v, want 5m", got)
	}
}

// TestTransitionRefusesMismatchedStopOutcome refuses a run_stopped body whose
// outcome does not follow from its reason (change P-1), and a body whose
// kind does not match.
func TestTransitionRefusesMismatchedStopOutcome(t *testing.T) {
	t.Parallel()
	bad := runsignals.Signal{
		ID:   runsignals.SignalID("run-1", "run_stopped"),
		Kind: runsignals.KindRunStopped,
		Payload: &agentsv1.RunStoppedSignal{
			Reason:  agentsv1.RunStopReason_RUN_STOP_REASON_LIMIT_STEPS,
			Outcome: agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_CANCELLED,
		},
	}
	if _, err := runsignals.TransitionOfForTest(bad); err == nil {
		t.Fatal("a run_stopped whose outcome does not match its reason was accepted")
	}
	good, err := runsignals.RunStopped("run-1", runsignals.ReasonLimitSteps)
	if err != nil {
		t.Fatalf("RunStopped: %v", err)
	}
	if tr, err := runsignals.TransitionOfForTest(good); err != nil || tr != "run_stopped" {
		t.Fatalf("transitionOf(good) = %q, %v", tr, err)
	}
	wrongKind := good
	wrongKind.Kind = runsignals.KindApprovalResolved
	if _, err := runsignals.TransitionOfForTest(wrongKind); err == nil {
		t.Fatal("a body whose kind does not match was accepted")
	}
}
