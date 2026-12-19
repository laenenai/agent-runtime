package runsignals

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	threadsv1 "github.com/laenenai/agent-runtime/gen/go/app/threads/v1"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/natsx"
)

// The signal kinds (§17): the oneof member of ReportRunSignalRequest.body.
const (
	KindApprovalRequested = "approval_requested"
	KindApprovalResolved  = "approval_resolved"
	KindRunStopped        = "run_stopped"
)

// The approval_resolved outcomes, as they appear in the transition string.
const (
	OutcomeDecided   = "decided"
	OutcomeHeld      = "held"
	OutcomeCancelled = "cancelled"
	OutcomeExpired   = "expired"
)

// The run_stopped reasons: the contract's closed list (§17).
const (
	ReasonStoppedByApp           = "stopped_by_app"
	ReasonThreadEnded            = "thread_ended"
	ReasonStoppedByOperator      = "stopped_by_operator"
	ReasonLimitSteps             = "limit_steps"
	ReasonLimitTime              = "limit_time"
	ReasonPolicy                 = "policy"
	ReasonControlsUnavailable    = "controls_unavailable"
	ReasonDecisionDeliveryFailed = "decision_delivery_failed"
	ReasonFailed                 = "failed"
)

// toolNameRE is ApprovalRequestedSignal.tool's pattern (change P-1): ASCII
// letters, digits and . _ : / - only, so no control, bidi or zero-width
// character can make a destructive tool read as another on an approval card.
var toolNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

// confirmationRE is the confirmation field's bound: printable ASCII, at most
// 200 characters (change P-1).
var confirmationRE = regexp.MustCompile(`^[\x20-\x7E]{0,200}$`)

// ErrInvalidToolName refuses an approval request whose tool does not match the
// signal's tool pattern. The run refuses the tool call with this reason code
// and enqueues nothing.
var ErrInvalidToolName = errors.New("invalid_tool_name")

// ValidToolName reports whether tool may travel as ApprovalRequestedSignal.tool.
func ValidToolName(tool string) bool { return toolNameRE.MatchString(tool) }

// SignalID returns the deterministic signal id (§17):
// "sg_" + the first 32 hex characters of sha256(run ‖ 0x00 ‖ transition).
func SignalID(run, transition string) string {
	h := sha256.New()
	h.Write([]byte(run))
	h.Write([]byte{0})
	h.Write([]byte(transition))
	return "sg_" + hex.EncodeToString(h.Sum(nil))[:32]
}

// Signal is one outbound run signal. ID is SignalID(run, transition); Payload
// is the body: *agentsv1.ApprovalRequestedSignal, *agentsv1.ApprovalResolvedSignal
// or *agentsv1.RunStoppedSignal. The object assigns seq; MJTI is filled from
// the run's binding when empty.
//
// A caller that carries content sends the body sealed (Sealed, from
// SealSignal) with its Transition, so plaintext never travels as a Restate
// invocation input; Payload is then nil.
type Signal struct {
	ID         string        `json:"id,omitempty"`
	MJTI       string        `json:"mjti,omitempty"`
	Kind       string        `json:"kind,omitempty"`
	Payload    proto.Message `json:"-"`
	Sealed     []byte        `json:"-"`
	Transition string        `json:"-"`
}

// signalWire is Signal's JSON form: the payload as its proto encoding, so the
// body crosses Restate byte for byte.
type signalWire struct {
	ID         string `json:"id,omitempty"`
	MJTI       string `json:"mjti,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Payload    []byte `json:"payload,omitempty"`
	Sealed     []byte `json:"sealed,omitempty"`
	Transition string `json:"transition,omitempty"`
}

// MarshalJSON encodes the payload with proto.Marshal.
func (s Signal) MarshalJSON() ([]byte, error) {
	w := signalWire{ID: s.ID, MJTI: s.MJTI, Kind: s.Kind, Sealed: s.Sealed, Transition: s.Transition}
	if s.Payload != nil && len(s.Sealed) == 0 {
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(s.Payload)
		if err != nil {
			return nil, fmt.Errorf("runsignals: encode signal body: %w", err)
		}
		w.Payload = raw
	}
	return json.Marshal(w)
}

// UnmarshalJSON decodes the payload into the message type its Kind names.
func (s *Signal) UnmarshalJSON(data []byte) error {
	var w signalWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	*s = Signal{ID: w.ID, MJTI: w.MJTI, Kind: w.Kind, Sealed: w.Sealed, Transition: w.Transition}
	if len(w.Sealed) > 0 || (w.Payload == nil && w.Kind == "") {
		return nil
	}
	msg, err := newBody(w.Kind)
	if err != nil {
		return err
	}
	if err := proto.Unmarshal(w.Payload, msg); err != nil {
		return fmt.Errorf("runsignals: decode signal body: %w", err)
	}
	s.Payload = msg
	return nil
}

func newBody(kind string) (proto.Message, error) {
	switch kind {
	case KindApprovalRequested:
		return &agentsv1.ApprovalRequestedSignal{}, nil
	case KindApprovalResolved:
		return &agentsv1.ApprovalResolvedSignal{}, nil
	case KindRunStopped:
		return &agentsv1.RunStoppedSignal{}, nil
	default:
		return nil, errors.New("runsignals: unknown signal kind")
	}
}

// ApprovalRequestedInput is what the run knows when it asks for an approval.
// ArgumentsJSON is the JCS text of the arguments: exactly the bytes ActionHash
// covered (§9.1, change P-1).
type ApprovalRequestedInput struct {
	ApprovalID    string
	Tool          string
	ArgumentsJSON string
	ActionHash    string
	Label         labels.Label
	Confirmation  string
	ExpiresAt     time.Time
}

// ApprovalRequested builds the approval_requested signal of run. It refuses a
// tool outside the contract's pattern (ErrInvalidToolName) and a confirmation
// that is not printable ASCII.
func ApprovalRequested(run string, in ApprovalRequestedInput) (Signal, error) {
	if !natsx.ValidID(in.ApprovalID) {
		return Signal{}, fmt.Errorf("runsignals: approval id: %w", natsx.ErrInvalidID)
	}
	if !ValidToolName(in.Tool) {
		return Signal{}, ErrInvalidToolName
	}
	if !confirmationRE.MatchString(in.Confirmation) {
		return Signal{}, errors.New("runsignals: confirmation is not printable ASCII")
	}
	body := &agentsv1.ApprovalRequestedSignal{
		ApprovalId:    in.ApprovalID,
		Tool:          in.Tool,
		ArgumentsJson: in.ArgumentsJSON,
		ActionHash:    in.ActionHash,
		Label: &threadsv1.SensitivityLabel{
			Level:        in.Label.Level,
			Compartments: append([]string(nil), in.Label.Compartments...),
		},
		Confirmation: in.Confirmation,
	}
	if !in.ExpiresAt.IsZero() {
		body.ExpiresAt = timestamppb.New(in.ExpiresAt)
	}
	return Signal{
		ID:      SignalID(run, KindApprovalRequested+"/"+in.ApprovalID),
		Kind:    KindApprovalRequested,
		Payload: body,
	}, nil
}

// ApprovalResolved builds the approval_resolved signal of run for one outcome:
// decided, held, cancelled or expired.
func ApprovalResolved(run, approvalID, outcome string) (Signal, error) {
	if !natsx.ValidID(approvalID) {
		return Signal{}, fmt.Errorf("runsignals: approval id: %w", natsx.ErrInvalidID)
	}
	o, ok := approvalOutcomes[outcome]
	if !ok {
		return Signal{}, errors.New("runsignals: unknown approval outcome")
	}
	return Signal{
		ID:      SignalID(run, KindApprovalResolved+"/"+approvalID+"/"+outcome),
		Kind:    KindApprovalResolved,
		Payload: &agentsv1.ApprovalResolvedSignal{ApprovalId: approvalID, Outcome: o},
	}, nil
}

// OutcomeForTransition maps an approval record's target state to the
// approval_resolved outcome it signals.
func OutcomeForTransition(to string) (string, bool) {
	switch to {
	case OutcomeDecided, OutcomeHeld, OutcomeCancelled, OutcomeExpired:
		return to, true
	}
	return "", false
}

var approvalOutcomes = map[string]agentsv1.ApprovalOutcome{
	OutcomeDecided:   agentsv1.ApprovalOutcome_APPROVAL_OUTCOME_DECIDED,
	OutcomeHeld:      agentsv1.ApprovalOutcome_APPROVAL_OUTCOME_HELD,
	OutcomeCancelled: agentsv1.ApprovalOutcome_APPROVAL_OUTCOME_CANCELLED,
	OutcomeExpired:   agentsv1.ApprovalOutcome_APPROVAL_OUTCOME_EXPIRED,
}

var stopReasons = map[string]agentsv1.RunStopReason{
	ReasonStoppedByApp:           agentsv1.RunStopReason_RUN_STOP_REASON_STOPPED_BY_APP,
	ReasonThreadEnded:            agentsv1.RunStopReason_RUN_STOP_REASON_THREAD_ENDED,
	ReasonStoppedByOperator:      agentsv1.RunStopReason_RUN_STOP_REASON_STOPPED_BY_OPERATOR,
	ReasonLimitSteps:             agentsv1.RunStopReason_RUN_STOP_REASON_LIMIT_STEPS,
	ReasonLimitTime:              agentsv1.RunStopReason_RUN_STOP_REASON_LIMIT_TIME,
	ReasonPolicy:                 agentsv1.RunStopReason_RUN_STOP_REASON_POLICY,
	ReasonControlsUnavailable:    agentsv1.RunStopReason_RUN_STOP_REASON_CONTROLS_UNAVAILABLE,
	ReasonDecisionDeliveryFailed: agentsv1.RunStopReason_RUN_STOP_REASON_DECISION_DELIVERY_FAILED,
	ReasonFailed:                 agentsv1.RunStopReason_RUN_STOP_REASON_FAILED,
}

// StopReasons returns the closed list of run_stopped reasons.
func StopReasons() []string {
	return []string{
		ReasonStoppedByApp, ReasonThreadEnded, ReasonStoppedByOperator,
		ReasonLimitSteps, ReasonLimitTime, ReasonPolicy,
		ReasonControlsUnavailable, ReasonDecisionDeliveryFailed, ReasonFailed,
	}
}

// StopOutcome is the one place run_stopped's outcome is derived from its
// reason (change P-1): cancelled for stopped_by_app, thread_ended and
// stopped_by_operator; failed for failed; stopped for every other reason.
func StopOutcome(reason agentsv1.RunStopReason) agentsv1.RunStopOutcome {
	switch reason {
	case agentsv1.RunStopReason_RUN_STOP_REASON_STOPPED_BY_APP,
		agentsv1.RunStopReason_RUN_STOP_REASON_THREAD_ENDED,
		agentsv1.RunStopReason_RUN_STOP_REASON_STOPPED_BY_OPERATOR:
		return agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_CANCELLED
	case agentsv1.RunStopReason_RUN_STOP_REASON_FAILED:
		return agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_FAILED
	default:
		return agentsv1.RunStopOutcome_RUN_STOP_OUTCOME_STOPPED
	}
}

// RunStopped builds the run_stopped signal of run for a reason from the closed
// list; the outcome follows from the reason.
func RunStopped(run, reason string) (Signal, error) {
	r, ok := stopReasons[reason]
	if !ok {
		return Signal{}, errors.New("runsignals: unknown stop reason")
	}
	return Signal{
		ID:      SignalID(run, KindRunStopped),
		Kind:    KindRunStopped,
		Payload: &agentsv1.RunStoppedSignal{Outcome: StopOutcome(r), Reason: r},
	}, nil
}

// transitionOf recomputes the transition string a signal's body names, so the
// object can check a signal's id against its run before queueing it.
func transitionOf(sig Signal) (string, error) {
	if len(sig.Sealed) > 0 {
		// A body the caller sealed is opaque here; its transition travels
		// beside it and must name the signal's kind.
		kind, _, _ := strings.Cut(sig.Transition, "/")
		if sig.Transition == "" || kind != sig.Kind {
			return "", errors.New("runsignals: sealed signal has no matching transition")
		}
		return sig.Transition, nil
	}
	switch body := sig.Payload.(type) {
	case *agentsv1.ApprovalRequestedSignal:
		if sig.Kind != KindApprovalRequested {
			return "", errors.New("runsignals: signal kind does not match its body")
		}
		return KindApprovalRequested + "/" + body.GetApprovalId(), nil
	case *agentsv1.ApprovalResolvedSignal:
		if sig.Kind != KindApprovalResolved {
			return "", errors.New("runsignals: signal kind does not match its body")
		}
		for name, o := range approvalOutcomes {
			if o == body.GetOutcome() {
				return KindApprovalResolved + "/" + body.GetApprovalId() + "/" + name, nil
			}
		}
		return "", errors.New("runsignals: unknown approval outcome")
	case *agentsv1.RunStoppedSignal:
		if sig.Kind != KindRunStopped {
			return "", errors.New("runsignals: signal kind does not match its body")
		}
		if body.GetOutcome() != StopOutcome(body.GetReason()) {
			return "", errors.New("runsignals: run_stopped outcome does not match its reason")
		}
		return KindRunStopped, nil
	default:
		return "", errors.New("runsignals: signal has no body")
	}
}
