package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/llm"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// approvalTimeout is how long a run waits for a person to answer an approval
// request before treating the request as denied. Timeout means deny: an
// unanswered write must not happen. It is a variable so a test can shorten the
// wait without waiting ten minutes.
var approvalTimeout = 10 * time.Minute

// Delivery-backstop poll intervals: the first poll after 60 s, doubling to a
// 15-minute cap (60, 120, 240, 480, 900, 900, ...). They are variables so a
// test can exercise the backstop without waiting minutes.
var (
	approvalPollInitial = 60 * time.Second
	approvalPollMax     = 900 * time.Second
	approvalPollFailCap = 3
)

// beforeApprovalTimeoutTransition is a test seam invoked immediately before
// the timeout path's pending -> expired|held CAS. It exists only in the test
// binary so a test can make the CAS lose to a deterministic winner.
var beforeApprovalTimeoutTransition func(approvalID string)

// afterApprovalDecidedForTest is a test seam invoked when the record wait
// (waitApprovalRecord) has returned an answer the run acts on, a decided
// record (approve or reject), an app stop's cancelled record or an operator's
// tool switch, after the wait's own cancel checks and before
// finishApprovalDecision. It exists only in the test binary so a test can land
// a cancel in that window deterministically.
var afterApprovalDecidedForTest func(approvalID string)

// MaxConfirmationAttempts is how many wrong typed phrases deny a destructive
// approval. The count lives in the run's event stream, so it survives a
// gateway restart and is the same for every gateway replica.
const MaxConfirmationAttempts = 3

// ReasonConfirmationFailed is the denial reason a run records after too many
// wrong phrases. The API gateway sends it on the awakeable; the run turns it
// into a denial the model reads.
const ReasonConfirmationFailed = "confirmation failed"

// The errors a caller of an approval can branch on. ErrConfirmationMismatch is
// the mismatch itself: the approval stays pending, and the gateway maps it to
// InvalidArgument. ErrApprovalNotPending means the approval is gone.
var (
	ErrConfirmationMismatch = errors.New("confirmation does not match")
	ErrApprovalNotPending   = errors.New("approval is no longer pending")
)

// The two answers a denied request can produce. A denial tells the model not
// to try again: retrying the same or a reworded action only asks the person
// again for something they already refused.
const (
	approvalDeniedResult  = "the user denied this action. Do not retry it or a variation of it; tell the user what you would have done and ask how they want to proceed"
	approvalTimeoutResult = "no approval within 10 minutes; the action was not performed"
	// approvalStoppedResult answers a request whose tool an operator stopped
	// while it was waiting. The tool never runs, and the model is told why.
	approvalStoppedResult = "tool stopped by an operator"
	// approvalConfirmationResult answers a destructive call whose typed
	// confirmation failed too often. It is a denial, not a transport error.
	approvalConfirmationResult = "the confirmation did not match; the action was not performed"
	// approvalUnavailableResult answers a tool that needs approval on a thread
	// whose approval_wait_seconds is 0 (design §9a). It carries the declared
	// code approval_unavailable.
	approvalUnavailableResult = "approval_unavailable: this thread does not wait for approvals; the action was not performed"
	// invalidToolNameResult refuses an approval whose tool name the
	// approval_requested signal cannot carry (change P-1).
	invalidToolNameResult = "invalid_tool_name: the tool name cannot be shown for approval; the action was not performed"
)

// Event names of the approval exchange. They ride in a CUSTOM event's payload,
// which is how a viewer tells them from the run's AG-UI events.
const (
	approvalRequestedName = "approval.requested"
	approvalResolvedName  = "approval.resolved"
	// approvalMismatchName is published by the API gateway when a typed
	// confirmation does not match. It carries no text from the person or the
	// model, only the approval ID, and its count is what denies the request.
	approvalMismatchName = "approval.mismatch"
)

// approvalDecision is the awakeable's payload: the answer the gateway delivers
// and, for the record, who gave it. Stopped marks a denial an operator's switch
// produced rather than a person's answer; Reason carries the gateway's denial
// reason when the typed confirmation failed too often. Confirmation is what the
// person typed, so the run can refuse a destructive call whose awakeable was
// resolved by a path that skipped the gateway's check.
type approvalDecision struct {
	Approved     bool   `json:"approved"`
	By           string `json:"by,omitempty"`
	Stopped      bool   `json:"stopped,omitempty"`
	StoppedByApp bool   `json:"stopped_by_app,omitempty"`
	StopKind     string `json:"stop_kind,omitempty"`
	StopReason   string `json:"stop_reason,omitempty"`
	Reason       string `json:"reason,omitempty"`
	Confirmation string `json:"confirmation,omitempty"`
	// Approver is the app's opaque keyed approver id from the signed command.
	// CommandJTI is that command's jti, which becomes the causation id of the
	// approval.resolved event (Observability §15).
	Approver   string `json:"approver,omitempty"`
	CommandJTI string `json:"command_jti,omitempty"`
}

// approvalRequest is the CUSTOM payload that asks a person to decide. Arguments
// is the model's raw JSON object, so the viewer can show exactly what would be
// sent to the tool. Args is its canonical form, and ArgsSHA256 binds the
// approval to those exact arguments.
type approvalRequest struct {
	Name       string          `json:"name"`
	ApprovalID string          `json:"approval_id"`
	Tool       string          `json:"tool"`
	Level      string          `json:"level"`
	Phrase     string          `json:"phrase,omitempty"`
	Arguments  json.RawMessage `json:"arguments"`
	Args       json.RawMessage `json:"args"`
	ArgsSHA256 string          `json:"args_sha256"`
	ActionHash string          `json:"action_hash"`
	Label      *labels.Label   `json:"label,omitempty"`
	TimeoutSec int             `json:"timeout_sec"`
}

// Approval is the runtime's record of one pending approval, read back from the
// run's events. The phrase was generated by the runtime, never taken from the
// model's arguments, and Mismatches counts the failed typed confirmations.
type Approval struct {
	ApprovalID string
	Tool       string
	Level      tools.ApprovalLevel
	Phrase     string
	ArgsSHA256 string
	ActionHash string
	Mismatches int
}

// CheckConfirmation compares a person's typed phrase with the runtime's. A
// non-destructive approval needs none. Comparison trims surrounding spaces and
// folds case, so the person does not have to reproduce the exact casing.
func (a Approval) CheckConfirmation(confirmation string) error {
	if a.Level != tools.ApprovalDouble {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(confirmation), a.Phrase) {
		return nil
	}
	return ErrConfirmationMismatch
}

// Exhausted reports whether too many typed phrases have failed. An exhausted
// approval must be denied, never approved: a later correct phrase would
// otherwise let a caller past the attempt limit.
func (a Approval) Exhausted() bool {
	return a.Level == tools.ApprovalDouble && a.Mismatches >= MaxConfirmationAttempts
}

// PendingApproval reconstructs the approval a run is waiting on. It fails
// closed: a missing, already-resolved, malformed or hash-mismatched request is
// not pending. The run and approval IDs are validated before they reach the
// event stream.
func PendingApproval(ctx context.Context, js jetstream.JetStream, runID, approvalID string) (Approval, error) {
	return approvalFromHistory(ctx, js, runID, approvalID, true)
}

// HeldApproval reconstructs the request of an approval a held run is waiting
// on (§9a): the same checks as PendingApproval, except that the request's
// approval.resolved{held} does not hide it. A continuation uses it to check a
// destructive action's confirmation phrase.
func HeldApproval(ctx context.Context, js jetstream.JetStream, runID, approvalID string) (Approval, error) {
	return approvalFromHistory(ctx, js, runID, approvalID, false)
}

// approvalFromHistory reads one approval request from the run's events. With
// pendingOnly, a resolved request is not pending.
func approvalFromHistory(ctx context.Context, js jetstream.JetStream, runID, approvalID string, pendingOnly bool) (Approval, error) {
	history, err := events.History(ctx, js, runID)
	if err != nil {
		return Approval{}, err
	}

	var (
		approval Approval
		found    bool
		resolved bool
	)
	for _, e := range history {
		if e.Type != events.Custom {
			continue
		}
		var head struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(e.Payload, &head) != nil {
			continue
		}
		switch head.Name {
		case approvalRequestedName:
			var request approvalRequest
			if json.Unmarshal(e.Payload, &request) != nil || request.ApprovalID != approvalID {
				continue
			}
			if found {
				continue // an approval ID is never reused; keep the first
			}
			level := tools.ApprovalLevel(request.Level)
			if !level.Valid() {
				return Approval{}, fmt.Errorf("agent: approval %s has an unknown level", approvalID)
			}
			if level == tools.ApprovalDouble && request.Phrase == "" {
				return Approval{}, fmt.Errorf("agent: approval %s has no confirmation phrase", approvalID)
			}
			if len(request.Args) == 0 || request.ArgsSHA256 == "" {
				return Approval{}, fmt.Errorf("agent: approval %s is not bound to its arguments", approvalID)
			}
			sum := sha256.Sum256(request.Args)
			if hex.EncodeToString(sum[:]) != request.ArgsSHA256 {
				return Approval{}, fmt.Errorf("agent: approval %s does not match its arguments", approvalID)
			}
			approval = Approval{
				ApprovalID: request.ApprovalID,
				Tool:       request.Tool,
				Level:      level,
				Phrase:     request.Phrase,
				ArgsSHA256: request.ArgsSHA256,
				ActionHash: request.ActionHash,
			}
			found = true
		case approvalResolvedName:
			var resolvedEvent approvalResolved
			if json.Unmarshal(e.Payload, &resolvedEvent) == nil && resolvedEvent.ApprovalID == approvalID {
				resolved = true
			}
		case approvalMismatchName:
			var mismatch struct {
				ApprovalID string `json:"approval_id"`
			}
			if json.Unmarshal(e.Payload, &mismatch) == nil && mismatch.ApprovalID == approvalID {
				approval.Mismatches++
			}
		}
	}
	if !found || (pendingOnly && resolved) {
		return Approval{}, ErrApprovalNotPending
	}
	return approval, nil
}

// ParseDestructiveTools reads the tenant's DESTRUCTIVE_TOOLS setting: a
// comma-separated list of runtime tool names that always need a typed
// acknowledgement. Empty means none.
func ParseDestructiveTools(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		if !tools.ValidToolName(name) {
			return nil, fmt.Errorf("agent: DESTRUCTIVE_TOOLS: %q is not a tool name", name)
		}
		out = append(out, name)
	}
	return out, nil
}

// ParseTargetArgs reads the tenant's TARGET_ARGS setting:
// "tool:arg,tool:arg". It overrides the target the tool's own metadata
// declares. An empty value means no overrides.
func ParseTargetArgs(raw string) (map[string]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	out := make(map[string]string)
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		tool, arg, ok := strings.Cut(entry, ":")
		tool, arg = strings.TrimSpace(tool), strings.TrimSpace(arg)
		if !ok || !tools.ValidToolName(tool) || !validTargetArg(arg) {
			return nil, fmt.Errorf("agent: TARGET_ARGS: %q is not tool:arg", entry)
		}
		out[tool] = arg
	}
	return out, nil
}

// validTargetArg bounds an argument name from the tenant config before it is
// used to index the model's arguments.
func validTargetArg(arg string) bool {
	if arg == "" || len(arg) > 64 {
		return false
	}
	for _, r := range arg {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// RecordApprovalMismatch publishes the failed-confirmation event that counts
// toward MaxConfirmationAttempts. The event names the approval and nothing
// else: neither the person's typo nor the model's text is recorded.
func RecordApprovalMismatch(ctx context.Context, js jetstream.JetStream, tenantKey tenancy.Key, runID, approvalID string) error {
	if _, err := tenancy.ParseKey(tenantKey.String()); err != nil {
		return fmt.Errorf("agent: approval mismatch: tenant key: %w", err)
	}
	payload, err := json.Marshal(struct {
		Name       string `json:"name"`
		ApprovalID string `json:"approval_id"`
	}{Name: approvalMismatchName, ApprovalID: approvalID})
	if err != nil {
		return fmt.Errorf("agent: approval mismatch: encode: %w", err)
	}
	eventID, err := newLocalEventID()
	if err != nil {
		return fmt.Errorf("agent: approval mismatch: %w", err)
	}
	if err := events.NewPublisher(js).Publish(ctx, events.Event{
		TenantKey:     tenantKey,
		RunID:         runID,
		EventID:       eventID,
		CorrelationID: telemetry.CorrelationFrom(ctx),
		TraceID:       traceIDFromContext(ctx),
		Type:          events.Custom,
		Payload:       payload,
	}); err != nil {
		return fmt.Errorf("agent: approval mismatch: %w", err)
	}
	return nil
}

// newLocalEventID returns a random event id for publish sites outside a Restate
// handler, where restate.UUID is unavailable.
func newLocalEventID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("agent: event id: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// approvalResolved is the CUSTOM payload that records the outcome, whether it
// came from a person or from the timeout.
type approvalResolved struct {
	Name       string `json:"name"`
	ApprovalID string `json:"approval_id"`
	Approved   bool   `json:"approved"`
	Reason     string `json:"reason,omitempty"`
	HeldUntil  int64  `json:"held_until,omitempty"`
}

// The approval outcomes a ToolUse records. none is a tool that needs no
// approval; an unanswered request is a denial, but the record distinguishes it
// from a person saying no.
const (
	approvalOutcomeNone     = "none"
	approvalOutcomeApproved = "approved"
	approvalOutcomeDenied   = "denied"
	approvalOutcomeTimeout  = "timeout"
)

// requestApproval publishes a request, waits for the awakeable or the timeout,
// and reports the approval outcome. denial is the model-visible reason when the
// tool may not run. Both the awakeable in the journal and the events make the
// wait durable: a replay waits on the same awakeable ID and does not ask twice.
func (d *durableRun) requestApproval(stepID string, call llm.ToolCall, level tools.ApprovalLevel, targetArg string) (outcome, denial string, err error) {
	// A switch set before the wait starts is an immediate denial: the person is
	// never asked to approve something an operator has stopped.
	if content, stopped, err := d.checkToolCall(call); err != nil {
		return "", "", err
	} else if stopped {
		return approvalOutcomeDenied, content, nil
	}

	// A App thread bounds how many approvals one run may ask. The request that
	// would exceed the bound ends the run rather than asking a person.
	wait := approvalTimeout
	if d.appThread {
		if d.approvals >= int(d.effective.Limits.MaxApprovalsPerRun) {
			return "", "", &appStop{reason: stopPolicy}
		}
		d.approvals++
		wait = time.Duration(d.effective.ApprovalWaitSeconds) * time.Second
	}

	awakeable := restate.Awakeable[approvalDecision](d.ctx)
	approvalID := awakeable.Id()
	if approvalID == "" {
		return "", "", fmt.Errorf("agent: approval for %s: awakeable has no id", call.Name)
	}
	approvalEnabled := d.approvalsEnabled()
	runAuthor := "run:" + d.runID

	// The model chose the arguments, and a malformed object must not stop the
	// run before the person has seen the request: it becomes an empty object
	// here and the registry reports the malformed arguments after approval.
	arguments := json.RawMessage(call.Arguments)
	if len(arguments) == 0 || !json.Valid(arguments) {
		arguments = json.RawMessage(`{}`)
	}
	// The canonical form is what the approval is bound to, and the phrase is
	// derived from it. The phrase is journaled: a replay publishes the same
	// request and never invents a second phrase.
	canonical, sum := canonicalArguments(arguments)
	// The action hash binds the approval to exactly this tool and these
	// arguments (§9.1). A profile refusal (unsafe_number, duplicate_key,
	// too_deep, ...)
	// refuses the approval request itself and ends the tool call with that
	// reason code; no approval.requested event is published.
	actionHash, err := appauth.ActionHash(call.Name, arguments)
	if err != nil {
		return approvalOutcomeDenied, err.Error(), nil
	}
	// Arguments too large for the approval_requested signal's arguments_json
	// (65,536 characters of JCS) cannot be approved (§9.1, change P-1).
	if err := appauth.CheckArgumentsSize(arguments); err != nil {
		return approvalOutcomeDenied, err.Error(), nil
	}
	// The tool travels as approval_requested's tool, which admits only ASCII
	// letters, digits and . _ : / - (change P-1): a name with a control, bidi
	// or zero-width character is refused before anything is asked or queued.
	if d.appThread && !runsignals.ValidToolName(call.Name) {
		return approvalOutcomeDenied, invalidToolNameResult, nil
	}
	var labelPtr *labels.Label
	if d.appThread {
		label := d.runLabel
		labelPtr = &label
	}
	phrase := ""
	if level == tools.ApprovalDouble {
		phrase, err = restate.Run(d.ctx, func(restate.RunContext) (string, error) {
			return approvalPhrase(call.Name, targetArg, canonical)
		})
		if err != nil {
			return "", "", err
		}
	}
	// Until the person answers, the process registry can deny this request if
	// an operator stops the tool. The awakeable is the only way to interrupt a
	// durable wait, and tracking starts before the request is visible so a
	// switch can never arrive between the two.
	done, setWake := d.trackApproval(call.Name, approvalID)
	defer done()

	// The wait is measured against the run's active seconds: limits.seconds
	// excludes it, MaxRunEnd includes it.
	var waitStarted time.Time
	if d.appThread {
		waitStarted, err = journaledNow(d.ctx)
		if err != nil {
			return "", "", err
		}
	}

	if approvalEnabled {
		request, err := d.approvalRequestedSignal(approvalID, call.Name, arguments, actionHash, phrase, waitStarted.Add(wait))
		if err != nil {
			return "", "", err
		}
		sealed, ok, err := d.sealSignal(request)
		if err != nil {
			return "", "", err
		}
		d.pendingRequest = nil
		if ok {
			d.pendingRequest = &sealed
		}
		d.lastApprovalID = approvalID
		if runFailForTest != nil {
			if herr := runFailForTest("before-approval"); herr != nil {
				return "", "", herr
			}
		}
		// The approval and its approval_requested signal are created only for
		// a run that is not abandoned.
		if abandoned, aerr := d.checkAbandoned(); aerr != nil {
			return "", "", aerr
		} else if abandoned {
			return "", "", errAbandoned
		}
		if runFailForTest != nil {
			if herr := runFailForTest("approval-checked"); herr != nil {
				return "", "", herr
			}
		}
		if _, err := d.transitionApproval(approvalID, runsignals.StateNone, approvalstate.StatePending, runAuthor, "", "", "", actionHash); err != nil {
			if isGone(err) {
				// The outbox refused: the run's run_stopped already reached
				// it (abandoned or otherwise ended). Stop quietly.
				return "", "", errRunEnded
			}
			return "", "", err
		}
		d.pendingRequest = nil
		if err := d.setRunPendingApproval(approvalID); err != nil {
			return "", "", err
		}
	}

	if _, err := d.publishStep(stepID, "", events.Custom, approvalRequest{
		Name:       approvalRequestedName,
		ApprovalID: approvalID,
		Tool:       call.Name,
		Level:      string(level),
		Phrase:     phrase,
		Arguments:  arguments,
		Args:       canonical,
		ArgsSHA256: sum,
		ActionHash: actionHash,
		Label:      labelPtr,
		TimeoutSec: int(wait / time.Second),
	}); err != nil {
		return "", "", err
	}

	// approval_wait_seconds = 0 refuses at once with approval_unavailable: the
	// person is never asked to wait for a decision.
	if wait <= 0 {
		if approvalEnabled {
			if _, err := d.transitionApproval(approvalID, approvalstate.StatePending, approvalstate.StateExpired, runAuthor, "", "", "", ""); err != nil {
				return "", "", err
			}
			if err := d.setRunPendingApproval(""); err != nil {
				return "", "", err
			}
		}
		if err := d.publishApprovalResolved(stepID, approvalID, false, "approval_unavailable", ""); err != nil {
			return "", "", err
		}
		return approvalOutcomeTimeout, approvalUnavailableResult, nil
	}

	if approvalEnabled {
		decision, got, timedOut, undeliverable, err := d.waitApprovalRecord(call, awakeable, approvalID, wait, waitStarted, setWake)
		if err != nil {
			if errors.Is(err, errCancelled) {
				// An abandoned run publishes nothing, also when cancelled.
				if abandoned, aerr := d.checkAbandoned(); aerr != nil {
					return "", "", aerr
				} else if abandoned {
					return "", "", errAbandoned
				}
				if pubErr := d.publishApprovalResolved(stepID, approvalID, false, "cancelled", ""); pubErr != nil {
					return "", "", pubErr
				}
			}
			return "", "", err
		}
		// A cancel that landed during the wait wins before any decision or hold.
		if cancelled, cerr := d.checkCancelled(); cerr != nil {
			return "", "", cerr
		} else if cancelled {
			if err := d.publishApprovalResolved(stepID, approvalID, false, "cancelled", ""); err != nil {
				return "", "", err
			}
			return "", "", errCancelled
		}
		if undeliverable {
			// The decision is undeliverable. Try the cancel transition so the
			// record does not stay pending; if the store is down, leave it for
			// the sweeper and stop normally rather than failing the run
			// terminally. The refusal metric is counted inside a journaled
			// step so a replay cannot double-count it.
			transitioned := false
			for attempt := 0; attempt < 2; attempt++ {
				if _, err := d.transitionApproval(approvalID, approvalstate.StatePending, approvalstate.StateCancelled, runAuthor, "", "", "", ""); err == nil {
					transitioned = true
					break
				}
			}
			if transitioned {
				// A failure clearing the run's pending field also leaves the
				// approval record for the sweeper; it must not fail the run.
				_ = d.setRunPendingApproval("")
			}
			if _, err := restate.Run(d.ctx, func(rc restate.RunContext) (struct{}, error) {
				telemetry.Metrics().AppRefusals.Add(rc, d.appName, telemetry.AppTyp("run"), telemetry.RefusalDecisionDeliveryFailed)
				return struct{}{}, nil
			}); err != nil {
				return "", "", err
			}
			return "", "", &appStop{reason: stopDecisionDeliveryFailed}
		}
		if got {
			if afterApprovalDecidedForTest != nil {
				afterApprovalDecidedForTest(approvalID)
			}
			return d.finishApprovalDecision(stepID, approvalID, level, phrase, decision, waitStarted)
		}
		if !timedOut {
			return "", "", fmt.Errorf("agent: wait for approval of %s: no outcome", call.Name)
		}
		if beforeApprovalTimeoutTransition != nil {
			beforeApprovalTimeoutTransition(approvalID)
		}
		if err := d.noteApprovalWait(waitStarted); err != nil {
			return "", "", err
		}
		if cancelled, err := d.checkCancelled(); err != nil {
			return "", "", err
		} else if cancelled {
			if _, err := d.transitionApproval(approvalID, approvalstate.StatePending, approvalstate.StateCancelled, runAuthor, "", "", "", ""); err != nil {
				return "", "", err
			}
			if err := d.publishApprovalResolved(stepID, approvalID, false, "cancelled", ""); err != nil {
				return "", "", err
			}
			return "", "", errCancelled
		}
		holdSecs, err := d.timeoutHoldSeconds()
		if err != nil {
			var stop *appStop
			if errors.As(err, &stop) {
				return d.refuseHoldAtTimeout(stepID, approvalID, level, phrase, stop.reason, false)
			}
			return "", "", err
		}
		if holdSecs > 0 {
			return d.holdAfterTimeout(stepID, approvalID, call, actionHash, arguments, wait, holdSecs, level, phrase)
		}
		decision, decided, winnerState, err := d.resolveApprovalTimeout(approvalID, runAuthor, approvalstate.StateExpired)
		if err != nil {
			return "", "", err
		}
		if decided {
			return d.finishApprovalDecision(stepID, approvalID, level, phrase, decision, waitStarted)
		}
		reason := "timeout"
		switch winnerState {
		case approvalstate.StateCancelled:
			reason = "cancelled"
		case approvalstate.StateHeld:
			reason = "held"
		}
		if err := d.publishApprovalResolved(stepID, approvalID, false, reason, ""); err != nil {
			return "", "", err
		}
		if winnerState == approvalstate.StateCancelled {
			return "", "", errCancelled
		}
		return approvalOutcomeTimeout, approvalTimeoutContent(wait), nil
	}

	// A run without an approval record has no authority a resolve could
	// point to: an awakeable payload is never acted on. The only answer it
	// takes is an operator's tool switch, re-read from the controls in a
	// journaled step; any other wake is spurious and the run waits again on
	// a fresh awakeable (Task 16b).
	decision, got, terr := d.waitApprovalNoRecord(call, awakeable, wait, setWake)
	if terr != nil {
		if errors.Is(terr, errCancelled) {
			if abandoned, aerr := d.checkAbandoned(); aerr != nil {
				return "", "", aerr
			} else if abandoned {
				return "", "", errAbandoned
			}
			if pubErr := d.publishApprovalResolved(stepID, approvalID, false, "cancelled", ""); pubErr != nil {
				return "", "", pubErr
			}
		}
		return "", "", terr
	}
	if !got {
		// The timer won: an unanswered request is a denial, not a failure.
		if cancelled, cerr := d.checkCancelled(); cerr != nil {
			return "", "", cerr
		} else if cancelled {
			if err := d.publishApprovalResolved(stepID, approvalID, false, "cancelled", ""); err != nil {
				return "", "", err
			}
			return "", "", errCancelled
		}
		if err := d.noteApprovalWait(waitStarted); err != nil {
			return "", "", err
		}
		if approvalEnabled {
			if err := d.setRunPendingApproval(""); err != nil {
				return "", "", err
			}
		}
		if err := d.publishApprovalResolved(stepID, approvalID, false, "timeout", ""); err != nil {
			return "", "", err
		}
		return approvalOutcomeTimeout, approvalTimeoutContent(wait), nil
	}

	if cancelled, cerr := d.checkCancelled(); cerr != nil {
		return "", "", cerr
	} else if cancelled {
		if err := d.publishApprovalResolved(stepID, approvalID, false, "cancelled", ""); err != nil {
			return "", "", err
		}
		return "", "", errCancelled
	}
	return d.finishApprovalDecision(stepID, approvalID, level, phrase, decision, waitStarted)
}

// approvalsEnabled reports whether this run keeps an approval state record.
func (d *durableRun) approvalsEnabled() bool {
	return d.appThread && d.w.Approvals != nil
}

// approvalStateKey returns the approval record key for this run's approval.
func (d *durableRun) approvalStateKey(approvalID string) (string, error) {
	return approvalstate.Key(d.tenantKey, d.runID, approvalID)
}

// transitionApproval makes one approval state transition through the
// RunSignals object (its ingress-private TransitionInternal), the only writer
// of approval records (W3-2), together with
// its signals: approval_requested for the creation, approval_resolved with the
// target state otherwise. The call is journaled by Restate as a call from the
// run's handler, never inside restate.Run.
func (d *durableRun) transitionApproval(approvalID, from, to, author, decision, approver, confirmation, actionHash string) (runsignals.TransitionResult, error) {
	approvalKey, err := d.approvalStateKey(approvalID)
	if err != nil {
		return runsignals.TransitionResult{}, fmt.Errorf("agent: approval key: %w", err)
	}
	objKey, err := runsignals.ObjectKey(d.tenantKey, d.runID)
	if err != nil {
		return runsignals.TransitionResult{}, fmt.Errorf("agent: run signals key: %w", err)
	}
	signals, err := d.approvalSignals(approvalID, from, to)
	if err != nil {
		return runsignals.TransitionResult{}, err
	}
	res, err := restate.Object[runsignals.TransitionResult](d.ctx, "RunSignals", objKey, "TransitionInternal").Request(runsignals.TransitionInput{
		ApprovalKey:  approvalKey,
		From:         from,
		To:           to,
		Author:       author,
		Decision:     decision,
		Approver:     approver,
		Confirmation: confirmation,
		ActionHash:   actionHash,
		Binding:      d.signalBinding(),
		Signals:      signals,
	})
	if err != nil {
		return runsignals.TransitionResult{}, fmt.Errorf("agent: approval transition: %w", err)
	}
	return res, nil
}

// cancelApprovalStopping moves the run's own approval to cancelled and, in
// the same Transition, queues approval_resolved{cancelled} then
// run_stopped{reason} and stores reason on the approval, so every winning
// cancel Transition stores the reason it emitted. A losing call reads the
// stored reason from the result.
func (d *durableRun) cancelApprovalStopping(approvalID, from, reason string) (runsignals.TransitionResult, error) {
	approvalKey, err := d.approvalStateKey(approvalID)
	if err != nil {
		return runsignals.TransitionResult{}, fmt.Errorf("agent: approval key: %w", err)
	}
	objKey, err := runsignals.ObjectKey(d.tenantKey, d.runID)
	if err != nil {
		return runsignals.TransitionResult{}, fmt.Errorf("agent: run signals key: %w", err)
	}
	signals, err := d.approvalSignals(approvalID, from, approvalstate.StateCancelled)
	if err != nil {
		return runsignals.TransitionResult{}, err
	}
	stopReason := ""
	if d.appThread {
		plain, err := runsignals.RunStopped(d.runID, reason)
		if err != nil {
			return runsignals.TransitionResult{}, fmt.Errorf("agent: run_stopped: %w", err)
		}
		sealed, ok, err := d.sealSignal(plain)
		if err != nil {
			return runsignals.TransitionResult{}, err
		}
		if ok {
			signals = append(signals, sealed)
			stopReason = reason
		}
	}
	res, err := restate.Object[runsignals.TransitionResult](d.ctx, "RunSignals", objKey, "TransitionInternal").Request(runsignals.TransitionInput{
		ApprovalKey: approvalKey,
		From:        from,
		To:          approvalstate.StateCancelled,
		Author:      "run:" + d.runID,
		StopReason:  stopReason,
		Binding:     d.signalBinding(),
		Signals:     signals,
	})
	if err != nil {
		return runsignals.TransitionResult{}, fmt.Errorf("agent: approval transition: %w", err)
	}
	return res, nil
}

// errApprovalUnreadable marks one failed approval-record poll read. The read
// result is journaled as a value so a store failure counts toward the
// delivery-failure bound instead of failing the invocation into retries.
var errApprovalUnreadable = errors.New("approval record unreadable")

// approvalRead is the journaled result of one poll read.
type approvalRead struct {
	Record approvalstate.Record
	Failed bool
}

// readApprovalRecord reads the approval record through a journaled step, so a
// replay sees the value the poll observed.
func (d *durableRun) readApprovalRecord(approvalID string) (approvalstate.Record, error) {
	approvalKey, err := d.approvalStateKey(approvalID)
	if err != nil {
		return approvalstate.Record{}, err
	}
	res, terr := restate.Run(d.ctx, func(rc restate.RunContext) (approvalRead, error) {
		rec, err := d.w.Approvals.Get(rc, approvalKey)
		if err != nil {
			return approvalRead{Failed: true}, nil
		}
		return approvalRead{Record: rec}, nil
	})
	if terr != nil {
		return approvalstate.Record{}, terr
	}
	if res.Failed {
		return approvalstate.Record{}, errApprovalUnreadable
	}
	return res.Record, nil
}

// setRunPendingApproval updates the run record's pending approval field.
func (d *durableRun) setRunPendingApproval(approvalID string) error {
	if d.w.Records == nil || !d.appThread {
		return nil
	}
	if _, err := restate.Run(d.ctx, func(rc restate.RunContext) (struct{}, error) {
		return struct{}{}, d.w.Records.SetPendingApproval(rc, d.tenantKey, d.runID, approvalID)
	}); err != nil {
		return fmt.Errorf("agent: update pending approval: %w", err)
	}
	return nil
}

// approvalDeliveryExhausted is the durable promise value DeliveryExhausted
// resolves and the run waits on beside the awakeable and the poll timer.
type approvalDeliveryExhausted struct{}

// approvalDeliveryExhaustedPromise names one approval's exhaustion promise.
func approvalDeliveryExhaustedPromise(approvalID string) string {
	return "approval_delivery_exhausted_" + approvalID
}

// approvalMaxRearms bounds how many unexplained wakes one approval wait
// re-arms a fresh awakeable for. Past it the run stops listening on an
// awakeable and relies on the delivery-backstop poll alone, so a caller that
// keeps resolving guessed awakeable ids cannot grow the journal without bound.
// From then on the poll runs at approvalPollInitial (60 s) and never doubles,
// so a genuine decision is acted on within one initial interval (I1, a
// stopgap until the durable-promise wake of Task 16f).
var approvalMaxRearms = 32

// waitApprovalRecord waits for the awakeable, the timeout timer, a
// delivery-backstop poll or the run's cancel promise (which ends the wait with
// errCancelled at once). The poll interval starts at 60 s and doubles to a
// 15-minute cap; a decided record is acted on at once. The run stops as
// undeliverable only when delivery is exhausted AND three consecutive poll
// reads failed.
//
// The awakeable's payload is never acted on (Task 16b): an awakeable id can
// leak, and the ingress resolves any awakeable for whoever knows its id. A
// wake re-reads the approval record in a journaled step and acts only on what
// the record says (decided, cancelled, expired, held). A record still pending
// is checked for an operator's tool switch, the one answer that changes no
// record; otherwise the wake is spurious: the run creates a fresh awakeable,
// registers it on the record through RunSignals/Rearm (so every decider
// resolves it) and waits again. A forged resolve therefore never consumes the
// run's wait.
func (d *durableRun) waitApprovalRecord(call llm.ToolCall, awakeable restate.AwakeableFuture[approvalDecision], approvalID string, wait time.Duration, waitStarted time.Time, setWake func(string)) (decision approvalDecision, got, timedOut, undeliverable bool, err error) {
	deadline := waitStarted.Add(wait)
	interval := approvalPollInitial
	readFailures := 0
	exhausted := false
	rearms := 0
	listening := true
	exhaustedPromise := restate.Promise[*approvalDeliveryExhausted](d.ctx, approvalDeliveryExhaustedPromise(approvalID))
	// The run's cancel promise is waited on too: a promise-only cancel ends
	// the wait at once (§10a.4) rather than at the next poll or the deadline.
	cancelPromise := d.cancelHandle()
	for {
		now, terr := journaledNow(d.ctx)
		if terr != nil {
			return approvalDecision{}, false, false, false, terr
		}
		if !now.Before(deadline) {
			return approvalDecision{}, false, true, false, nil
		}
		delay := interval
		if remaining := deadline.Sub(now); remaining < delay {
			delay = remaining
		}
		timer := restate.After(d.ctx, delay)
		futs := []restate.Future{timer, cancelPromise}
		if listening {
			futs = []restate.Future{awakeable, timer, cancelPromise}
		}
		if !exhausted {
			futs = append(futs, exhaustedPromise)
		}
		first, terr := restate.WaitFirst(d.ctx, futs...)
		if terr != nil {
			return approvalDecision{}, false, false, false, fmt.Errorf("agent: wait for approval: %w", terr)
		}
		if first == cancelPromise {
			return approvalDecision{}, false, false, false, errCancelled
		}
		if err := d.stopIfCancelled(); err != nil {
			return approvalDecision{}, false, false, false, err
		}
		if listening && first == awakeable {
			// The payload (and a rejection) is advisory: only the record
			// decides.
			rec, readErr := d.readApprovalRecord(approvalID)
			if readErr == nil {
				if dec, g, to, done, rerr := approvalFromRecordState(rec); done || rerr != nil {
					return dec, g, to, false, rerr
				}
			}
			if stopped, serr := d.operatorStoppedTool(call); serr != nil {
				return approvalDecision{}, false, false, false, serr
			} else if stopped {
				return approvalDecision{Approved: false, By: "operator", Stopped: true}, true, false, false, nil
			}
			if rearms >= approvalMaxRearms {
				listening = false
				interval = approvalPollInitial
				continue
			}
			rearms++
			fresh := restate.Awakeable[approvalDecision](d.ctx)
			rec, rerr := d.rearmApproval(approvalID, fresh.Id())
			if rerr != nil {
				return approvalDecision{}, false, false, false, rerr
			}
			awakeable = fresh
			setWake(fresh.Id())
			if dec, g, to, done, serr := approvalFromRecordState(rec); done || serr != nil {
				return dec, g, to, false, serr
			}
			continue
		}
		if !exhausted && first == exhaustedPromise {
			exhausted = true
		}
		now, terr = journaledNow(d.ctx)
		if terr != nil {
			return approvalDecision{}, false, false, false, terr
		}
		if !now.Before(deadline) {
			return approvalDecision{}, false, true, false, nil
		}
		rec, readErr := d.readApprovalRecord(approvalID)
		if readErr != nil {
			readFailures++
			if exhausted && readFailures >= approvalPollFailCap {
				return approvalDecision{}, false, false, true, nil
			}
		} else {
			readFailures = 0
			if dec, g, to, done, rerr := approvalFromRecordState(rec); done || rerr != nil {
				return dec, g, to, false, rerr
			}
		}
		if listening {
			interval = nextApprovalPollDelay(interval)
		}
	}
}

// approvalFromRecordState maps an approval record to the wait's outcome. done
// is false only for a record still pending, which explains no wake.
func approvalFromRecordState(rec approvalstate.Record) (decision approvalDecision, got, timedOut, done bool, err error) {
	switch rec.State {
	case approvalstate.StateDecided:
		return decisionFromRecord(rec), true, false, true, nil
	case approvalstate.StateExpired, approvalstate.StateHeld:
		return approvalDecision{}, false, true, true, nil
	case approvalstate.StateCancelled:
		if rec.Outcome == stopAppStopped {
			return approvalDecision{Approved: false, StoppedByApp: true}, true, false, true, nil
		}
		return approvalDecision{}, false, false, true, errCancelled
	}
	return approvalDecision{}, false, false, false, nil
}

// operatorStoppedTool re-reads, in a journaled step, whether an operator's
// tool switch now stops call: the in-flight stopper's resolve is only a wake,
// and this is the authority it points to.
func (d *durableRun) operatorStoppedTool(call llm.ToolCall) (bool, error) {
	_, stopped, err := d.stopped(controls.KindTool, call.Name)
	if err != nil {
		return false, err
	}
	return stopped, nil
}

// rearmApproval registers the run's fresh awakeable on its pending approval
// record through RunSignals/Rearm (ingress-private, the single writer). The
// call is journaled by Restate as a call from the run's handler. It returns
// the record as stored: one that left pending meanwhile is acted on at once.
func (d *durableRun) rearmApproval(approvalID, awakeableID string) (approvalstate.Record, error) {
	approvalKey, err := d.approvalStateKey(approvalID)
	if err != nil {
		return approvalstate.Record{}, fmt.Errorf("agent: approval key: %w", err)
	}
	objKey, err := runsignals.ObjectKey(d.tenantKey, d.runID)
	if err != nil {
		return approvalstate.Record{}, fmt.Errorf("agent: run signals key: %w", err)
	}
	rec, err := restate.Object[approvalstate.Record](d.ctx, "RunSignals", objKey, "Rearm").Request(runsignals.RearmInput{
		ApprovalKey: approvalKey,
		Awakeable:   awakeableID,
	})
	if err != nil {
		return approvalstate.Record{}, fmt.Errorf("agent: re-arm approval: %w", err)
	}
	return rec, nil
}

// waitApprovalNoRecord is the wait of a run that keeps no approval record (a
// run whose thread is not an app thread). Nothing can decide such an approval
// through a record, so a wake is acted on only when an operator's tool switch
// stops the tool (re-read in a journaled step); every other wake is spurious
// and the run waits again on a fresh awakeable, up to approvalMaxRearms. The
// run's cancel promise ends the wait with errCancelled at once. got is false
// when the wait ran out.
func (d *durableRun) waitApprovalNoRecord(call llm.ToolCall, awakeable restate.AwakeableFuture[approvalDecision], wait time.Duration, setWake func(string)) (approvalDecision, bool, error) {
	started, err := journaledNow(d.ctx)
	if err != nil {
		return approvalDecision{}, false, err
	}
	deadline := started.Add(wait)
	rearms := 0
	listening := true
	// A promise-only cancel ends the wait at once (§10a.4).
	cancelPromise := d.cancelHandle()
	for {
		now, err := journaledNow(d.ctx)
		if err != nil {
			return approvalDecision{}, false, err
		}
		if !now.Before(deadline) {
			return approvalDecision{}, false, nil
		}
		timer := restate.After(d.ctx, deadline.Sub(now))
		futs := []restate.Future{timer, cancelPromise}
		if listening {
			futs = []restate.Future{awakeable, timer, cancelPromise}
		}
		first, terr := restate.WaitFirst(d.ctx, futs...)
		if terr != nil {
			return approvalDecision{}, false, fmt.Errorf("agent: wait for approval of %s: %w", call.Name, terr)
		}
		if first == cancelPromise {
			return approvalDecision{}, false, errCancelled
		}
		if !listening || first != awakeable {
			continue
		}
		if stopped, serr := d.operatorStoppedTool(call); serr != nil {
			return approvalDecision{}, false, serr
		} else if stopped {
			return approvalDecision{Approved: false, By: "operator", Stopped: true}, true, nil
		}
		if rearms >= approvalMaxRearms {
			listening = false
			continue
		}
		rearms++
		awakeable = restate.Awakeable[approvalDecision](d.ctx)
		setWake(awakeable.Id())
	}
}

// nextApprovalPollDelay doubles the poll interval up to the 15-minute cap.
func nextApprovalPollDelay(current time.Duration) time.Duration {
	if current <= 0 || current >= approvalPollMax {
		return approvalPollMax
	}
	next := current * 2
	if next > approvalPollMax {
		return approvalPollMax
	}
	return next
}

// finishApprovalDecision records and returns one person's answer to an
// approval. The gateway checks the confirmation phrase before resolving, but
// the run is the last line and re-checks it.
func (d *durableRun) finishApprovalDecision(stepID, approvalID string, level tools.ApprovalLevel, phrase string, decision approvalDecision, waitStarted time.Time) (outcome, denial string, err error) {
	if err := d.noteApprovalWait(waitStarted); err != nil {
		return "", "", err
	}
	if d.approvalsEnabled() {
		if err := d.setRunPendingApproval(""); err != nil {
			return "", "", err
		}
	}
	if !decision.Approved {
		reason := "denied"
		content := approvalDeniedResult
		switch {
		case decision.StoppedByApp:
			reason = stopAppStopped
			content = appStoppedContent(appcontrols.Stop{Kind: decision.StopKind, Reason: decision.StopReason})
		case decision.Stopped:
			reason = "stopped by an operator"
			content = approvalStoppedResult
		case decision.Reason == ReasonConfirmationFailed:
			reason = ReasonConfirmationFailed
			content = approvalConfirmationResult
		}
		if err := d.publishApprovalResolved(stepID, approvalID, false, reason, decision.CommandJTI); err != nil {
			return "", "", err
		}
		return approvalOutcomeDenied, content, nil
	}
	if level == tools.ApprovalDouble && !strings.EqualFold(strings.TrimSpace(decision.Confirmation), phrase) {
		if err := d.publishApprovalResolved(stepID, approvalID, false, ReasonConfirmationFailed, decision.CommandJTI); err != nil {
			return "", "", err
		}
		return approvalOutcomeDenied, approvalConfirmationResult, nil
	}
	// The approval is recorded before the side effect, so a viewer never sees a
	// write that appears unapproved. The Event's causation id is the signing
	// command's jti when the decision came from a signed app command.
	if err := d.publishApprovalResolved(stepID, approvalID, true, "", decision.CommandJTI); err != nil {
		return "", "", err
	}
	return approvalOutcomeApproved, "", nil
}

// resolveApprovalTimeout moves a pending approval out of pending when the
// wait timer wins. If the gateway won the CAS first the stored decision is
// returned and acted on; otherwise winnerState names the record state that won
// so the timeout path publishes the winner's reason.
func (d *durableRun) resolveApprovalTimeout(approvalID, author, to string) (approvalDecision, bool, string, error) {
	if to == "" {
		to = approvalstate.StateExpired
	}
	res, err := d.transitionApproval(approvalID, approvalstate.StatePending, to, author, "", "", "", "")
	if err != nil {
		return approvalDecision{}, false, "", err
	}
	if !res.Won {
		if res.Current.State == approvalstate.StateDecided {
			return decisionFromRecord(res.Current), true, "", nil
		}
		if res.Current.State != approvalstate.StateHeld {
			if err := d.setRunPendingApproval(""); err != nil {
				return approvalDecision{}, false, "", err
			}
		}
		return approvalDecision{}, false, res.Current.State, nil
	}
	if to != approvalstate.StateHeld {
		if err := d.setRunPendingApproval(""); err != nil {
			return approvalDecision{}, false, "", err
		}
	}
	return approvalDecision{}, false, to, nil
}

// decisionFromRecord converts a stored approval decision into the awakeable
// payload the run applies. The author "approve:<jti>" supplies the causation
// id of approval.resolved.
func decisionFromRecord(rec approvalstate.Record) approvalDecision {
	jti := strings.TrimPrefix(rec.Author, "approve:")
	if jti == rec.Author {
		jti = ""
	}
	return approvalDecision{
		Approved:     rec.Decision == "approve",
		Approver:     rec.Approver,
		Reason:       rec.Outcome,
		Confirmation: rec.Confirmation,
		CommandJTI:   jti,
	}
}

// canonicalArguments marshals a tool call's arguments into the one form the
// approval is bound to and hashes those bytes. encoding/json sorts an object's
// keys, so two calls that differ only in key order or whitespace have the same
// hash, while different values never do. The transport compacts a raw message
// on the way out, so this form is deliberately compact: the hash a reader
// computes from the event must be the one the runtime computed.
func canonicalArguments(raw json.RawMessage) (json.RawMessage, string) {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil || value == nil {
		value = map[string]any{}
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		canonical = []byte("{}")
	}
	sum := sha256.Sum256(canonical)
	return json.RawMessage(canonical), hex.EncodeToString(sum[:])
}

// approvalPhrase is the phrase a person types for a destructive call. With a
// declared target it is "<verb> <value>", the verb being the tool name's last
// underscore-separated word; otherwise it is a random code the model cannot
// predict. The value is bounded and stripped of control characters, so it can
// be printed and typed as one line. A phrase that is not printable ASCII falls
// back to the random code: the contract's confirmation fields accept only
// ^[\x20-\x7E]{0,200}$ (change P-1), and a bidi or zero-width character
// could make the phrase read as something else.
func approvalPhrase(toolName, targetArg string, args json.RawMessage) (string, error) {
	if targetArg != "" {
		var values map[string]any
		if json.Unmarshal(args, &values) == nil {
			if value, ok := values[targetArg].(string); ok {
				verb := toolName
				if i := strings.LastIndexByte(toolName, '_'); i >= 0 {
					verb = toolName[i+1:]
				}
				value = sanitisePhraseValue(value)
				phrase := verb + " " + truncateRunes(value, 64)
				if verb != "" && value != "" && printableASCII(phrase) {
					return phrase, nil
				}
			}
		}
	}
	code, err := randomPhraseCode(4)
	if err != nil {
		return "", err
	}
	return "confirm " + code, nil
}

// phraseAlphabet is A-Z2-9: the characters the plan's 4-character fallback is
// drawn from. Ambiguous letters and digits are left out because a person reads
// this phrase off a screen.
const phraseAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ23456789"

// randomPhraseCode returns n characters from phraseAlphabet, using rejection
// sampling so no character is more likely than another.
func randomPhraseCode(n int) (string, error) {
	limit := byte(256 - 256%len(phraseAlphabet))
	out := make([]byte, 0, n)
	var buf [1]byte
	for len(out) < n {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", fmt.Errorf("agent: random confirmation phrase: %w", err)
		}
		if buf[0] >= limit {
			continue
		}
		out = append(out, phraseAlphabet[int(buf[0])%len(phraseAlphabet)])
	}
	return string(out), nil
}

// sanitisePhraseValue reduces an argument value to one printable line: control
// characters and runs of whitespace become single spaces, and the result is
// trimmed. A value the model controls must not be able to forge a new prompt
// line in the terminal.
func sanitisePhraseValue(value string) string {
	var b strings.Builder
	space := false
	for _, r := range value {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			if b.Len() > 0 {
				space = true
			}
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// printableASCII reports whether s holds only bytes 0x20 to 0x7E.
func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// truncateRunes bounds s to n characters without splitting one.
func truncateRunes(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n])
}

// publishApprovalResolved journals one answered request. cause is the event's
// causation id: the command jti when an app-signed decision caused it, empty
// otherwise (the default previous-event chain applies).
func (d *durableRun) publishApprovalResolved(stepID, approvalID string, approved bool, reason, cause string) error {
	_, err := d.publishStep(stepID, cause, events.Custom, approvalResolved{
		Name:       approvalResolvedName,
		ApprovalID: approvalID,
		Approved:   approved,
		Reason:     reason,
	})
	return err
}

// noteApprovalWait records how long an approval waited. The duration is
// journaled, so a replay attributes the same time and limits.seconds stays
// stable.
func (d *durableRun) noteApprovalWait(started time.Time) error {
	if !d.appThread || started.IsZero() {
		return nil
	}
	ended, err := journaledNow(d.ctx)
	if err != nil {
		return err
	}
	if !ended.Before(started) {
		d.approvalWait += ended.Sub(started)
	}
	return nil
}

// approvalTimeoutContent is what the model reads when no answer arrived. The
// legacy run keeps its fixed sentence; a App run names its own wait.
func approvalTimeoutContent(wait time.Duration) string {
	if wait == approvalTimeout {
		return approvalTimeoutResult
	}
	return fmt.Sprintf("no approval within %s; the action was not performed", wait)
}

// trackApproval registers a waiting approval so a tool switch can deny it. The
// cancel closure resolves the awakeable through the ingress, because a durable
// wait can only be interrupted from outside the run. Without an ingress the
// approval still works; it just cannot be stopped before its timeout.
//
// setWake records the awakeable the run re-armed its wait with, so the switch
// wakes the one the run waits on. The payload the closure sends is advisory:
// the run re-reads the switch itself.
func (d *durableRun) trackApproval(tool, approvalID string) (done func(), setWake func(string)) {
	wake := &wakeRef{id: approvalID}
	if d.w.Ingress == nil {
		return func() {}, wake.set
	}
	ing := d.w.Ingress
	at := d.threadID
	space := d.space
	if d.appThread {
		sc := d.appRunScope(nil, nil)
		if sc.AT != "" {
			at = sc.AT
		}
		if sc.SpaceKnown {
			space = sc.Space
		}
	}
	cancel := func() {
		ctx, cancel := context.WithTimeout(context.Background(), stopTimeout)
		defer cancel()
		err := ing.ResolveAwakeable(ctx, wake.get(), approvalDecision{
			Approved: false,
			By:       "operator",
			Stopped:  true,
		})
		if err != nil {
			// The ingress error names the awakeable; log only a bounded reason.
			slog.Warn("agent: deny stopped approval: ingress", "reason", ingressFailureReason(err))
		}
	}
	return processInflight.TrackApproval(d.tenantKey.String(), tool, d.runID, at, space, d.approvalSkills(), approvalID, cancel), wake.set
}

// wakeRef is the awakeable a tracked approval wait listens on now.
type wakeRef struct {
	mu sync.Mutex
	id string
}

func (w *wakeRef) get() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.id
}

func (w *wakeRef) set(id string) {
	w.mu.Lock()
	w.id = id
	w.mu.Unlock()
}

// approvalSkills is the set of skills the run is subject to, for app stops that
// target a skill while an approval waits.
func (d *durableRun) approvalSkills() []appcontrols.SkillRef {
	out := append([]appcontrols.SkillRef(nil), d.skillRefs...)
	seen := make(map[string]bool, len(out))
	for _, ref := range out {
		seen[ref.Name] = true
	}
	for name := range d.active {
		if !seen[name] {
			out = append(out, appcontrols.SkillRef{Name: name})
		}
	}
	return out
}

// approvalRequestedSignal builds the approval_requested signal: the runtime's
// tool name (interim until R2 maps qualified names, §17), the JCS text of the
// arguments (exactly what the action hash covers), the run's label, the
// confirmation phrase of a destructive tool and the wait's end.
func (d *durableRun) approvalRequestedSignal(approvalID, tool string, arguments json.RawMessage, actionHash, phrase string, expiresAt time.Time) (runsignals.Signal, error) {
	canonical, err := appauth.CanonicalArguments(arguments)
	if err != nil {
		return runsignals.Signal{}, fmt.Errorf("agent: approval arguments: %w", err)
	}
	sig, err := runsignals.ApprovalRequested(d.runID, runsignals.ApprovalRequestedInput{
		ApprovalID:    approvalID,
		Tool:          tool,
		ArgumentsJSON: string(canonical),
		ActionHash:    actionHash,
		Label:         d.runLabel,
		Confirmation:  phrase,
		ExpiresAt:     expiresAt,
	})
	if err != nil {
		return runsignals.Signal{}, fmt.Errorf("agent: approval signal: %w", err)
	}
	return sig, nil
}
