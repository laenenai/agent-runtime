package agent

import (
	"encoding/json"
	"fmt"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/llm"
)

// approvalTimeout is how long a run waits for a person to answer an approval
// request before treating the request as denied. Timeout means deny: an
// unanswered write must not happen. It is a variable so a test can shorten the
// wait without waiting ten minutes.
var approvalTimeout = 10 * time.Minute

// The two answers a denied request can produce. A denial tells the model not
// to try again: retrying the same or a reworded action only asks the person
// again for something they already refused.
const (
	approvalDeniedResult  = "the user denied this action. Do not retry it or a variation of it; tell the user what you would have done and ask how they want to proceed"
	approvalTimeoutResult = "no approval within 10 minutes; the action was not performed"
)

// Event names of the approval exchange. They ride in a CUSTOM event's payload,
// which is how a viewer tells them from the run's AG-UI events.
const (
	approvalRequestedName = "approval.requested"
	approvalResolvedName  = "approval.resolved"
)

// approvalDecision is the awakeable's payload: the answer the gateway delivers
// and, for the record, who gave it.
type approvalDecision struct {
	Approved bool   `json:"approved"`
	By       string `json:"by,omitempty"`
}

// approvalRequest is the CUSTOM payload that asks a person to decide. Arguments
// is the model's raw JSON object, so the viewer can show exactly what would be
// sent to the tool.
type approvalRequest struct {
	Name       string          `json:"name"`
	ApprovalID string          `json:"approval_id"`
	Tool       string          `json:"tool"`
	Arguments  json.RawMessage `json:"arguments"`
	TimeoutSec int             `json:"timeout_sec"`
}

// approvalResolved is the CUSTOM payload that records the outcome, whether it
// came from a person or from the timeout.
type approvalResolved struct {
	Name       string `json:"name"`
	ApprovalID string `json:"approval_id"`
	Approved   bool   `json:"approved"`
	Reason     string `json:"reason,omitempty"`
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
func (d *durableRun) requestApproval(stepID string, call llm.ToolCall) (outcome, denial string, err error) {
	// A switch set before the wait starts is an immediate denial: the person is
	// never asked to approve something an operator has stopped.
	if content, stopped, err := d.checkToolCall(call); err != nil {
		return "", "", err
	} else if stopped {
		return approvalOutcomeDenied, content, nil
	}

	awakeable := restate.Awakeable[approvalDecision](d.ctx)
	approvalID := awakeable.Id()
	if approvalID == "" {
		return "", "", fmt.Errorf("agent: approval for %s: awakeable has no id", call.Name)
	}

	// The model chose the arguments, and a malformed object must not stop the
	// run before the person has seen the request: it becomes an empty object
	// here and the registry reports the malformed arguments after approval.
	arguments := json.RawMessage(call.Arguments)
	if len(arguments) == 0 || !json.Valid(arguments) {
		arguments = json.RawMessage(`{}`)
	}
	if err := d.publishStep(stepID, events.Custom, approvalRequest{
		Name:       approvalRequestedName,
		ApprovalID: approvalID,
		Tool:       call.Name,
		Arguments:  arguments,
		TimeoutSec: int(approvalTimeout / time.Second),
	}); err != nil {
		return "", "", err
	}

	first, terr := restate.WaitFirst(d.ctx, awakeable, restate.After(d.ctx, approvalTimeout))
	if terr != nil {
		return "", "", fmt.Errorf("agent: wait for approval of %s: %w", call.Name, terr)
	}
	if first != awakeable {
		// The timer won: an unanswered request is a denial, not a failure.
		if err := d.publishApprovalResolved(stepID, approvalID, false, "timeout"); err != nil {
			return "", "", err
		}
		return approvalOutcomeTimeout, approvalTimeoutResult, nil
	}

	decision, terr := awakeable.Result()
	if terr != nil {
		return "", "", fmt.Errorf("agent: approval of %s: %w", call.Name, terr)
	}
	if !decision.Approved {
		if err := d.publishApprovalResolved(stepID, approvalID, false, "denied"); err != nil {
			return "", "", err
		}
		return approvalOutcomeDenied, approvalDeniedResult, nil
	}
	// The approval is recorded before the side effect, so a viewer never sees a
	// write that appears unapproved.
	if err := d.publishApprovalResolved(stepID, approvalID, true, ""); err != nil {
		return "", "", err
	}
	return approvalOutcomeApproved, "", nil
}

// publishApprovalResolved journals one answered request.
func (d *durableRun) publishApprovalResolved(stepID, approvalID string, approved bool, reason string) error {
	return d.publishStep(stepID, events.Custom, approvalResolved{
		Name:       approvalResolvedName,
		ApprovalID: approvalID,
		Approved:   approved,
		Reason:     reason,
	})
}
