package agent

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
)

// Delivery-retry parameters. They are variables so a test can exhaust the
// delivery budget without waiting five minutes.
var (
	// approvalDeliveryAttempts is how many times Deliver tries to resolve the
	// run's awakeable before giving up: 10 attempts from 1 s doubling to a
	// 60 s cap, about five minutes.
	approvalDeliveryAttempts uint = 10
	// approvalDeliveryInitialInterval is the first retry delay.
	approvalDeliveryInitialInterval = time.Second
	// approvalDeliveryMaxInterval caps the retry delay.
	approvalDeliveryMaxInterval = 60 * time.Second
)

// approvalDeliveryTimeout bounds one ingress resolve call.
const approvalDeliveryTimeout = 10 * time.Second

// AwakeableResolver completes a Restate awakeable through the ingress. The
// production implementation is *restatex.Ingress; a test can substitute one.
type AwakeableResolver interface {
	ResolveAwakeable(ctx context.Context, id string, payload any) error
}

// ApprovalDeliveryExhausted is the input of Run's DeliveryExhausted shared
// handler: the approval whose delivery attempts were spent.
type ApprovalDeliveryExhausted struct {
	ApprovalID string `json:"approval_id"`
}

// ApprovalDelivery is the Restate service the gateway calls one-way after it
// wins the approval decision CAS. Deliver reads the decided approval record
// (never the gateway's request) and resolves the awakeable the record names
// (the run's re-armed one, else the approval id) with the stored decision,
// retrying 10 times with 1 s doubling to a 60 s cap. The payload is advisory:
// the run re-reads the record and acts only on it (Task 16b).
type ApprovalDelivery struct {
	Approvals *approvalstate.Store
	Resolver  AwakeableResolver
}

// ServiceName pins the registered service name.
func (s *ApprovalDelivery) ServiceName() string { return "ApprovalDelivery" }

// Deliver resolves the awakeable for approvalKey. It is idempotent: a 409 from
// the ingress means the awakeable was already resolved and counts as success.
func (s *ApprovalDelivery) Deliver(ctx restate.Context, approvalKey string) error {
	if s.Approvals == nil || s.Resolver == nil {
		return restate.TerminalErrorf("approval delivery is not configured")
	}
	if err := approvalstate.ValidateKey(approvalKey); err != nil {
		return restate.TerminalErrorf("approval delivery: approval key is invalid")
	}
	approvalID := approvalKey[strings.LastIndexByte(approvalKey, '.')+1:]
	if !natsx.ValidID(approvalID) {
		return restate.TerminalErrorf("approval delivery: approval id is invalid")
	}
	rec, err := restate.Run(ctx, func(rc restate.RunContext) (approvalstate.Record, error) {
		return s.Approvals.Get(rc, approvalKey)
	})
	if err != nil {
		return restate.TerminalErrorf("approval delivery: approval record is unavailable")
	}
	if rec.State != approvalstate.StateDecided {
		return restate.TerminalErrorf("approval delivery: approval is not decided")
	}
	payload := approvalDecision{
		Approved:     rec.Decision == "approve",
		Approver:     rec.Approver,
		Reason:       rec.Outcome,
		Confirmation: rec.Confirmation,
		CommandJTI:   commandJTIOfAuthor(rec.Author),
	}
	_, err = restate.Run(ctx, func(rc restate.RunContext) (struct{}, error) {
		callCtx, cancel := context.WithTimeout(rc, approvalDeliveryTimeout)
		defer cancel()
		err := s.Resolver.ResolveAwakeable(callCtx, rec.WakeID(approvalID), payload)
		var httpErr *restatex.HTTPError
		if errors.As(err, &httpErr) && httpErr.Status == http.StatusConflict {
			return struct{}{}, nil
		}
		return struct{}{}, err
	},
		restate.WithMaxRetryAttempts(approvalDeliveryAttempts),
		restate.WithInitialRetryInterval(approvalDeliveryInitialInterval),
		restate.WithMaxRetryInterval(approvalDeliveryMaxInterval),
	)
	if err != nil {
		// Delivery is exhausted. Tell the run's shared handler; the run stops
		// only when its own approval-record reads are also failing. The sender
		// is journaled, so a retry of this invocation re-sends it and the
		// handler treats a second notification as a no-op.
		parts := strings.Split(approvalKey, ".")
		if len(parts) == 3 && natsx.ValidID(parts[1]) {
			restate.WorkflowSend(ctx, "Run", parts[1], "DeliveryExhausted").
				Send(ApprovalDeliveryExhausted{ApprovalID: approvalID})
		}
		return restate.TerminalErrorf("approval delivery: attempts exhausted")
	}
	return nil
}

// commandJTIOfAuthor extracts the signed command's jti from an approval
// record's author "approve:<jti>".
func commandJTIOfAuthor(author string) string {
	const prefix = "approve:"
	if !strings.HasPrefix(author, prefix) {
		return ""
	}
	return strings.TrimPrefix(author, prefix)
}
