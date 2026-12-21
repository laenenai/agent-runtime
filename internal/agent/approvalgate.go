package agent

import (
	"context"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/callerauth"
)

// ApprovalDeliveryGateServiceName is the public gate in front of
// ApprovalDelivery/Deliver, which is ingress-private (R3 Task 16g).
const ApprovalDeliveryGateServiceName = "ApprovalDeliveryGate"

// ApprovalDeliveryGateDeliverAudience is the aud of a caller token for the
// gate's Deliver: the gateway's, apigw only.
var ApprovalDeliveryGateDeliverAudience = callerauth.Audience(ApprovalDeliveryGateServiceName, "Deliver")

// GateDeliverInput names the decided approval whose run the gate asks
// ApprovalDelivery to wake. ApprovalDelivery is an unkeyed service, so the
// caller token's key claim is empty.
type GateDeliverInput struct {
	ApprovalKey string `json:"approval_key"`
}

// ApprovalDeliveryGate is the public, unkeyed ApprovalDeliveryGate service.
// The gateway calls it (a request, not a one-way send) after it wins the
// approval decision CAS: it verifies the caller at admission, while the
// gateway waits, then sends ApprovalDelivery/Deliver one-way from inside
// Restate and answers. The gateway sends no idempotency key: a key an outsider
// could predict would let them cache a refusal under it for a day, and a
// repeated delivery is harmless (Deliver counts an already-resolved awakeable
// as success, and the run acts only on the approval record).
type ApprovalDeliveryGate struct {
	// Callers verifies the signed caller. Nil refuses every call (fail
	// closed).
	Callers *callerauth.Verifier
}

// ServiceName pins the registered service name.
func (g *ApprovalDeliveryGate) ServiceName() string { return ApprovalDeliveryGateServiceName }

// Deliver requires a caller listed for ApprovalDeliveryGate/Deliver (apigw),
// checks the approval key's shape, and sends the private
// ApprovalDelivery/Deliver one-way. Deliver itself reads the decided record,
// never this input's claims.
func (g *ApprovalDeliveryGate) Deliver(ctx restate.Context, in GateDeliverInput) error {
	if err := callerauth.Require(ctx, g.Callers, ApprovalDeliveryGateDeliverAudience, ""); err != nil {
		return err
	}
	if err := approvalstate.ValidateKey(in.ApprovalKey); err != nil {
		return restate.TerminalErrorf("approval delivery: approval key is invalid")
	}
	restate.ServiceSend(ctx, "ApprovalDelivery", "Deliver").Send(in.ApprovalKey)
	return nil
}

// CallApprovalDelivery asks ApprovalDeliveryGate/Deliver to wake the run of
// the decided approval approvalKey. It returns once the gate has queued the
// delivery.
func CallApprovalDelivery(ctx context.Context, c GateCaller, approvalKey string) error {
	return c.Call(ctx, ApprovalDeliveryGateServiceName, "", "Deliver", GateDeliverInput{ApprovalKey: approvalKey}, nil)
}
