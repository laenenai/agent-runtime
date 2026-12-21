// Package restatereg is the runtime's Restate registration: every service
// definition cmd/runtime registers, with each handler's ingress visibility
// and retry policy, and the signed callers each public gate requires.
//
// It exists as a package (R3 Task 16h) so that the restate ingress guard
// derives the paths it forwards from the same source the runtime registers,
// rather than from a hand list that could drift: the guard forwards exactly
// the public handlers that require a signed caller (GuardRoutes), and
// cmd/runtime's TestIngressGuardRoutesAreTheSignedPublicHandlers pins that.
package restatereg

import (
	"errors"
	"fmt"
	"sort"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
)

// Services are the receivers of every Restate service the runtime serves.
type Services struct {
	Run              *agent.RunWorkflow
	Thread           *agent.ThreadObject
	ThreadIndex      *agent.ThreadIndexObject
	ThreadGate       *agent.ThreadGate
	Signals          *runsignals.Object
	SignalsGate      *runsignals.Gate
	SignalDelivery   *runsignals.Delivery
	SignalAudit      *runsignals.AuditService
	ApprovalDelivery *agent.ApprovalDelivery
	AppControl       *agent.AppControl
	Sandbox          *session.Object
	SandboxGate      *session.Gate
}

// Definitions is every service definition the runtime registers, each with
// its handlers' ingress visibility and invocation retry policies (R3 Task 16;
// docs/runbooks/restate-handlers.md). Restate reads these only at
// registration, so a change here needs a re-register.
func Definitions(s Services) []restate.ServiceDefinition {
	return []restate.ServiceDefinition{
		agent.RunDefinition(s.Run),
		agent.ThreadDefinition(s.Thread),
		agent.ThreadIndexDefinition(s.ThreadIndex),
		agent.ThreadGateDefinition(s.ThreadGate),
		runsignals.ObjectDefinition(s.Signals),
		runsignals.GateDefinition(s.SignalsGate),
		runsignals.DeliveryDefinition(s.SignalDelivery),
		runsignals.AuditDefinition(s.SignalAudit),
		agent.ApprovalDeliveryDefinition(s.ApprovalDelivery),
		agent.AppControlDefinition(s.AppControl),
		session.Definition(s.Sandbox),
		session.GateDefinition(s.SandboxGate),
	}
}

// ShapeServices returns receivers with no dependencies: enough to read the
// definitions' names, handlers and options, never to serve them.
func ShapeServices() Services {
	return Services{
		Run:              &agent.RunWorkflow{},
		Thread:           &agent.ThreadObject{},
		ThreadIndex:      &agent.ThreadIndexObject{},
		ThreadGate:       &agent.ThreadGate{},
		Signals:          &runsignals.Object{},
		SignalsGate:      &runsignals.Gate{},
		SignalDelivery:   &runsignals.Delivery{},
		SignalAudit:      &runsignals.AuditService{},
		ApprovalDelivery: &agent.ApprovalDelivery{},
		AppControl:       &agent.AppControl{},
		Sandbox:          &session.Object{},
		SandboxGate:      &session.Gate{},
	}
}

// RequiredCaller is one (role, aud) pair a production caller registry must
// list: a public handler that requires a signed caller, for one process that
// calls it.
type RequiredCaller struct {
	Role callerauth.Role
	Aud  string
}

// RequiredCallers is what a production registry must allow: every public
// handler that requires a signed caller, for each process that calls it.
// cmd/runtime's permittedCallers is the upper bound.
func RequiredCallers() []RequiredCaller {
	return []RequiredCaller{
		{callerauth.RoleRuntimeInternal, runsignals.TransitionAudience},
		{callerauth.RoleRuntimeInternal, session.StopCommandAudience},
		{callerauth.RoleBridge, session.DeliverResultAudience},
		{callerauth.RoleBridge, session.GetAssignmentAudience},
		{callerauth.RoleAPIGW, runsignals.TransitionAudience},
		{callerauth.RoleAPIGW, callerauth.Audience("AppControl", "Cancel")},
		{callerauth.RoleAPIGW, callerauth.Audience("AppControl", "EndThread")},
		{callerauth.RoleAPIGW, agent.ThreadGateSendAudience},
		{callerauth.RoleAPIGW, agent.ThreadGateEndAudience},
		{callerauth.RoleAPIGW, agent.ThreadGateCreateThreadAudience},
		{callerauth.RoleAPIGW, agent.ThreadGatePutSettingsAudience},
		{callerauth.RoleAPIGW, agent.ThreadGateClaimAudience},
	}
}

// serviceType is the definition type of an unkeyed Restate service: the
// only kind a gate is, so its ingress path has no key segment.
const serviceType = "SERVICE"

// ErrKeyedGate is returned by GuardRoutesOf when a signed public handler is
// on a keyed object or workflow: its ingress path would carry a key the
// guard cannot bound, so it must sit behind an unkeyed gate instead.
var ErrKeyedGate = errors.New("restatereg: a signed public handler is on a keyed service")

// GuardRoute is one handler the restate ingress guard forwards.
type GuardRoute struct {
	// Handler is "Service/Handler".
	Handler string
	// IdempotencyKey is set when the handler's callers send an
	// Idempotency-Key; the guard forwards that header for this route only.
	// Restate attaches a repeated key to the first invocation without
	// running the gate again, so a route that does not need it never gets
	// it.
	IdempotencyKey bool
}

// idempotentGuardRoutes are the guard routes whose callers send an
// Idempotency-Key, declared here next to the routes: SandboxGate/
// DeliverResult (the bridge's result key, sandbox/bridge IdempotencyKey).
// GuardRoutes refuses an entry that is not a guard route.
var idempotentGuardRoutes = map[string]bool{
	session.DeliverResultAudience: true,
}

// GuardRoutes is every route the restate ingress guard forwards: the public
// handlers of the runtime's registration that require a signed caller
// (RequiredCallers), each with whether it takes an Idempotency-Key. Nothing
// else, and no /restate/* route.
func GuardRoutes() ([]GuardRoute, error) {
	signed := map[string]bool{}
	for _, rc := range RequiredCallers() {
		signed[rc.Aud] = true
	}
	handlers, err := GuardRoutesOf(Definitions(ShapeServices()), signed)
	if err != nil {
		return nil, err
	}
	out := make([]GuardRoute, 0, len(handlers))
	known := map[string]bool{}
	for _, h := range handlers {
		known[h] = true
		out = append(out, GuardRoute{Handler: h, IdempotencyKey: idempotentGuardRoutes[h]})
	}
	for h := range idempotentGuardRoutes {
		if !known[h] {
			return nil, fmt.Errorf("restatereg: %s takes an Idempotency-Key but is not a guard route", h)
		}
	}
	return out, nil
}

// GuardRoutesOf is GuardRoutes over defs and the signed audiences: each public
// handler of defs whose "Service/Handler" is in signed. A signed public
// handler on a keyed service is ErrKeyedGate.
func GuardRoutesOf(defs []restate.ServiceDefinition, signed map[string]bool) ([]string, error) {
	var out []string
	for _, def := range defs {
		for name, h := range def.Handlers() {
			private := h.GetOptions().IngressPrivate
			if private == nil || *private {
				continue
			}
			id := callerauth.Audience(def.Name(), name)
			if !signed[id] {
				continue
			}
			if string(def.Type()) != serviceType {
				return nil, fmt.Errorf("%w: %s", ErrKeyedGate, id)
			}
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out, nil
}
