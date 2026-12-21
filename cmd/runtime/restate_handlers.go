package main

import (
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/sandbox/session"
)

// restateServices are the receivers of every Restate service the runtime
// serves.
type restateServices struct {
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

// restateDefinitions is every service definition the runtime registers, each
// with its handlers' ingress visibility and invocation retry policies (R3
// Task 16; docs/runbooks/restate-handlers.md). Restate reads these only at
// registration, so a change here needs a re-register.
func restateDefinitions(s restateServices) []restate.ServiceDefinition {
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
