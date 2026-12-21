package runsignals

import (
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/restatex"
)

// The registration of the RunSignals services: which handlers the ingress may
// invoke and each handler's invocation retry policy. Restate reads both only
// when the runtime is registered; docs/runbooks/restate-handlers.md lists them
// all.

// outboxStateRetryPolicy is the policy of the RunSignals handlers that change
// the outbox (Transition, Enqueue, Ack, Fail, Drop): pause after about an
// hour, never kill. A kill part-way through would leave an approval record
// moved with its signals never queued, or a chain with no next attempt, and
// nothing redoes either. A paused one keeps its journal and resumes once the
// cause (NATS, the runtime) is fixed; PausedInvocationsQuery shows it.
func outboxStateRetryPolicy() restate.HandlerOption { return restatex.PauseAfterAnHour() }

// queueStateRetryPolicy is RunSignalsGate/QueueState's policy: kill after
// about half a minute. Only the ops scanner reads it, through the ingress, and
// reads again next scan; the read changes nothing.
func queueStateRetryPolicy() restate.HandlerOption { return restatex.KillReadAfterRetries() }

// headRetryPolicy is the policy of Head and QueueState: pause after about an
// hour, though both only read. RunSignalDelivery/Attempt waits on Head and
// RunSignalsGate/QueueState on QueueState from inside their invocations, and
// a killed callee is a terminal error in its caller: a Head killed during a
// runtime restart longer than half a minute would end the Attempt and stall
// the chain for good. Both are shared handlers, so a paused one blocks
// nothing.
func headRetryPolicy() restate.HandlerOption { return restatex.PauseAfterAnHour() }

// deliveryRetryPolicy is RunSignalDelivery/Attempt's policy: pause after about
// an hour. An attempt killed part-way leaves the chain's head with no attempt
// scheduled, and no sweeper re-sends one; paused, it resumes the chain.
func deliveryRetryPolicy() restate.HandlerOption { return restatex.PauseAfterAnHour() }

// auditRetryPolicy is RunSignalAudit/Publish's policy: pause after about an
// hour. An anomaly's audit record must not be dropped while the audit stream
// is down; paused, it is published once the stream is back.
func auditRetryPolicy() restate.HandlerOption { return restatex.PauseAfterAnHour() }

// ObjectDefinition is the RunSignals object as the runtime registers it.
// Every handler is ingress-private. TransitionInternal is
// called by the run, Run/Abandon and AppControl from Restate, and by the
// public, signed RunSignalsGate/Transition for callers outside Restate. Rearm
// is called only by the run, to register the awakeable it waits on. QueueState
// is read only through the signed RunSignalsGate/QueueState (the ops scanner,
// R3 Task 16g). Enqueue is private: only Restate invocations
// (the run, Run/Abandon, AppControl) call it, and from the ingress it would let
// anyone queue a forged signal to a real app and take its signal id. Head,
// Ack, Fail and Drop are the delivery path's own handlers, called only by
// RunSignalDelivery/Attempt, so the ingress refuses them too.
func ObjectDefinition(o *Object) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(o), map[string]restatex.Handler{
		"TransitionInternal": {Retry: outboxStateRetryPolicy()},
		"Rearm":              {Retry: outboxStateRetryPolicy()},
		"Enqueue":            {Retry: outboxStateRetryPolicy()},
		"QueueState":         {Retry: headRetryPolicy()},
		"Head":               {Retry: headRetryPolicy()},
		"Ack":                {Retry: outboxStateRetryPolicy()},
		"Fail":               {Retry: outboxStateRetryPolicy()},
		"Drop":               {Retry: outboxStateRetryPolicy()},
	})
}

// DeliveryDefinition is RunSignalDelivery as the runtime registers it. Attempt
// is sent only by the RunSignals object, so it is private.
func DeliveryDefinition(d *Delivery) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(d), map[string]restatex.Handler{
		"Attempt": {Retry: deliveryRetryPolicy()},
	})
}

// AuditDefinition is RunSignalAudit as the runtime registers it. Publish is
// sent only by the RunSignals object, so it is private.
func AuditDefinition(a *AuditService) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(a), map[string]restatex.Handler{
		"Publish": {Retry: auditRetryPolicy()},
	})
}

// GateDefinition is RunSignalsGate as the runtime registers it. Both handlers
// are public and require a signed caller (callerauth). Transition pauses after
// about an hour like the object handler it forwards to: a kill after the
// forward was journaled would lose the caller's answer, not the transition.
// QueueState kills like any read only the ingress calls.
func GateDefinition(g *Gate) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(g), map[string]restatex.Handler{
		"Transition": {Public: true, Retry: outboxStateRetryPolicy()},
		"QueueState": {Public: true, Retry: queueStateRetryPolicy()},
	})
}
