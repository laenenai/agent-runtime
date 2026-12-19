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

// outboxReadRetryPolicy is the policy of the read-only handlers (Head,
// QueueState): kill after about half a minute. A read changes nothing; its
// caller (an Attempt, which is retried itself, or the ops scan, which reads
// again next scan) sees the failure.
func outboxReadRetryPolicy() restate.HandlerOption { return restatex.KillReadAfterRetries() }

// deliveryRetryPolicy is RunSignalDelivery/Attempt's policy: pause after about
// an hour. An attempt killed part-way leaves the chain's head with no attempt
// scheduled, and no sweeper re-sends one; paused, it resumes the chain.
func deliveryRetryPolicy() restate.HandlerOption { return restatex.PauseAfterAnHour() }

// auditRetryPolicy is RunSignalAudit/Publish's policy: pause after about an
// hour. An anomaly's audit record must not be dropped while the audit stream
// is down; paused, it is published once the stream is back.
func auditRetryPolicy() restate.HandlerOption { return restatex.PauseAfterAnHour() }

// ObjectDefinition is the RunSignals object as the runtime registers it.
// Transition is public: the gateway and the runtime's hold and in-flight stop
// paths call it through the ingress. QueueState is public: the ops scanner
// reads it through the ingress. Enqueue is private: only Restate invocations
// (the run, Run/Abandon, AppControl) call it, and from the ingress it would let
// anyone queue a forged signal to a real app and take its signal id. Head,
// Ack, Fail and Drop are the delivery path's own handlers, called only by
// RunSignalDelivery/Attempt, so the ingress refuses them too.
func ObjectDefinition(o *Object) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(o), map[string]restatex.Handler{
		"Transition": {Public: true, Retry: outboxStateRetryPolicy()},
		"Enqueue":    {Retry: outboxStateRetryPolicy()},
		"QueueState": {Public: true, Retry: outboxReadRetryPolicy()},
		"Head":       {Retry: outboxReadRetryPolicy()},
		"Ack":        {Retry: outboxStateRetryPolicy()},
		"Fail":       {Retry: outboxStateRetryPolicy()},
		"Drop":       {Retry: outboxStateRetryPolicy()},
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
