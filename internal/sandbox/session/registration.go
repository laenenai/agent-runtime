package session

import (
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/restatex"
)

// sessionStateRetryPolicy is the policy of the SandboxSession handlers that
// change the session (Ensure, Do, Archive, Interrupt, SetIdleTimeout, Expire,
// MarkExpired, Destroy) or hand a waiting command its answer (DeliverResult,
// StopCommand): pause after about an hour. DeliverResult and MarkExpired are
// registered separately below with resultDeliveryRetryPolicy. A kill would
// leave a VM the session no longer knows of, a workspace never archived, a
// timer generation out of step or a result lost, and nothing redoes any of
// them. A paused one keeps the object's lock, so later calls for the same
// sandbox queue behind it; PausedInvocationsQuery shows it.
// The reads pause too: the run (ImageView) and the gate wait on them from
// inside an invocation, and a killed callee is a terminal error in its
// caller, so a runtime restart longer than half a minute would fail it.
func sessionStateRetryPolicy() restate.HandlerOption { return restatex.PauseAfterAnHour() }

// resultDeliveryRetryPolicy gives the bridge the refusal or transient failure
// after one attempt. Redelivery, not another hour-long invocation, retries a
// transient finalize error without caching it under the gate's idempotency key.
func resultDeliveryRetryPolicy() restate.HandlerOption {
	return restatex.KillAfter(200*time.Millisecond, 5*time.Second, 1)
}

// Definition is the SandboxSession object as the runtime registers it and its
// retry policy per handler. Every handler is ingress-private: callers outside
// Restate reach the session only through the signed SandboxGate. The reads
// (GetAssignment, RelayView, ImageView) pause like the other reads a handler
// waits on.
func Definition(o *Object) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(o), map[string]restatex.Handler{
		"GetAssignment":  {Retry: sessionStateRetryPolicy()},
		"RelayView":      {Retry: sessionStateRetryPolicy()},
		"ImageView":      {Retry: sessionStateRetryPolicy()},
		"DeliverResult":  {Retry: resultDeliveryRetryPolicy()},
		"CancelCommand":  {Retry: sessionStateRetryPolicy()},
		"StopCommand":    {Retry: sessionStateRetryPolicy()},
		"MarkExpired":    {Retry: resultDeliveryRetryPolicy()},
		"Interrupt":      {Retry: sessionStateRetryPolicy()},
		"Ensure":         {Retry: sessionStateRetryPolicy()},
		"Do":             {Retry: sessionStateRetryPolicy()},
		"Archive":        {Retry: sessionStateRetryPolicy()},
		"SetIdleTimeout": {Retry: sessionStateRetryPolicy()},
		"Expire":         {Retry: sessionStateRetryPolicy()},
		"Destroy":        {Retry: sessionStateRetryPolicy()},
	})
}

// GateDefinition is SandboxGate as the runtime registers it. Every handler is
// public and requires a signed caller (callerauth). DeliverResult returns after
// one attempt for bridge redelivery; its cached transient 503 is retried by the
// client without the idempotency key. StopCommand pauses after about an hour:
// a kill after the forward was journaled loses only the caller's answer, and
// the caller redelivers. GetAssignment, a read only the bridge calls
// through the ingress, kills after about half a minute; the bridge reads
// again on the next frame.
func GateDefinition(g *Gate) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(g), map[string]restatex.Handler{
		"DeliverResult": {Public: true, Retry: resultDeliveryRetryPolicy()},
		"GetAssignment": {Public: true, Retry: restatex.KillReadAfterRetries()},
		"StopCommand":   {Public: true, Retry: sessionStateRetryPolicy()},
	})
}
