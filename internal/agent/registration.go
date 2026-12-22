package agent

import (
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/restatex"
)

// The registration of the agent services: which handlers the ingress may
// invoke and each handler's invocation retry policy. Restate reads both only
// when the runtime is registered; docs/runbooks/restate-handlers.md lists them
// all. A handler is public only when a process outside a Restate invocation
// (cmd/apigw, cmd/bridge, or the runtime's own sweeper and in-flight stopper
// goroutines) calls it through the ingress.

// runSharedStateRetryPolicy is the policy of Run/Abandon and
// Run/DeliveryExhausted: pause after about an hour. Abandon's record CAS is
// its first step, so a kill after it would leave the run finished but its
// thread slot held and its run_stopped never sent, and the sweeper never picks
// a finished run again. DeliveryExhausted is sent once by ApprovalDelivery; a
// kill would lose the notice. Both are shared handlers, so a paused one blocks
// nothing else; PausedInvocationsQuery shows it.
func runSharedStateRetryPolicy() restate.HandlerOption { return restatex.PauseAfterAnHour() }

// runCancelRetryPolicy is Run/Cancel's policy: pause after about an hour, as
// Run/Abandon. Cancel resolves the cancel promise first, and for a held run it
// then does durable work of its own (the approval Transition, the record CAS,
// the held-state discard), so it is not killed while it can still finish: a
// paused Cancel is resumed by an operator, and a held run whose approval is
// cancelled but whose record is still held is completed by the hold
// sweeper's pass at held_until (expireOneHeld).
func runCancelRetryPolicy() restate.HandlerOption { return runSharedStateRetryPolicy() }

// The RunGate/Cancel policy: 200 ms doubling to 10 s, 20 attempts (about two
// and a half minutes), then kill. Its caller sees the failure and cancels again;
// the private Run/Cancel behind it pauses so its durable held cancel can finish.
const (
	runGateCancelRetryInitial     = 200 * time.Millisecond
	runGateCancelRetryMaxInterval = 10 * time.Second
	runGateCancelRetryMaxAttempts = 20
)

func runGateCancelRetryPolicy() restate.HandlerOption {
	return restatex.KillAfter(runGateCancelRetryInitial, runGateCancelRetryMaxInterval, runGateCancelRetryMaxAttempts)
}

// RunDefinition is the Run workflow as the runtime registers it. Every
// handler is ingress-private (R3 Task 16g): Run is started only by
// Thread/Send from inside its invocation; Cancel is called by AppControl from
// Restate and, for callers outside Restate (the gateway, the in-flight
// stopper), by the signed RunGate/Cancel; Abandon only by the signed
// RunGate/Abandon (the stuck-run sweep). Abandon still checks its own
// eligibility inside its record CAS, as defence in depth.
func RunDefinition(w *RunWorkflow) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(w), map[string]restatex.Handler{
		"Run":               {Retry: RunInvocationRetryPolicy()},
		"Abandon":           {Retry: runSharedStateRetryPolicy()},
		"Cancel":            {Retry: runCancelRetryPolicy()},
		"DeliveryExhausted": {Retry: runSharedStateRetryPolicy()},
	})
}

// RunGateDefinition is RunGate as the runtime registers it. Both handlers are
// public and require a signed caller (callerauth). Cancel kills after about two
// and a half minutes: its caller sees the failure and cancels again, while the
// private Run/Cancel behind it pauses after about an hour. Abandon pauses
// like Run/Abandon: a kill after the forward was journaled would lose only the
// sweep's answer, but one before it would drop an abandon the next sweep
// attaches to under the same idempotency key for the rest of the hour.
func RunGateDefinition(g *RunGate) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(g), map[string]restatex.Handler{
		"Cancel":  {Public: true, Retry: runGateCancelRetryPolicy()},
		"Abandon": {Public: true, Retry: runSharedStateRetryPolicy()},
	})
}

// threadStateRetryPolicy is the policy of the Thread and ThreadIndex handlers
// that change state: pause after about an hour. A kill part-way through Send
// would leave the active-run slot taken with no run, one through Complete or
// End a slot or sandbox never released, one through Claim a half-bound thread;
// nothing redoes any of them. PausedInvocationsQuery shows a paused one.
func threadStateRetryPolicy() restate.HandlerOption { return restatex.PauseAfterAnHour() }

// threadIngressReadRetryPolicy is the policy of the ThreadGate reads
// (Capabilities, Settings, Owner): kill after about half a minute. Only the
// gateway calls them, through the ingress; a read changes nothing and the
// gateway sees the failure. A read another handler waits on must not use it:
// a killed callee is a terminal error in its Restate caller.
func threadIngressReadRetryPolicy() restate.HandlerOption { return restatex.KillReadAfterRetries() }

// threadHandlerReadRetryPolicy is the policy of Thread/Settings,
// Thread/Capabilities, ThreadIndex/Owner and Thread/StateKeys: pause after
// about an hour. The run waits on Settings from inside its invocation and the
// ThreadGate reads wait on all three, so a kill during a runtime restart
// longer than half a minute would fail the caller for good; StateKeys follows
// the same rule. All four are shared handlers: a paused one blocks nothing.
func threadHandlerReadRetryPolicy() restate.HandlerOption { return restatex.PauseAfterAnHour() }

// ThreadDefinition is the Thread object as the runtime registers it. Every
// handler is ingress-private. Send, End, CreateThread and PutSettings trust
// the tenant, identity and grants their input names; the gateway reaches
// them, and the Capabilities and Settings reads (R3 Task 16g), only through
// the signed ThreadGate. SetIdleTimeout and Complete are called by the run,
// Settings also by the run, Expire by the thread's own timer and StateKeys by
// nothing outside tests.
func ThreadDefinition(o *ThreadObject) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(o), map[string]restatex.Handler{
		"Send":           {Retry: threadStateRetryPolicy()},
		"End":            {Retry: threadStateRetryPolicy()},
		"CreateThread":   {Retry: threadStateRetryPolicy()},
		"PutSettings":    {Retry: threadStateRetryPolicy()},
		"Capabilities":   {Retry: threadHandlerReadRetryPolicy()},
		"Settings":       {Retry: threadHandlerReadRetryPolicy()},
		"SetIdleTimeout": {Retry: threadStateRetryPolicy()},
		"Complete":       {Retry: threadStateRetryPolicy()},
		"Expire":         {Retry: threadStateRetryPolicy()},
		"StateKeys":      {Retry: threadHandlerReadRetryPolicy()},
	})
}

// ThreadIndexDefinition is the ThreadIndex object as the runtime registers
// it. Both handlers are ingress-private: Claim binds a thread id to the tenant
// its input names and is reached only through ThreadGate/Claim, and the
// gateway reads Owner only through ThreadGate/Owner.
func ThreadIndexDefinition(o *ThreadIndexObject) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(o), map[string]restatex.Handler{
		"Claim": {Retry: threadStateRetryPolicy()},
		"Owner": {Retry: threadHandlerReadRetryPolicy()},
	})
}

// ThreadGateDefinition is ThreadGate as the runtime registers it. Every
// handler is public and requires a signed caller (callerauth). Each write
// pauses after about an hour like the object handler it forwards to: a kill
// after the forward was journaled would lose the caller's answer, and a kill
// before it would drop a turn or an end the gateway already reported as
// accepted. The reads kill after about half a minute: only the gateway calls
// them, and it sees the failure.
func ThreadGateDefinition(g *ThreadGate) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(g), map[string]restatex.Handler{
		"Send":         {Public: true, Retry: threadStateRetryPolicy()},
		"End":          {Public: true, Retry: threadStateRetryPolicy()},
		"CreateThread": {Public: true, Retry: threadStateRetryPolicy()},
		"PutSettings":  {Public: true, Retry: threadStateRetryPolicy()},
		"Claim":        {Public: true, Retry: threadStateRetryPolicy()},
		"Capabilities": {Public: true, Retry: threadIngressReadRetryPolicy()},
		"Settings":     {Public: true, Retry: threadIngressReadRetryPolicy()},
		"Owner":        {Public: true, Retry: threadIngressReadRetryPolicy()},
	})
}

// approvalDeliveryRetryPolicy is ApprovalDelivery/Deliver's policy: pause
// after about an hour. Deliver bounds its own resolve attempts and ends
// terminally when they are spent, so only a runtime that cannot run the
// handler at all retries the invocation; a kill then would leave a decided
// approval whose run never hears of it.
func approvalDeliveryRetryPolicy() restate.HandlerOption { return restatex.PauseAfterAnHour() }

// ApprovalDeliveryDefinition is ApprovalDelivery as the runtime registers it.
// Deliver is ingress-private: the gateway reaches it only through the signed
// ApprovalDeliveryGate/Deliver (R3 Task 16g).
func ApprovalDeliveryDefinition(s *ApprovalDelivery) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(s), map[string]restatex.Handler{
		"Deliver": {Retry: approvalDeliveryRetryPolicy()},
	})
}

// ApprovalDeliveryGateDefinition is ApprovalDeliveryGate as the runtime
// registers it. Deliver is public and requires a signed caller; it pauses
// like ApprovalDelivery/Deliver: a kill before the one-way send was journaled
// would leave a decided approval whose run never hears of it.
func ApprovalDeliveryGateDefinition(g *ApprovalDeliveryGate) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(g), map[string]restatex.Handler{
		"Deliver": {Public: true, Retry: approvalDeliveryRetryPolicy()},
	})
}

// The AppControl policy: 200 ms doubling to 30 s, 30 attempts (about eleven
// minutes), then kill.
const (
	appControlRetryInitial     = 200 * time.Millisecond
	appControlRetryMaxInterval = 30 * time.Second
	appControlRetryMaxAttempts = 30
)

// AppControlRetryPolicy is the policy of AppControl/Cancel and
// AppControl/EndThread: kill after about eleven minutes. The gateway returns
// the failure to the app, whose outbox re-signs the command with a fresh jti
// and the same seq; the equal seq redoes every remaining step and answers
// stale only once they are done (contract change P-4, conformance CAN-10).
func AppControlRetryPolicy() restate.HandlerOption {
	return restatex.KillAfter(appControlRetryInitial, appControlRetryMaxInterval, appControlRetryMaxAttempts)
}

// AppControlDefinition is AppControl as the runtime registers it. The gateway
// calls both handlers.
func AppControlDefinition(s *AppControl) restate.ServiceDefinition {
	return restatex.Configure(restate.Reflect(s), map[string]restatex.Handler{
		"Cancel":    {Public: true, Retry: AppControlRetryPolicy()},
		"EndThread": {Public: true, Retry: AppControlRetryPolicy()},
	})
}
