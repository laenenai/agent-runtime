# Restate handlers: ingress visibility and retry policies

Every Restate handler the runtime registers (`cmd/runtime`,
`restateDefinitions`), whether the ingress may invoke it, and what Restate does
when its invocation keeps failing. The source of truth is each service's
`Definition` function next to the service (`internal/agent/registration.go`,
`internal/runsignals/registration.go`,
`internal/sandbox/session/registration.go`); the test
`cmd/runtime` `TestRestateHandlersIngressVisibility` pins the public list,
`TestNoUnsignedPublicHandlers` that every public handler is a signed gate,
`TestRestateHandlersKillOnlyWhereSafe` pins the handlers that kill, and
`TestRestateHandlersHaveExplicitPolicy` fails on any handler without an
explicit policy.

Restate reads both settings only at registration. After changing either,
**register the runtime again** (see [restate.md](restate.md#when-to-register-again)).

## Rules

- **Public or private.** A handler is public only when a process outside a
  Restate invocation calls it through the ingress: `cmd/apigw`, `cmd/bridge`,
  or one of the runtime's own goroutines (the stuck-run sweep and the hold
  sweeper, the capability-expiry watcher, the in-flight stopper, the ops
  scanner), and every such handler is a gate that requires a signed caller.
  The CLI calls no handler. The hold sweeper (`SweepHeldExpiries`,
  which also runs the abandon sweep) and the capability-expiry watcher run on
  **every runtime replica**, not on one leader, so the handlers they call
  must tolerate concurrent duplicate calls. Every other handler is
  ingress-private: the ingress refuses it with a 4xx, and only another handler
  (through a Restate context) can call it.
- **Retry policy.** No handler uses Restate's server default (500 ms doubling
  to 1 minute, 70 attempts, then a silent pause). Each one ends its retries in
  one of two ways:
  - **Kill**, only where dropping the work is safe: a read that only the
    ingress calls, or work its caller redoes (the caller sees the failure).
    A killed callee is a terminal error in a Restate caller that waits on
    it, so a read another handler waits on (Head, Thread/Settings,
    the SandboxSession reads) never kills: a runtime restart longer than its retries
    would fail the caller for good.
  - **Pause**, where a kill part-way through would lose or corrupt state that
    nothing redoes. A paused invocation keeps its journal and resumes once the
    cause is fixed. It is never silent: see [Paused invocations](#paused-invocations).

## Policies

| Name | Retries | Then |
|---|---|---|
| pause-1h (`restatex.PauseAfterAnHour`) | 500 ms doubling to 1 min, 70 attempts (about 1 h) | pause |
| kill-read (`restatex.KillReadAfterRetries`) | 200 ms doubling to 5 s, 10 attempts (about 30 s) | kill; only the gate reads no handler calls: ThreadGate/Capabilities, Settings and Owner, RunSignalsGate/QueueState and SandboxGate/GetAssignment |
| kill-cancel (`agent` `runGateCancelRetryPolicy`) | 200 ms doubling to 10 s, 20 attempts (about 2.5 min) | kill |
| kill-control (`agent.AppControlRetryPolicy`) | 200 ms doubling to 30 s, 30 attempts (about 11 min) | kill |
| kill-run (`agent.RunInvocationRetryPolicy`) | 1 s doubling to 5 min, 2,340 attempts (about 8 days 1 h) | kill |

## Handlers

| Service | Handler | Ingress | Why | Retry policy | Why |
|---|---|---|---|---|---|
| Run | Run | private | started only by `Thread/Send` (`WorkflowSend`) | kill-run | covers the 7-day run life plus the abandon margin; a run stuck past that is ended by `Run/Abandon` |
| Run | Abandon | private | called only by `RunGate/Abandon` (the stuck-run sweep). It still checks eligibility itself, inside its record CAS (maximum end set and passed by more than the grace, clock read in a journaled step), and otherwise refuses and changes nothing, as defence in depth | pause-1h | its record CAS is the first step; a kill after it leaves the thread slot held and `run_stopped` unsent, and the sweeper never picks a finished run again |
| Run | Cancel | private | `RunGate/Cancel` (for `cmd/apigw` CancelRun and the in-flight stopper) and AppControl, from Restate. Takes `{tenant_key}`: refuses an empty one, and a run that recorded its own tenant refuses another's (404) before anything changes; the held-run record is read only under `<tenant>.<run>` | pause-1h | for a held run it does durable work itself: the approval Transition, record CAS and held-state discard. A paused Cancel is resumed by an operator; if it stopped after cancelling the approval but before the record CAS, the hold sweeper completes the cancel at `held_until` |
| Run | DeliveryExhausted | private | sent only by `ApprovalDelivery/Deliver` | pause-1h | sent once; a kill would lose the notice |
| Thread | Send | private | called only by `ThreadGate/Send`: it trusts the tenant key, roles, LiteLLM key reference, skills and output grant in its input | pause-1h | a kill part-way leaves the active-run slot taken with no run |
| Thread | End | private | called only by `ThreadGate/End` | pause-1h | archives and destroys the sandbox, then frees the slot; nothing redoes a half-done end |
| Thread | CreateThread | private | called only by `ThreadGate/CreateThread`: it trusts the settings document and capability snapshot in its input | pause-1h | writes the thread's settings |
| Thread | PutSettings | private | called only by `ThreadGate/PutSettings`: it trusts the settings document in its input | pause-1h | writes the thread's settings |
| Thread | Capabilities | private | called only by `ThreadGate/Capabilities` | pause-1h | read only, but the gate waits on it |
| Thread | Settings | private | `ThreadGate/Settings` and the run, from Restate | pause-1h | read only, but the run and the gate wait on it from inside their invocations: a kill would fail them |
| Thread | SetIdleTimeout | private | called only by the run | pause-1h | writes the thread's settings |
| Thread | Complete | private | called only by the run and `Run/Abandon` | pause-1h | releases the active-run slot; a kill leaves the thread blocked |
| Thread | Expire | private | the thread's own delayed self-send | pause-1h | clears the thread's state; a lost expiry keeps it forever |
| Thread | StateKeys | private | no caller outside tests | pause-1h | read only; follows the rule for reads a handler may call |
| ThreadIndex | Claim | private | called only by `ThreadGate/Claim`: it binds the thread id to the tenant its input names | pause-1h | binds an App thread id; a half-done claim is not redone |
| ThreadIndex | Owner | private | called only by `ThreadGate/Owner` | pause-1h | read only, but the gate waits on it |
| ThreadGate | Send | public, **signed caller** | `cmd/apigw` (every message, continuations included). Unkeyed: verifies the caller at admission, then forwards to `Thread/Send` | pause-1h | as `Thread/Send`: a kill after the forward was journaled loses the gateway's answer, one before it drops a turn |
| ThreadGate | End | public, **signed caller** | `cmd/apigw` (legacy `EndThread`); forwards to `Thread/End` | pause-1h | as `Thread/End` |
| ThreadGate | CreateThread | public, **signed caller** | `cmd/apigw`; forwards to `Thread/CreateThread` | pause-1h | as `Thread/CreateThread` |
| ThreadGate | PutSettings | public, **signed caller** | `cmd/apigw`; forwards to `Thread/PutSettings` | pause-1h | as `Thread/PutSettings` |
| ThreadGate | Claim | public, **signed caller** | `cmd/apigw`; forwards to `ThreadIndex/Claim` | pause-1h | as `ThreadIndex/Claim` |
| ThreadGate | Capabilities | public, **signed caller** | `cmd/apigw` (apigw only); reads `Thread/Capabilities` | kill-read | read only; the gateway sees the failure and asks again |
| ThreadGate | Settings | public, **signed caller** | `cmd/apigw` (apigw only); reads `Thread/Settings` | kill-read | as Capabilities |
| ThreadGate | Owner | public, **signed caller** | `cmd/apigw` (apigw only); reads `ThreadIndex/Owner` | kill-read | as Capabilities |
| RunGate | Cancel | public, **signed caller** | `cmd/apigw` (CancelRun) and the runtime's in-flight stopper. Unkeyed: verifies at admission, then forwards `{tenant_key}` to `Run/Cancel` | kill-cancel | the caller sees the failure and cancels again; the private `Run/Cancel` behind it pauses instead so its durable held cancel can finish |
| RunGate | Abandon | public, **signed caller** | the runtime's stuck-run sweep only (runtime-internal), on every replica, with the idempotency key `abandon:<run>:<unix hour>:<MAC>` (MAC: HMAC-SHA256 under an HKDF subkey, info `agent-runtime/abandon-idempotency/v1`, of the runtime's shared tenancy-tag secret), so one invocation per stuck run per hour, and a refusal cached under a guessed key (Restate 1.8.1 keeps it for its 1-day idempotency retention) is never the key the sweep uses. The sweep asks only past the grace plus a 5-minute skew margin. Forwards to `Run/Abandon` | pause-1h | a kill before the forward would drop an abandon the sweep's next calls in the hour attach to |
| RunSignals | TransitionInternal | private | the run, `Run/Abandon` and `AppControl` from Restate, and `RunSignalsGate/Transition` for callers outside Restate. (The public `RunSignals/Transition` is removed.) | pause-1h | moves the approval record and queues its signals in one handler; a kill between the two loses the signals |
| RunSignalsGate | Transition | public, **signed caller** (see below) | `cmd/apigw` and the runtime's own goroutines: the hold sweeper (held approvals past `held_until`), the capability-expiry watcher (held approvals whose app lost a capability) and the in-flight stopper (app stops). Unkeyed: it verifies the caller at admission, never waiting on the object's lock, then forwards to `RunSignals/TransitionInternal` | pause-1h | a kill after the forward was journaled loses the caller's answer; the caller retries and the transition is idempotent by author |
| RunSignals | Rearm | private | called only by the run, to register the fresh awakeable it waits on after a wake the approval record does not explain | pause-1h | the run waits on it from inside its invocation: a kill would fail the run |
| RunSignals | Enqueue | private | called only from Restate (the run, Abandon, AppControl); from the ingress anyone could queue a forged `run_stopped` or `approval_resolved` to a real app and take its signal id | pause-1h | queues signals; a lost enqueue loses them |
| RunSignals | QueueState | private | called only by `RunSignalsGate/QueueState` | pause-1h | read only (presence and length), but the gate waits on it |
| RunSignalsGate | QueueState | public, **signed caller** | the runtime's ops scanner (`runsignals.Heads`), runtime-internal only; reads `RunSignals/QueueState` | kill-read | read only; the scanner reads again next scan |
| RunSignals | Head | private | called only by `RunSignalDelivery/Attempt` | pause-1h | read only, but Attempt waits on it: a killed Head ends the Attempt and stalls the chain for good |
| RunSignals | Ack | private | called only by `RunSignalDelivery/Attempt` | pause-1h | ends the head's delivery and starts the next; a kill stalls the chain |
| RunSignals | Fail | private | called only by `RunSignalDelivery/Attempt` | pause-1h | schedules the next attempt; a kill stalls the chain |
| RunSignals | Drop | private | called only by `RunSignalDelivery/Attempt` | pause-1h | drops the head and starts the next; a kill stalls the chain |
| RunSignalDelivery | Attempt | private | sent only by the RunSignals object | pause-1h | a kill leaves the head with no attempt scheduled, and no sweeper sends one |
| RunSignalAudit | Publish | private | sent only by the RunSignals object | pause-1h | an anomaly's audit record must not be dropped while the audit stream is down |
| ApprovalDelivery | Deliver | private | sent one-way only by `ApprovalDeliveryGate/Deliver` | pause-1h | bounds its own resolve attempts; only a runtime that cannot run it retries the invocation, and a kill would leave a decided approval whose run never hears of it |
| ApprovalDeliveryGate | Deliver | public, **signed caller** | `cmd/apigw` (apigw only) calls it after the decision CAS, with no idempotency key (a predictable key could be squatted with a cached refusal). Unkeyed: verifies at admission, then sends `ApprovalDelivery/Deliver` one-way | pause-1h | as Deliver: a kill before the send was journaled would leave a decided approval whose run never hears of it (the app's re-signed decision re-delivers) |
| AppControl | Cancel | public, **signed caller** | `cmd/apigw` (app `cancel_run`) | kill-control | after a kill the gateway returns the failure to the app (Kin), whose outbox re-signs the command with a fresh `jti` and the same `seq`; the equal `seq` (a Repeat) redoes every remaining step and answers `stale` only once they are done, which the app takes as "in effect" (contract change P-4, conformance CAN-10) |
| AppControl | EndThread | public, **signed caller** | `cmd/apigw` (app `end_thread`) | kill-control | as Cancel (P-4): the re-signed command (fresh `jti`, same `seq`) redoes both cancel passes before it answers |
| SandboxGate | DeliverResult | public, **signed caller** | `cmd/bridge`, one call per node result (idempotency key `result:` + hex SHA-256 over the length-prefixed kid, stream sequence and raw result bytes: the raw result carries the secret command id, so an outsider cannot squat the key with a refusal Restate would cache for a day), with the node its result subject named. Unkeyed: it verifies the caller at admission, then forwards an expiry to `SandboxSession/MarkExpired` and any other result to `SandboxSession/DeliverResult` | pause-1h | a kill after the forward was journaled loses only the bridge's answer; the bridge redelivers, and a result already delivered is refused as stale (409) once the command finished |
| SandboxGate | GetAssignment | public, **signed caller** | `cmd/bridge`'s frame relay. Unkeyed: verifies at admission, then reads `SandboxSession/RelayView` (node, status, tenant key only) | kill-read | read only, and only the ingress calls it: the bridge reads again on the next frame |
| SandboxGate | StopCommand | public, **signed caller** | the runtime's in-flight stopper. Unkeyed: verifies at admission, then forwards to `SandboxSession/StopCommand` | pause-1h | as DeliverResult; the stopper's next switch stops again |
| SandboxSession | GetAssignment | private | tests and operators, from Restate; the assignment without command id, waiting invocation or claim | pause-1h | read only; follows the rule for reads a handler may call |
| SandboxSession | RelayView | private | called only by `SandboxGate/GetAssignment` | pause-1h | read only, but the gate waits on it |
| SandboxSession | ImageView | private | the run (`CurrentImage`), from Restate: image and status only | pause-1h | read only, but the run waits on it from inside its invocation: a kill would fail the run |
| SandboxSession | DeliverResult | private | called only by `SandboxGate/DeliverResult`. Shared (Ensure and Do hold the lock while they wait): re-reads the assignment, verifies node, session, status and command id, then resolves the waiting invocation's named result signal | pause-1h | a kill loses a verified result; the command would wait out its timeout |
| SandboxSession | CancelCommand | private | the run's `Run/Cancel`, from Restate. Shared: resolves the running command's named cancel signal | pause-1h | a kill loses the cancel; the run's own cancel check still stops it after the command |
| SandboxSession | StopCommand | private | called only by `SandboxGate/StopCommand`. Shared: resolves the running command's cancel signal and queues an `Interrupt` for that command | pause-1h | a kill loses the stop; the command runs to its timeout |
| SandboxSession | MarkExpired | private | called only by `SandboxGate/DeliverResult`, for a backstop expiry from the node the active sandbox runs on, naming the claim that created it (verified here) | pause-1h | records the backstop's expiry and finalizes its staged archive, then confirms the finalization on the node's `sandbox.node.<node>.<sid>.archived` subject so it may destroy the VM; a lost one leaves the session thinking the VM is alive, and the node destroys the VM only after its 2-minute retry window (recorded as `agentruntime.sandbox.backstop_archive_lost`) |
| SandboxSession | Interrupt | private | the run, from Restate, and `SandboxSession/StopCommand` (a queued send, with the command id; it does nothing once a later command started) | pause-1h | changes session state; holds the object's lock |
| SandboxSession | Ensure | private | called only by the run | pause-1h | creates or restores the VM; a kill part-way leaks a VM the session does not know |
| SandboxSession | Do | private | called only by the run | pause-1h | runs one command under the session's counter |
| SandboxSession | Archive | private | called by the run and `Thread/End` | pause-1h | saves the workspace |
| SandboxSession | SetIdleTimeout | private | called by the run | pause-1h | moves the timer generation |
| SandboxSession | Expire | private | the session's own delayed self-send | pause-1h | archives and destroys an idle VM; a lost expiry leaks it |
| SandboxSession | Destroy | private | called by `Thread/End` | pause-1h | destroys the VM; a kill part-way leaks it |

## Signed callers

Every public handler accepts a call only from a signed internal caller
([caller-keys.md](caller-keys.md)), reads included: the ingress is reachable
from the private network, which is not a security boundary. Public means
signed, with no exceptions (R3 Task 16g); `cmd/runtime`
`TestNoUnsignedPublicHandlers` fails on any public handler that does not open
with `callerauth.Require`, and its allow-list of unsigned public handlers is
empty (an entry needs Kin's written approval). Every idempotency key sent to a
public handler carries a secret or a hash over secret-bearing content
(`TestPublicIdempotencyKeysUnguessable`). The check runs at admission, in
an unkeyed service, so a genuine token never expires while its call waits on
an object's lock.

| Handler | Callers (registry role) | Token key claim | Unsigned or refused |
|---|---|---|---|
| RunSignalsGate/Transition | `apigw` (app decisions, continuations), `runtime-internal` (hold sweeper, capability-expiry watcher, in-flight stopper) | the target RunSignals object key (the input's `object_key`) | opaque 403 `caller refused`, nothing changes; `agentruntime.callerauth.verify{outcome}` says why |
| AppControl/Cancel | `apigw` | empty (unkeyed) | as above |
| AppControl/EndThread | `apigw` | empty (unkeyed) | as above |
| ThreadGate/Send, ThreadGate/End, ThreadGate/CreateThread, ThreadGate/PutSettings | `apigw` | the target Thread object key (the input's `thread_key`) | as above |
| ThreadGate/Claim | `apigw` | the target ThreadIndex object key, the internal thread id (the input's `thread_id`) | as above |
| ThreadGate/Capabilities, ThreadGate/Settings | `apigw` only | the target Thread object key (`thread_key`) | as above |
| ThreadGate/Owner | `apigw` only | the internal thread id (`thread_id`) | as above |
| RunGate/Cancel | `apigw`, `runtime-internal` (in-flight stopper) | the run id (`run_id`); the body hash binds `tenant_key` | as above; a tenant that conflicts with the workflow's recorded owner gets 404, and the held-run lookup can touch only `<tenant>.<run>` |
| RunGate/Abandon | `runtime-internal` only (stuck-run sweep) | the run id (`run_id`) | as above |
| RunSignalsGate/QueueState | `runtime-internal` only (ops scanner) | the target RunSignals object key (`object_key`) | as above |
| ApprovalDeliveryGate/Deliver | `apigw` only | empty (unkeyed target) | as above |
| SandboxGate/DeliverResult | `bridge` only | the target SandboxSession key (the input's `session_id`) | as above. A result the session then refuses changes nothing: 409 `sandbox result stale` (no command waiting, or another one; the bridge acks it at info) or 422 `sandbox result refused` (wrong node, session, status or kind; the bridge acks it and logs a security event) |
| SandboxGate/GetAssignment | `bridge` only | the target SandboxSession key | as above |
| SandboxGate/StopCommand | `runtime-internal` only (in-flight stopper) | the target SandboxSession key | as above |
| RunSignals/TransitionInternal | Restate handlers only (the run, `Run/Abandon`, `AppControl`, the gate): ingress-private | none | 4xx from the ingress |
| Thread/Send, End, CreateThread, PutSettings; ThreadIndex/Claim | `ThreadGate` only: ingress-private | none | 4xx from the ingress |

`ThreadGate` sets no retention of its own, and neither does `Thread`: both
keep their journal and completed invocations for the Restate server defaults
(1.8.1: `default-journal-retention` and `default-idempotency-retention`, 1 day
each). The test `TestThreadGateRetentionMatchesThread` pins that the two
agree, so a gate invocation's journal (its `callerauth.verify` outcome and the
forwarded call) can be inspected for as long as the Thread invocation it
started.

The restate-ingress-guard ([restate.md](restate.md#the-ingress-guard))
forwards exactly the signed public handlers above, derived from the
registration, and no `/restate/*` route. An unsigned public handler is not
reachable through it.

Still public and unsigned: none. Every Thread, ThreadIndex, Run,
RunSignals, ApprovalDelivery and SandboxSession handler is private behind
its signed gate (16c, 16d, 16g). A continuation still acts only on a decided
approval record that matches it (K1), and `Run/Abandon` still checks
eligibility in its record CAS, as defence in depth.

**Alert on refused callers.** A refusal of a genuine caller (a key not in the
registry, a clock skew past 60 s) stops that caller's work silently from its
side: the bridge retries and finally dead-letters results. Alert on any
`agentruntime.callerauth.verify{outcome!="ok"}` and on the bridge's
`bridge: dead letter` error log. Alert as well on any
`agentruntime.sandbox.signal_refused{reason}` (error log `sandbox: refused a
signal payload`): only the session's own handlers resolve its signals, so a
refused payload is a bug or a breach.

Restate 1.8.1 tells a handler nothing trustworthy about its caller (headers
are whatever the caller sent; `invoked_by` exists only in the admin SQL
introspection, which the runtime cannot reach), so a call from inside
another handler is recognised by the handler it targets: the
ingress-private twin. Those callers do not sign: a token minted inside a
handler would be checked when the queued call runs, and a call queued
behind the object's lock (a paused invocation during a NATS outage) for more
than 60 s would expire and fail the run for good.

## Paused invocations

A paused invocation waits for an operator. It holds its virtual object's lock
(Thread, ThreadIndex, RunSignals, SandboxSession), so later calls for the same
key queue behind it; a paused shared handler or plain service blocks nothing
else.

**Alert on any paused invocation.** The restate-exporter exports
`agentruntime.restate.invocations.paused{service, handler}` through the
allow-list restate-query-proxy ([restate.md](restate.md#paused-invocation-alerting-the-query-proxy-and-the-exporter));
alert, per series, when it is above 0 for 5 minutes, when
`agentruntime.restate.exporter.up` is 0 for 5 minutes, when
`agentruntime.restate.exporter.scrape_age` is above 300, or when an expected
cluster's exporter has no series for 5 minutes (`absent_over_time`; the
rules and how to list the clusters are in restate.md). By hand, check at
least every 5 minutes:

```sh
restate invocations list --status paused
```

or, as one count per handler (the same query is `restatex.PausedInvocationsQuery`,
and the admin API takes it as `POST <admin>/query {"query": "..."}`):

```sh
restate sql "SELECT target_service_name, target_handler_name, count(*) AS paused \
  FROM sys_invocation WHERE status = 'paused' \
  GROUP BY target_service_name, target_handler_name"
```

Any row is an alert. To handle one:

1. `restate invocations describe <inv_id>` shows the last failure.
2. Fix the cause (NATS, the runtime, an app endpoint).
3. `restate invocations resume <inv_id>`.

Do not kill a paused invocation of a pause-1h handler unless you have
repaired by hand what it would have done: the table says what a kill leaves
behind.
