# Restate handlers: ingress visibility and retry policies

Every Restate handler the runtime registers (`cmd/runtime`,
`restateDefinitions`), whether the ingress may invoke it, and what Restate does
when its invocation keeps failing. The source of truth is each service's
`Definition` function next to the service (`internal/agent/registration.go`,
`internal/runsignals/registration.go`,
`internal/sandbox/session/registration.go`); the test
`cmd/runtime` `TestRestateHandlersIngressVisibility` pins the public list and
`TestRestateHandlersHaveExplicitPolicy` fails on any handler without an
explicit policy.

Restate reads both settings only at registration. After changing either,
**register the runtime again** (see [restate.md](restate.md#when-to-register-again)).

## Rules

- **Public or private.** A handler is public only when a process outside a
  Restate invocation calls it through the ingress: `cmd/apigw`, `cmd/bridge`,
  or one of the runtime's own goroutines (the stuck-run sweeper, the in-flight
  stopper, the ops scanner). The CLI calls no handler. Every other handler is
  ingress-private: the ingress refuses it with a 4xx, and only another handler
  (through a Restate context) can call it.
- **Retry policy.** No handler uses Restate's server default (500 ms doubling
  to 1 minute, 70 attempts, then a silent pause). Each one ends its retries in
  one of two ways:
  - **Kill**, only where dropping the work is safe: a read with no side
    effect, or work its caller redoes (the caller sees the failure).
  - **Pause**, where a kill part-way through would lose or corrupt state that
    nothing redoes. A paused invocation keeps its journal and resumes once the
    cause is fixed. It is never silent: see [Paused invocations](#paused-invocations).

## Policies

| Name | Retries | Then |
|---|---|---|
| pause-1h (`restatex.PauseAfterAnHour`) | 500 ms doubling to 1 min, 70 attempts (about 1 h) | pause |
| kill-read (`restatex.KillReadAfterRetries`) | 200 ms doubling to 5 s, 10 attempts (about 30 s) | kill |
| kill-cancel (`agent` `runCancelRetryPolicy`) | 200 ms doubling to 10 s, 20 attempts (about 2.5 min) | kill |
| kill-control (`agent.AppControlRetryPolicy`) | 200 ms doubling to 30 s, 30 attempts (about 11 min) | kill |
| kill-run (`agent.RunInvocationRetryPolicy`) | 1 s doubling to 5 min, 2,340 attempts (about 8 days 1 h) | kill |

## Handlers

| Service | Handler | Ingress | Why | Retry policy | Why |
|---|---|---|---|---|---|
| Run | Run | private | started only by `Thread/Send` (`WorkflowSend`) | kill-run | covers the 7-day run life plus the abandon margin; a run stuck past that is ended by `Run/Abandon` |
| Run | Abandon | public | the runtime's stuck-run sweeper calls it through the ingress | pause-1h | its record CAS is the first step; a kill after it leaves the thread slot held and `run_stopped` unsent, and the sweeper never picks a finished run again |
| Run | Cancel | public | `cmd/apigw` (CancelRun) and the runtime's in-flight stopper (also AppControl, from Restate) | kill-cancel | resolves the cancel promise and interrupts the sandbox, both idempotent; every caller sees the failure and cancels again |
| Run | DeliveryExhausted | private | sent only by `ApprovalDelivery/Deliver` | pause-1h | sent once; a kill would lose the notice |
| Thread | Send | public | `cmd/apigw` | pause-1h | a kill part-way leaves the active-run slot taken with no run |
| Thread | End | public | `cmd/apigw` | pause-1h | archives and destroys the sandbox, then frees the slot; nothing redoes a half-done end |
| Thread | CreateThread | public | `cmd/apigw` | pause-1h | writes the thread's settings |
| Thread | PutSettings | public | `cmd/apigw` | pause-1h | writes the thread's settings |
| Thread | Capabilities | public | `cmd/apigw` | kill-read | read only |
| Thread | Settings | public | `cmd/apigw` (also the run, from Restate) | kill-read | read only |
| Thread | SetIdleTimeout | private | called only by the run | pause-1h | writes the thread's settings |
| Thread | Complete | private | called only by the run and `Run/Abandon` | pause-1h | releases the active-run slot; a kill leaves the thread blocked |
| Thread | Expire | private | the thread's own delayed self-send | pause-1h | clears the thread's state; a lost expiry keeps it forever |
| Thread | StateKeys | private | no caller outside tests | kill-read | read only |
| ThreadIndex | Claim | public | `cmd/apigw` | pause-1h | binds an App thread id; a half-done claim is not redone |
| ThreadIndex | Owner | public | `cmd/apigw` | kill-read | read only |
| RunSignals | Transition | public | `cmd/apigw` and the runtime's hold and in-flight stop paths | pause-1h | moves the approval record and queues its signals in one handler; a kill between the two loses the signals |
| RunSignals | Enqueue | public | kept public by the R3 Task 16 decision; today only Restate invocations call it | pause-1h | queues signals; a lost enqueue loses them |
| RunSignals | QueueState | public | the runtime's ops scanner (`runsignals.Heads`) | kill-read | read only (presence and length) |
| RunSignals | Head | private | called only by `RunSignalDelivery/Attempt` | kill-read | read only; the attempt that reads it is itself retried |
| RunSignals | Ack | private | called only by `RunSignalDelivery/Attempt` | pause-1h | ends the head's delivery and starts the next; a kill stalls the chain |
| RunSignals | Fail | private | called only by `RunSignalDelivery/Attempt` | pause-1h | schedules the next attempt; a kill stalls the chain |
| RunSignals | Drop | private | called only by `RunSignalDelivery/Attempt` | pause-1h | drops the head and starts the next; a kill stalls the chain |
| RunSignalDelivery | Attempt | private | sent only by the RunSignals object | pause-1h | a kill leaves the head with no attempt scheduled, and no sweeper sends one |
| RunSignalAudit | Publish | private | sent only by the RunSignals object | pause-1h | an anomaly's audit record must not be dropped while the audit stream is down |
| ApprovalDelivery | Deliver | public | `cmd/apigw` sends it after the decision CAS | pause-1h | bounds its own resolve attempts; only a runtime that cannot run it retries the invocation, and a kill would leave a decided approval whose run never hears of it |
| AppControl | Cancel | public | `cmd/apigw` (app `cancel_run`) | kill-control | the gateway returns the failure to the app, which re-sends the same command; an equal seq redoes every remaining step |
| AppControl | EndThread | public | `cmd/apigw` (app `end_thread`) | kill-control | as Cancel: a re-sent command redoes both cancel passes |
| SandboxSession | GetAssignment | public | `cmd/bridge` and the runtime's in-flight stopper | kill-read | read only |
| SandboxSession | MarkExpired | public | `cmd/bridge` | pause-1h | records the backstop's expiry; a lost one leaves the session thinking the VM is alive |
| SandboxSession | Interrupt | public | the runtime's in-flight stopper (also the run, from Restate) | pause-1h | changes session state; holds the object's lock |
| SandboxSession | Ensure | private | called only by the run | pause-1h | creates or restores the VM; a kill part-way leaks a VM the session does not know |
| SandboxSession | Do | private | called only by the run | pause-1h | runs one command under the session's counter |
| SandboxSession | Archive | private | called by the run and `Thread/End` | pause-1h | saves the workspace |
| SandboxSession | SetIdleTimeout | private | called by the run | pause-1h | moves the timer generation |
| SandboxSession | Expire | private | the session's own delayed self-send | pause-1h | archives and destroys an idle VM; a lost expiry leaks it |
| SandboxSession | Destroy | private | called by `Thread/End` | pause-1h | destroys the VM; a kill part-way leaks it |

## Paused invocations

A paused invocation waits for an operator. It holds its virtual object's lock
(Thread, ThreadIndex, RunSignals, SandboxSession), so later calls for the same
key queue behind it; a paused shared handler or plain service blocks nothing
else.

**Alert on any paused invocation.** Check at least every 5 minutes:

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
