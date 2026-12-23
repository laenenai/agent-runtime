# Release notes

## Unreleased

### NATS permissions are narrowed per identity (S-5 / F2 / F7 / F10)

The development NATS identities no longer receive blanket `>`, `$JS.API.>`, or
`$JS.ACK.>` grants. Bridge, `artctl`, `gatewayctl`, the runtime and its skill
connection, `toolgw`, `apigw`, and sandbox nodes are restricted to the
operations their clients use. `artctl` can now maintain `tool_providers`, and
`gatewayctl` has the required watch flow-control grants. Runtime retains the
controls/issuers write and management denies. `apigw` is also denied
CREATE/UPDATE/PURGE on every fixed startup stream, and bridge ACKs are limited
to its own durable `bridge` consumer.

Tests create `FUTURE_X` and `KV_future` after startup and derive node control
stream coverage from the actual startup streams. Static identities are denied
all probed APIs. Nodes can no longer publish directly to the runtime inbox;
they get one response only after receiving a request, which preserves command
ACKs. Bridge and `apigw` can no longer publish arbitrary sandbox commands or
thread-key data.

**Production:** reissue per-identity JWTs using
`docs/runbooks/nats-permissions.md`; there is no generator. Apply the subject
sets and bounded node response permission with this change, and verify the
production `_INBOX.sandboxd-<id>.>` prefix.

**Remaining gap:** NATS cannot select `OBJ_ws-<tenant>`,
`KV_threadkeys-<tenant>`, or similar resources by prefix within one token.
Required runtime, `apigw`, and node wildcards consequently still cover some
future/non-workstream APIs and object purge requests. The runbook enumerates
those operations, their impact, and the account/per-session-credential/runtime-
proxy fixes. Statically named control streams are additionally denied as
belt-and-braces; this release does not claim full tenant isolation for the
remaining dynamic paths.

### The API gateway terminates TLS and bounds inbound requests (S-1/S-11)

Production `apigw` now refuses to start without `APIGW_TLS_CERT_FILE`,
`APIGW_TLS_KEY_FILE` and `APIGW_CLIENT_CA_FILE`. All three settings must be set
together in every environment. Development with none of them keeps plain HTTP.
The listener requires TLS 1.2 or newer (TLS 1.3 when available) and verifies any
presented client certificate against the configured app-client CA without
requiring a certificate for non-app documentation routes. App routes still
enforce their issuer pin, now including the leaf certificate's validity period.
See `docs/runbooks/apigw-tls.md` for rollout and certificate rotation.

This implements the unsigned draft architecture's gateway TLS decision (O-6 in
the current draft). **Owner sign-off is still required.**

The gateway now bounds header reads, whole request reads, idle connections and
header size, and rejects oversized request bodies before authentication. The
body allowance includes base64 and JSON escaping and follows
`MAX_DEV_FILE_BYTES`, so development's larger inline uploads remain supported.
The compatible decoded-message ceiling also applies after gzip decompression,
including when `WatchRun` opens its stream. `WriteTimeout` remains deliberately
unset because it would terminate long-lived `WatchRun` responses.

App-signed `SendMessage` now enforces the issuer's pinned client certificate on
both its `threads.v1` and legacy entry points, matching the other authenticated
app calls; missing, wrong and expired certificates cannot start a run.

### `artctl chat` speaks the app protocol (R3 Task 12a)

`artctl chat` was broken since `WatchRun` accepted only app watch tokens. It
now follows a run with an app watch token, answers approvals with an
app-signed approval command (after recomputing the action hash and showing
the canonical arguments in full), cancels with `cancel_run`, ends a thread
with `end_thread` and lists models through `threads.v1` `ListModels`; only
`/get` keeps a legacy run token. The dev issuer signs watch tokens, approvals
and controls (`POST /watch`, `/approval`, `/control`). The runtime now always
requires a non-empty issuer registry in the issuers KV bucket.

- `/cancel` hung on the dev stack until R3 Task 12a-nats (below).

### App cancel records in their own bucket; the runtime cannot touch controls (R3 Task 12a-nats)

The runtime's `AppControl/Cancel` wrote its cancel records
(`appcancel.<tenant key>.<thread>.<mjti>`) into the `controls` KV bucket,
which is the API gateway's: with the NATS permissions that deny the runtime
`$KV.controls.>`, every `cancel_run` retried until killed. The records now
live in a new bucket, `app_cancels` (history 10, file storage, like
`controls`), created by the runtime's `EnsureStreams`; the controls watcher
reads both buckets and is ready once both have loaded.

- **NATS permissions.** The runtime is denied every `$KV.controls.>` and
  `$KV.issuers.>` subject, whatever the key's prefix, and writes
  `$KV.app_cancels.>`. Every identity that runs the controls watcher (the
  runtime, gatewayctl, toolgw) also reads and watches `app_cancels`: give
  the production NATS credentials the same subjects as
  `deploy/dev/nats/nats.conf` (for toolgw, the `KV_app_cancels` stream
  info, consumer create, info and delete, direct-get, message-get, ack and
  flow-control subjects, and `$KV.app_cancels.>`).
- **Stream management.** The runtime is denied `$JS.API.STREAM.UPDATE`,
  `STREAM.PURGE`, `STREAM.DELETE` and `STREAM.MSG.DELETE` on `KV_controls`
  and `KV_issuers`, so it cannot wipe a kill switch or an issuer entry
  through the JetStream API. Its `EnsureStreams` now creates those two
  buckets only when they are missing and leaves an existing one as it is:
  a configuration change to either is an operator's job, with an identity
  allowed to update the stream. `artctl issuers apply` also creates the
  issuers bucket when it is missing.
- **The issuer registry is required.** The runtime loads its registry from
  the issuers bucket unconditionally (`ISSUERS_FILE` no longer gates it) and
  refuses to start when it cannot be read or holds no issuer. An app run that
  still reaches a workflow without a registry stops with reason `policy` and
  one fixed error line; nothing skips the check for an app thread.
- **Upgrade order.** (1) Grant the production credentials the new subjects
  (app_cancels for the runtime, gatewayctl and toolgw) and apply the stream
  denies. (2) Run `artctl issuers apply`, so the registry is in place before
  any runtime starts. (3) Drain in-flight runs, then deploy the runtime,
  then the gateways.
- **Old records: a drain, no migration.** Existing `appcancel.*` keys in
  `controls` are orphaned: nothing reads them any more (the watcher ignores
  them) and an operator may delete them at leisure. A cancel record matters
  in three ways, and a drain covers each: (1) a run cancelled while running
  with nothing pending ends at its next cancel check, which reads the
  record; (2) `SendMessage` refuses a message token whose mjti was
  cancelled before its run started, which matters for the token's life
  (900 s); (3) a re-signed command is ordered against the record's seq.
  So **before deploying, drain in-flight runs and accept no `cancel_run` for
  the 20 minutes before the deploy**. This rounds up the 17-minute maximum:
  a token may live 900 s, its `iat` may be 60 s ahead, and its `exp` is accepted
  for another 60 s of leeway. A held run whose cancel was applied is already
  cancelled in its run record and needs nothing.

### A default-deny guard in front of the Restate ingress (R3 Task 16h)

Restate 1.8.1's ingress cancels any invocation whose id is known: POSTing an
awakeable-shaped id for signal index 1 to `/restate/awakeables/{id}/resolve`
or `/reject` resolves that invocation's built-in cancel signal. No handler can
defend against it, so the ingress now sits behind a guard.

- **New process: `agent-runtime serve restate-ingress-guard`** (Standalone:
  never under `serve all`, never beside another component). It forwards only
  `POST /<Service>/<Handler>` (no `/send`) for the signed public gates of the
  runtime's registration (`restatereg.GuardRoutes`: today `ThreadGate`,
  `RunSignalsGate`, `SandboxGate` and `AppControl`), with no query and no
  escaped characters. Every `/restate/*` route (awakeables, signals,
  invocation, attach, output), any other path and any other method is a `403`;
  a body over 16 MiB is a `413`; a request beyond 32 in flight is a `503`;
  Restate is not contacted. Only `Content-Type`, `X-Internal-Caller`, a
  strict W3C `traceparent` and, on `SandboxGate/DeliverResult` only (declared
  in `restatereg`), `Idempotency-Key` reach Restate, never one the
  `Connection` header names; only `Content-Type` comes back. Refusals are
  counted in the new `agentruntime.restate.ingress_guard.refused{reason}` and
  logged at most once per reason per 10 s. Settings: `RESTATE_INGRESS_GUARD_ADDR`
  (default `127.0.0.1:19072`; loopback or a private address, never all
  interfaces), `RESTATE_INGRESS_GUARD_UPSTREAM` (the Restate ingress),
  `RESTATE_INGRESS_GUARD_TLS_CERT_FILE` + `_KEY_FILE` (required on a private
  address). It refuses any Restate admin setting.
- **Clients verify an https guard.** `cmd/apigw`, `cmd/bridge` and
  `cmd/runtime` take `RESTATE_INGRESS_CA_FILE` (the bridge also
  `--restate-ingress-ca`); with it the ingress URL must be `https` and only
  that CA is trusted. An `https` ingress without it refuses the start. Plain
  `http` without it works as before.
- **The bridge's `--restate-ingress` is required** (default
  `RESTATE_INGRESS`). It used to default to Restate's own
  `127.0.0.1:8080`, so an unset flag bypassed the guard; now an unset one
  refuses the start. **Upgrade: set it** (or `RESTATE_INGRESS`) to the guard.
- **Who goes through the guard now: the bridge.** In dev, `mise run dev`
  starts the guard and points the bridge at it. **apigw and the runtime still
  reach the ingress directly**: apigw calls unsigned public handlers
  (`ApprovalDelivery/Deliver`, `Run/Cancel`, `Thread/Settings`,
  `Thread/Capabilities`, `ThreadIndex/Owner`) until R3 Task 16g signs them,
  and the runtime resolves approval awakeables through
  `/restate/awakeables/{id}/resolve` (`ApprovalDelivery/Deliver`, the
  in-flight stopper) and calls `Run/Cancel`, `Run/Abandon` and
  `RunSignals/QueueState` unsigned. Until both move, the network policy must
  still let apigw and the runtime reach the ingress, so the index-1 cancel
  stays reachable from those two workloads.
- **Deploy:** run one guard per Restate cluster (a sidecar on loopback beside
  Restate, or its own workload on a private address with TLS); bind Restate's
  ingress to loopback or a private address (`RESTATE_INGRESS__BIND_ADDRESS`,
  verified on 1.8.1) and let network policy admit only the guard (and, until
  the above moves, apigw and the runtime). Point the bridge at the guard
  (`--restate-ingress https://<guard>` and the CA). Nothing needs a
  re-register and no journal changes. Order (Kin): this release with the
  bridge behind the guard, then 16g (signed gates), then 16f (the awakeable
  resolves move inside Restate), then apigw and the runtime switch to the
  guard.
- **Ingress errors no longer carry Restate's body.** `restatex.HTTPError`'s
  `Error()` (and every fmt verb, slog and JSON) names the status only; the raw
  body is behind `Debug()`. A transport failure no longer names the URL or the
  path (an awakeable id embeds an invocation id). Log lines that printed an
  ingress error now show `restatex: ingress returned <status>`.
- **No run id or at_ thread key above DEBUG.** The log handler
  (`telemetry.NewLogHandler`, every process's stdout and OTLP logs) keeps
  `run`, `at`, `agentruntime.run_id` and `agentruntime.thread` on DEBUG lines
  only, whether on the record, bound with `With`, or in a group; INFO and
  above correlate through `trace_id` and `correlation_id` (the run span still
  carries the run id and thread). The run's own lines (`run started`, `run
  finished`, `run step ...`) are written once, at INFO, without the ids;
  only when DEBUG is enabled does a DEBUG line with just the ids follow. Approval, session and tenant ids were already off the log
  allow-list. A legacy (non-App) run's `correlation_id` is its run id, so
  it too appears on DEBUG lines only (`telemetry.WithRunIDCorrelation`); an
  App run's `correlation_id` (its mjti) stays on every line. A dashboard or
  alert that filtered INFO logs on `run`, `at` or a legacy run's
  `correlation_id` must use the trace instead.
- **Guardrail: no `/restate/` routes outside the guard.** `cmd/runtime`
  `TestNoRestateRoutesOutsideGuard` scans the Go source: only the ingress
  client's `ResolveAwakeable` and `WorkflowOutput` spell a `/restate/` path,
  and only three listed call sites (the approval-awakeable resolves in
  `ApprovalDelivery/Deliver`, the in-flight stopper and the operator approval
  stop) may call them. The list is temporary: R3 Task 16f removes the three
  and empties it.
- **No Restate id in log text above DEBUG.** The Restate SDK's wasm core
  writes free text with its span fields (the invocation id) into the
  message. Every log handler now redacts `inv_...` and `sign_1...` ids in the
  message and string attributes of lines above DEBUG
  (`telemetry.RedactRestateIDs`).
- **No invocation id above DEBUG in test logs either.** `internal/testenv`'s
  Restate endpoint logs through the same filter as the runtime
  (`restatex.InvocationIDAtDebug`).
### Every public Restate handler requires a signed caller (R3 Task 16g)

Public means signed, with no exceptions, reads included. Until now
`Run/Cancel`, `Run/Abandon`, `ApprovalDelivery/Deliver`,
`Thread/Capabilities`, `Thread/Settings`, `ThreadIndex/Owner` and
`RunSignals/QueueState` answered the ingress without a caller token: anyone
on the private network could cancel any run, read a thread's settings and
capability endpoints, or squat the approval delivery's predictable
idempotency key (Restate caches a refusal under it for a day, so the genuine
delivery would attach to it).

- **Upgrade: provision the registry entries before deploying.** The caller
  registry's `apigw` entry must also list `ThreadGate/Capabilities`,
  `ThreadGate/Settings`, `ThreadGate/Owner`, `RunGate/Cancel` and
  `ApprovalDeliveryGate/Deliver`; `runtime-internal` must also list
  `RunGate/Cancel`, `RunGate/Abandon` and `RunSignalsGate/QueueState`. Under
  `RUNTIME_ENV=production` the runtime refuses to start without them, and
  with any other caller listed for `RunGate/Abandon` or
  `RunSignalsGate/QueueState` (runtime-internal only), or for
  `ApprovalDeliveryGate/Deliver` or the three `ThreadGate` reads (apigw
  only). `scripts/dev-certs.sh` writes them for development; the test
  `TestDevCertsRegistryMatchesRequiredCallers` keeps it equal to
  `requiredCallers`.
- **New public, signed, unkeyed gates; the handlers behind them are
  ingress-private.** **Re-register after upgrade.**
  - `RunGate/Cancel({tenant_key, run_id})` (apigw `CancelRun`, the in-flight
    stopper). The token's key claim is the run id; the tenant key is bound
    by the token's body hash, so a token for (tenant A, run) is refused over
    a body naming (tenant B, run). The gate validates both with
    `natsx.ValidID` and forwards the tenant key to `Run/Cancel`, which now
    takes `{tenant_key}`: it refuses an empty one (400), and a run that
    recorded its own tenant (an App-thread run) refuses another tenant's
    with 404 before anything changes. R3 Task 16i looks the run up under
    `<tenant>.<run>` only. AppControl passes its tenant key too.
  - `RunGate/Abandon({run_id})` (runtime-internal only, the stuck-run
    sweep, with the same `abandon:<run>:<hour>:<MAC>` idempotency key, now
    on the gate). `Run/Abandon` keeps its eligibility check inside its
    record CAS.
  - `ThreadGate/Capabilities({thread_key})`, `ThreadGate/Settings({thread_key})`,
    `ThreadGate/Owner({thread_id})` (apigw only); kill after about 30 s.
    `Thread/Capabilities` and `ThreadIndex/Owner` now pause instead of kill
    (the gate waits on them), like `Thread/Settings`.
  - `RunSignalsGate/QueueState({object_key})` (runtime-internal only, the ops
    scanner); kills after about 30 s. `RunSignals/QueueState` now pauses.
  - `ApprovalDeliveryGate/Deliver({approval_key})` (apigw only). The gateway
    now **calls** it (waiting at most 10 s), with **no idempotency key**; the
    gate verifies the caller and sends `ApprovalDelivery/Deliver` one-way
    from inside Restate. A repeated delivery is harmless (an already
    resolved awakeable counts as success; the run acts only on the record).
    A runtime that does not answer within 10 s gives the app `unavailable`,
    and the app's re-signed decision takes the re-delivery path (E-3).
- **MCP `Idempotency-Key` is an HMAC.** The key the runtime sends to tool
  servers (and toolgw forwards) was `<run>/<step>`; it is now `mcp:` +
  base64url of the first 16 bytes of HMAC-SHA256 over the length-prefixed
  run and step ids, under the HKDF subkey (info
  `agent-runtime/mcp-idempotency/v1`) of the runtime's tenancy-tag secret.
  It is the same on every replica and replay, and nobody without the secret
  can derive it. A tool server that deduplicated on the old format sees a
  new key for a step retried across the upgrade. Rotating the tenancy-tag
  secret changes the key for a step retried after the rotation. If the key
  cannot be derived, the step now fails retryably instead of journaling a
  terminal tool failure.
- **Orphaned backstop archives are swept.** The ops-lease holder deletes,
  every hour and at most 500 per pass, every
  `threads/<t>/backstop/<claim>.tar.gz` older than the sandbox maximum
  lifetime plus one day (32 h by default) from the tenant workspace
  buckets. A thread idle for a day has lost its coordination state and,
  with the default `WORKSPACE_TTL`, its workspace; with a longer
  `WORKSPACE_TTL`, a thread resumed after that age restores from its
  workspace archive instead of a newer backstop.
- **Guardrails.** `TestNoUnsignedPublicHandlers` fails unless every public
  handler opens with `callerauth.Require` for its own audience (and its
  target key unless the target is unkeyed) and is in `requiredCallers` and
  `permittedCallers`; its allow-list of unsigned public handlers is empty.
  `TestPublicIdempotencyKeysUnguessable` fails on any idempotency key sent
  that is not from a registered builder (an HMAC or a hash over
  secret-bearing content).
- **Deploy order: drain, runtime, register, then gateway.** Drain in-flight
  `Run` and `Run/Cancel` invocations before deploying (`restate invocations
  list`). `Run` now writes its abandon/owner state before the sandbox id and
  the first run record. `Run/Cancel` takes a `{tenant_key}` input and reads
  state before the promise. Their journals are incompatible across this
  upgrade. Alternatively, register the new code as a new deployment endpoint
  and let the old one finish those invocations. No other existing handler's
  journal changes. Stop the old gateway (or let its calls finish), deploy and
  register the runtime, then start the new gateway: once registered, the
  ingress refuses the old gateway's direct calls to the now-private handlers
  with a 4xx (`CancelRun`, approvals and thread reads answer `unavailable`
  in that window). **Drain in-flight MCP steps before deploying**: a call
  retried across the upgrade uses the new key format, so a tool server that
  already performed the old-key call may perform it again.
- **Rollback: the gateway first, then the runtime**, re-registering the old
  runtime so the handlers become public again.

**Journal changes:** `Run/Cancel` takes `{tenant_key}` and reads the run's
abandon state first; AppControl's cancel call carries the input. The new
gates journal `callerauth.verify` and then their forward. The MCP
idempotency key is computed inside the tool step (no journal entry).
### CancelRun stops a held run (R3 Task 16i)

The tenant's `CancelRun` RPC only resolved the run's cancel promise. A run
that is **held** (its approval timed out into a hold and its `Run`
invocation has ended, awaiting a continuation) has no live invocation to
see that promise, so pressing stop on a run waiting for approval did
nothing: the run stayed held and a later continuation could still run the
held action. Only the app's `cancel_run` ended a held run.

- **`Run/Cancel` now ends a held run** the way the app's `cancel_run` does,
  through the same code (`heldCanceller`, now shared by `AppControl/Cancel`,
  `AppControl/EndThread` and `Run/Cancel`): the held approval moves
  held -> cancelled through `RunSignals/TransitionInternal`, which emits
  `approval_resolved{cancelled}` then `run_stopped{reason}`; the run record
  moves held -> cancelled with the same `stop_reason`; the sealed held state
  is discarded. A continuation after that is refused `continuation_expired`
  and runs nothing. When another canceller's Transition won first, its
  reason is the one recorded and sent, as before.
- **The reason is the one the run itself would take.** `Run/Cancel` decides
  it with the run's own rule (`decideCancelReason`, shared with the run's
  `cancelStopReason`): `thread_ended` if the app ended the thread,
  `stopped_by_app` if the app's `cancel_run` names the run's mjti, `policy`
  if an operator's runs kill switch covers the tenant, otherwise
  `stopped_by_operator` (outcome `cancelled`, contract §17, Change P-5);
  `controls_unavailable` if those records stay unreadable. A model kill
  switch is not consulted for a held run (its record does not name the
  model). This removes the earlier known limit where a concurrent stop's
  reason could be replaced by `stopped_by_operator`.
- **Idempotent; the loser is told.** A second `CancelRun` answers OK and
  changes nothing. Exactly one of a cancel and a continuation wins the held
  approval; if the cancel wins the held action never runs. If the
  continuation (or the hold's expiry) decided the approval first, the cancel
  changes nothing and `CancelRun` answers **FailedPrecondition** "the run is
  no longer held" (Run/Cancel's terminal 409 `run_not_held`).
  `AppControl/EndThread`, which also calls `Run/Cancel`, treats that answer
  as done. A run record that cannot be acted on answers **Internal** "its run
  record is invalid" (a terminal 422), no longer `Unavailable` "run ingress
  returned 409". Running, pending and finished runs keep their behaviour
  (the cancel promise, then the sandbox interrupt).
- **Reach is unchanged.** The held branch lives in `Run/Cancel` itself, so
  it is reachable exactly by what already reaches `Run/Cancel` (the
  gateway's `CancelRun`, the in-flight stopper, `AppControl/EndThread`),
  for the run named by its key. No new handler, caller-registry entry or
  gateway call.
- **The signed tenant scopes the record lookup.** A hold outlives the `Run`
  invocation by up to seven days, longer than Restate keeps a finished
  workflow's state, so `Run/Cancel` reads the record with `Records.Get` under
  `<tenant>.<run>`, using the tenant key from its signed `RunCancelInput`.
  A run id by itself never selects another tenant's held run.
- **`Run/Cancel` now pauses instead of being killed.** It does durable work
  for a held run, so its retry policy is pause-1h (as `Run/Abandon`), no
  longer kill after about 2.5 minutes. A paused `Run/Cancel` waits for an
  operator ([Paused invocations](../runbooks/restate-handlers.md)).
  `RunGate/Cancel` keeps the 2.5-minute kill policy: its caller sees the
  failure and cancels again.
- **The hold sweeper finishes an interrupted cancel.** If a canceller
  (`Run/Cancel`, or `AppControl` out of retries) stopped between the held
  approval's Transition and the run-record CAS, the approval is cancelled
  but the record stayed held. The sweeper's pass at `held_until`
  (`ExpireHeldPastUntil`, and the capability-off sweep) now moves such a
  record held -> cancelled with the approval's stored reason and discards
  the held state. `run_stopped` went out in that Transition already and is
  not sent again.

**Journal changes:** `Run/Cancel` reads the abandon/owner state and sandbox id,
then journals a keyed-record validation before resolving the promise. A record
whose tenant differs from the signed tenant is always a 404 there; a missing
record is a 404 only when neither state identifies a live run. Validation is
the cancel's linearization point, so a 404 cannot leave a cancel behind. After
the promise it journals the held-run record lookup (a subsequent record change
cannot turn the accepted cancel into a refusal) and, for a held run, the
stop-reason step, then the calls and steps of the held
cancel (`RunSignals/TransitionInternal`, the record CAS, the
held-state discard, and `RunSignals/Enqueue` when the run has no pending
approval). The `Run` handler's stop-reason step is unchanged (same step,
same retry options; the code moved into `decideCancelReason`), and the
`AppControl` handlers are unchanged. A `Run/Cancel` invocation in flight
across the deploy hits a journal mismatch on replay. **Drain in-flight
`Run/Cancel` invocations before deploying**: stop the gateway and the
runtime's in-flight stopper and let them finish (with the old kill policy
they end within about two and a half minutes), or register the new code as
a new deployment endpoint and let the old one finish its invocations.
### Thread writes require a signed caller (R3 Task 16d)

`Thread/Send` trusted the tenant key, roles, LiteLLM key reference, skills
and output grant it was given, so anyone who reached the Restate ingress
could start a run as any tenant. `Thread/End`, `Thread/CreateThread`,
`Thread/PutSettings` and `ThreadIndex/Claim` likewise trusted the thread,
tenant, owner, settings and capability snapshot in their input.

- **Upgrade: provision the registry entries before deploying.** The caller
  registry's `apigw` entry must also list `ThreadGate/Send`, `ThreadGate/End`,
  `ThreadGate/CreateThread`, `ThreadGate/PutSettings` and `ThreadGate/Claim`.
  Under `RUNTIME_ENV=production` the runtime refuses to start without them.
  `scripts/dev-certs.sh` writes them for development.
- **New public, unkeyed `ThreadGate` service.** Each handler verifies an
  `apigw` caller token (aud `ThreadGate/<Handler>`, `key` the target Thread
  object key, or the internal thread id for `Claim`) at admission, then
  forwards to the handler of the same name on `Thread` (or `ThreadIndex`
  for `Claim`). Its input names the target explicitly:
  `{"thread_key", "send"}`, `{"thread_key"}`, `{"thread_key", "create"}`,
  `{"thread_key", "settings"}`, `{"thread_id", "owner"}`. A refusal is the
  opaque 403 `caller refused`. `runtime-internal` and `bridge` are not
  listed: nothing outside Restate but the gateway calls these handlers.
- **`Thread/Send`, `End`, `CreateThread`, `PutSettings` and
  `ThreadIndex/Claim` are ingress-private.** The gateway calls them only
  through the gate. A script that called them through the ingress must call
  the gate with an `apigw` caller token. `Thread/Settings`,
  `Thread/Capabilities` and `ThreadIndex/Owner` (reads) are likewise
  ingress-private behind the signed `ThreadGate` read handlers: every public
  handler is signed. **Re-register after upgrade.**
- **Deploy order: drain, runtime, register, then gateway.** No existing
  handler's journal changes: the Thread and ThreadIndex handlers keep their
  code, so an invocation already admitted to them before the deploy
  replays unchanged. The new `ThreadGate` handlers journal a
  `callerauth.verify` step and then the call to the Thread or ThreadIndex
  handler. Drain in-flight public `Thread/Send`, `Thread/End`,
  `Thread/CreateThread`, `Thread/PutSettings` and `ThreadIndex/Claim` calls
  (stop the old gateway, or let its calls finish), deploy and register the
  runtime, then start the new gateway: once registered, the ingress refuses
  the old gateway's direct calls with a 4xx.
- **Rollback: the gateway first, then the runtime.** The old gateway calls
  `Thread/*` and `ThreadIndex/Claim` directly, which the new runtime refuses;
  the new gateway calls `ThreadGate`, which the old runtime does not have.
  Stop the new gateway, roll the runtime back and re-register it (the
  handlers become public again), then start the old gateway. During the
  window the new gateway answers a missing `ThreadGate` (404 from the
  ingress on `CreateThread` or `UpdateThreadSettings`) with `unavailable`,
  which the app retries, never `invalid_argument`. (A 404 from
  `ThreadIndex/Owner`, an unknown thread id, stays `invalid_argument`.)
- **Registry: only permitted pairs.** The runtime now refuses to start, in
  production and in development, with a caller registry that lists any
  (role, handler) pair outside the role's permitted set: `apigw` may be
  listed for 13 handlers (`RunSignalsGate/Transition`, both `AppControl`
  handlers, all eight `ThreadGate` handlers, `RunGate/Cancel` and
  `ApprovalDeliveryGate/Deliver`); `runtime-internal` for five
  (`RunSignalsGate/Transition` and `QueueState`, `SandboxGate/StopCommand`,
  and `RunGate/Cancel` and `Abandon`); `bridge` for two
  (`SandboxGate/DeliverResult` and `GetAssignment`).
  An unknown handler is refused the same way. Remove any extra entries
  before upgrading.
- **Ingress request-size limit.** Set the Restate ingress's
  `[ingress] request-size-limit` to 16 MiB in production and verify it with
  `restate-server --dump-config`: the repository has no production Restate
  config, so this is an item on the production deploy checklist in
  `docs/runbooks/restate.md`. The dev compose sets it.
- **`Thread/Send` requires the tenant key.** A turn whose `tenant_key` is
  empty is now refused (400), as one naming another tenant already was.

### Restate: alerting on paused invocations (R3 Task 16e)

A pause-1h handler that runs out of retries pauses and waits for an operator;
until now only a runbook query showed it.

- **Two new processes, both `agent-runtime serve` components, each run on
  its own** (never under `serve all`, never beside another component):
  - `agent-runtime serve restate-query-proxy`: the only one of our
    processes that reaches the Restate admin API. It forwards only
    `POST /query {"query_id": "paused_invocations"}`, as SQL fixed in code,
    from a client presenting the shared bearer token, on its own bound
    `Host`, as `application/json`; anything else is a 403, a fixed log line
    and `agentruntime.restate.query_proxy.refused{reason}`. Concurrent
    requests share one admin call, a good answer is reused for 30 s, and at
    most one admin call is in flight. Settings: `RESTATE_ADMIN_URL` (no
    userinfo), optional `RESTATE_ADMIN_TOKEN_FILE`,
    **required `RESTATE_QUERY_PROXY_TOKEN_FILE`**, `RESTATE_QUERY_PROXY_ADDR`
    (default `127.0.0.1:19071`; loopback or a private address and a port
    1-65535 only; `0.0.0.0` and `::` are refused). **On a private address
    it requires TLS** (`RESTATE_QUERY_PROXY_TLS_CERT_FILE` and
    `RESTATE_QUERY_PROXY_TLS_KEY_FILE`, TLS 1.2 at least) and refuses to
    start without it; plain HTTP is for loopback only.
  - `agent-runtime serve restate-exporter`: knows only
    `RESTATE_QUERY_PROXY_URL` and the same `RESTATE_QUERY_PROXY_TOKEN_FILE`
    (plus `RESTATE_QUERY_PROXY_CA_FILE` for an `https` URL, which it must
    be unless the proxy is on loopback);
    polls every `RESTATE_EXPORTER_INTERVAL` (default 60 s) and exports
    `agentruntime.restate.invocations.paused{service, handler}` (labels
    bounded to the registered handlers, anything else `other`),
    `agentruntime.restate.exporter.up`,
    `agentruntime.restate.exporter.scrape_age` and
    `agentruntime.restate.exporter.scrape_failures{reason=request|status|forbidden|decode}`.
    It refuses any admin setting.
  - Both refuse an empty token file. Both read their token files once:
    **rotating a token needs a restart.** Neither HTTP client uses
    `HTTP_PROXY`/`HTTPS_PROXY`.
- **Upgrade: the runtime refuses to start with an admin setting in its
  environment:** any `RESTATE_ADMIN*` variable, or the restate CLI's
  `RESTATE_AUTH_TOKEN`, `RESTATE_HOST`, `RESTATE_HOST_SCHEME`,
  `RESTATE_ENVIRONMENT`, `RESTATE_CLI_CONFIG` or `RESTATE_CLI_CONFIG_HOME`.
  Remove such a variable from the runtime's deployment. This keeps the
  credentials out of the runtime; network policy is what keeps it off the
  admin API.
- **Deploy:** one proxy and one exporter per Restate cluster, as separate
  workloads; generate one client token per cluster and mount it into both;
  give each exporter its cluster's `DEPLOYMENT_ID`; allow only the proxy
  (besides the deploy pipeline and operators) to reach the admin API.
  `docs/runbooks/restate.md` has the network note and settings.
- **Alert rules, per series** (none are in the repository; add them to the
  monitoring system, and never aggregate across exporters):
  `agentruntime_restate_invocations_paused > 0` for 5 minutes;
  `agentruntime_restate_exporter_up == 0` for 5 minutes;
  `agentruntime_restate_exporter_scrape_age > 300`; and one
  `absent_over_time(agentruntime_restate_exporter_up{<deployment id label>="<cluster>"}[5m])`
  per expected cluster, the clusters being the Restate clusters in the
  deploy inventory (runbook: how to list them).
- Dashboard `deploy/observe/dashboards/restate.json` (`mise run
  observe:dashboards:load`). Dev: `mise run dev` generates the token
  (`build/dev/secrets/restate-query-proxy.token`) and starts both; the proxy
  is on `127.0.0.1:19071` (`AR_RESTATE_QUERY_PROXY_PORT`). In dev the
  runtime can still reach the admin port 19070 directly.
### Sandbox results can't be forged; no awakeable id leaves Restate (R3 Task 16c)

Until now the public `SandboxSession/GetAssignment` answered the awakeable a
sandbox command waits on and its cancel awakeable, each node received the
awakeable id and echoed it, and the bridge and the in-flight stopper resolved
them through the ingress. Anyone at the ingress could read an id and complete
or cancel a command with any result.

- **Node protocol version 1; upgrade runtime, bridge and every sandboxd in
  lockstep.** Every `CreateMsg`, `Command` and `Result` now carries `"v": 1`
  (`proto.ProtocolVersion`); sandboxd refuses a create or command of any other
  version, and the bridge terminates a result of any other version. The
  `awakeable_id` fields are replaced by `command_id`: an opaque random id
  (128 bits, hex) the session stores and the node echoes. sandboxd refuses a
  command without a valid `command_id` before running anything. A backstop
  expiry now names the claim that created the sandbox (`command_id` of the
  claim), and the session refuses a late expiry of an earlier sandbox.
- **Drain before upgrading.** Stop new runs and wait until no `Run/Run`
  invocation and no `SandboxSession` invocation (`Ensure`, `Do`, `Archive`,
  `Destroy`, `Expire`, `Interrupt`) is running (`restate invocations list`).
  Their journals change (below): the run's `CurrentImage` read and `Run/Cancel`
  call other handlers, and the session's waits use other journal entries, so
  an invocation that resumes on the new code fails its replay. A stuck one
  must be cancelled and its run retried.
- **The bridge signs.** `cmd/bridge` now needs the `bridge` caller key
  (`CALLER_SIGNING_KEY_FILE` + `CALLER_SIGNING_KID`, or
  `CALLER_SIGNING_KEY_BAO`; under `RUNTIME_ENV=production` it refuses to start
  without one). The runtime's production registry must list `bridge` for
  `SandboxGate/DeliverResult` and `SandboxGate/GetAssignment` and
  `runtime-internal` for `SandboxGate/StopCommand`, and may list no other
  caller for those three (production refuses to start otherwise).
  `scripts/dev-certs.sh` writes this into
  `build/dev/certs/caller-registry.json`, which it rewrites on every
  `mise run dev`, and `scripts/dev.sh` gives the bridge its dev key.
- **New public, signed, unkeyed `SandboxGate`; every `SandboxSession` handler
  is ingress-private.** **Re-register after upgrade.**
  - `DeliverResult({session_id, node_id, result})` (caller `bridge`, token key
    = session id) forwards an expiry to `SandboxSession/MarkExpired` and any
    other result to `SandboxSession/DeliverResult`, which re-reads the
    assignment, verifies node, session, status and command id inside Restate
    and only then wakes the waiting handler. A stale result (no command
    waiting, or another one: late after a timeout, a redelivery after a
    success, a late expiry) answers 409 and the bridge acks it at info
    (`reason=stale`); a result that does not fit the session answers 422 and
    the bridge acks it and logs a security event. The bridge calls it with the
    idempotency key `result:` + hex SHA-256 over the length-prefixed kid,
    stream sequence and raw result bytes. The raw result carries the secret
    command id, so an outsider cannot pre-send an unsigned call under a future
    key and have Restate cache its 403 for the genuine result (a guessable
    `result:<kid>:<seq>` would allow exactly that). It retries other failures
    with a backoff (1 s doubling to 1 min) and dead-letters a result after 50
    deliveries (an error log `bridge: dead letter`; the consumer's
    `MaxDeliver` is 50).
  - `GetAssignment({session_id})` (caller `bridge`) answers only node, status
    and tenant key, for the bridge's frame relay; it kills after about 30 s.
  - `StopCommand({session_id})` (caller `runtime-internal`) forwards to the
    private `SandboxSession/StopCommand`, which cancels the running command
    and queues an `Interrupt` for that command in one step; the in-flight
    stopper uses it. `Interrupt` now takes the command id and does nothing
    once a later command started.
  - The run's `Run/Cancel` calls the new private `SandboxSession/CancelCommand`;
    `CurrentImage` reads the new private `ImageView`. No handler answers an
    awakeable id, command id, signal name or invocation id.
- **The waiting handler listens on named signals, not awakeables.** Ensure,
  Do and the archive, destroy and interrupt waits wait on
  `sandbox.result.<command id>` and `sandbox.cancel.<command id>` of their own
  invocation. Only `DeliverResult` and `CancelCommand` resolve them, from inside
  Restate; no ingress path reaches a named signal (pinned by
  `TestNamedSignalNotResolvableFromIngress` against Restate 1.8.1). Payloads
  are bytes decoded by hand, so a malformed payload is refused instead of
  panicking in the SDK and wedging the session.
- **A cancelled Ensure or Do leaves a clean session.** If Restate cancels one
  while it waits, or around its publish, Do forgets the command and interrupts
  the node job; Ensure keeps waiting (up to the claim timeout) for the claim it
  asked for and destroys that sandbox, so no VM is orphaned. Both then return
  the cancellation.
- **Backstop archives are fenced by the claim.** sandboxd's backstop now
  writes the workspace archive to `threads/<thread>/backstop/<claim>.tar.gz`
  and names it in the expiry, never over `threads/<thread>/workspace.tar.gz`,
  so an orphaned sandbox of an earlier claim cannot overwrite a newer
  workspace. The session records the key only from an expiry of its current
  claim, and the next Ensure restores it before the workspace archive. Older
  backstop objects stay in the bucket.
- **Refused signal payloads are alerted on.** A result or cancel signal
  payload a waiting handler refuses is logged at error and counted in the new
  `agentruntime.sandbox.signal_refused{reason=undecodable|rejected}`.
- **Not fixed here.** `Run/Cancel` is still public and unsigned: anyone at the
  ingress can cancel a run (and so its sandbox command). Signing it is a
  separate R3 task (16g, done above). Separately, Restate 1.8.1's ingress cancels any
  invocation whose id is known, through the awakeable endpoint at signal
  index 1 (pinned by `TestKnownPlatformBehaviourAwakeableIndex1Cancels`); the
  edge mitigation is its own task. The runtime no longer logs invocation ids
  above debug.

**Journal changes:** SandboxSession Ensure, Do and every archive, destroy and
interrupt wait journal a `sandbox.command` Run step (the command id) and
named-signal entries instead of awakeables; a cancelled Do adds an interrupt
send; `MarkExpired` takes `{node_id, result}` and `Interrupt` takes
`{command_id}`. `Run/Cancel` calls `SandboxSession/CancelCommand` where it
read `GetAssignment` and resolved an awakeable, and `CurrentImage` calls
`SandboxSession/ImageView` where it called `GetAssignment`.

### Promise-only cancels stop the run at every step boundary, during approval waits and at the finish

A cancel that only resolves the run's cancel promise (the `CancelRun` RPC, an
operator's runs switch through `StopInFlight`, a direct `Run/Cancel`) was
checked only at the start of a model or tool step and after an approval wait
woke. A run that had already read an approved decision went on to run the
tool even when the cancel had been accepted before the action started
(§10a.4), and a cancel accepted while the last model call streamed still
finished the run. An app's `cancel_run` was not affected before the action:
it writes the cancel record that the run reads. It was not an approval bypass
either: the tool ran only on a decided `approve` record with a matching action
hash.

- **`checkCancelled` also reads the cancel promise**, on every thread, after
  its app-record step: an abandoned run still ends abandoned (no record
  write, event or `run_stopped` of its own), and a cancel wins over an
  unreadable control store (the run ends cancelled, not
  `controls_unavailable`). Every point that checks for a cancel before an
  effect now sees a promise-only cancel: run start, each model step (now
  checked before the kill switches, so a cancelled run with a runs switch set
  ends cancelled with reason `policy`), each tool dispatch (at entry and again
  after an approval decision, a held action's continuation included), the
  hold path and the continuation's re-check.
- **The finish boundary is checked.** When the loop ends normally (anything
  but a hold), the run checks for a cancel before it archives, delivers
  exports or records its finish; a cancel accepted during the final model
  call ends the run cancelled, with no finished record, no export and no
  `RUN_FINISHED`.
- **The approval wait also waits on the cancel promise** (app threads and
  non-app threads), beside the awakeable, the poll timer and the
  delivery-exhausted promise. A cancel during a long approval wait ends the
  run at once instead of at the next poll tick (up to 15 minutes) or at the
  wait's deadline. The approval is resolved cancelled
  (`approval.resolved{cancelled}`, `approval_resolved{cancelled}`) and the run
  record's stop reason is the one `run_stopped` carries, as before. A run
  that is also abandoned publishes nothing: the wait's cancel branch reads the
  abandoned mark first.
- **What a cancel cannot stop.** A cancel is seen at the next check. An
  action that has already started when the cancel lands (a tool call, an MCP
  request, an export upload) completes; the run then stops at its next
  boundary. A sandbox command is the one in-flight call a cancel interrupts
  (through the sandbox's cancel awakeable), and that is a race: a command
  that finishes before the interrupt arrives has taken effect.
- **Stop reasons are unchanged:** the tenant's `CancelRun` and an operator's
  cancel of one run end `stopped_by_operator` (outcome `cancelled`; contract
  Change P-5 now says so for `CancelRun`), an operator's kill switch ends
  `policy` (P-2).

**Journal changes (run workflow):**

1. The run keeps one handle on its `cancel` promise, made on its first cancel
   check: one get-promise command per run. Before, every `stopIfCancelled`
   made a new handle, journaling a get-promise and a peek-promise command each
   time.
2. `stopIfCancelled` is gone from the entry of the model step and the tool
   step (each removed a get-promise and a peek-promise command); it remains
   after a tool returns and after each wake of an approval wait (a
   peek-promise command each).
3. Every `checkCancelled` journals one peek-promise command, after its
   app-record step on an app thread (the only command on another thread).
   `checkRunStart` and `checkModelStep` now make their `checkCancelled`
   first, before the operator-switch steps, so a cancel plus a kill switch
   ends cancelled at every boundary.
4. The finish boundary journals a `checkCancelled` (app-record step and
   peek-promise) after the loop returns, before archiving.
5. Both approval waits include the `cancel` promise in every `WaitFirst` (no
   command beyond the handle's get-promise); their cancel branch journals the
   abandoned-mark step before it publishes `approval.resolved{cancelled}`.

Runs in flight across this deploy will hit a Restate journal mismatch on
replay. **Before deploying, drain all in-flight `Run` invocations** (decide,
cancel or let time out any run waiting on an approval). Alternatively,
register the new code as a new deployment endpoint and keep the old one
serving until the runs started on it have finished; Restate pins each
invocation to the deployment it started on.

### Approvals act on the record; signed internal callers (R3 Task 16b)

The private network is not a security boundary, and awakeable, workflow and
invocation ids leak (the approval id *is* the run's first awakeable id, and
apps see it). Until now anyone who reached the Restate ingress could resolve
an approval's awakeable with any payload, call `RunSignals/Transition` to
move an approval and supply a signal binding, call `AppControl/Cancel` or
`EndThread`, or send `Thread/Send` a continuation that ran a held action
whose approval was never decided.

- **Upgrade: provision the caller keys before deploying.** Each caller role
  has its own Ed25519 key, separate from the tool signing key:
  `apigw` (held by `cmd/apigw`), `runtime-internal` (held by `cmd/runtime`
  for its own goroutines) and `bridge` (held by `cmd/bridge` since Task 16c,
  above). Give `cmd/apigw` and `cmd/runtime` their key
  (`CALLER_SIGNING_KEY_FILE` + `CALLER_SIGNING_KID`, or
  `CALLER_SIGNING_KEY_BAO`) and `cmd/runtime` the caller registry
  (`CALLER_REGISTRY_FILE` or `CALLER_REGISTRY_BAO`). Under
  `RUNTIME_ENV=production` the runtime refuses to start without its own key
  or a registry that lists `runtime-internal` for
  `RunSignalsGate/Transition` and `apigw` for `RunSignalsGate/Transition`,
  `AppControl/Cancel` and `AppControl/EndThread`; the gateway refuses to start
  without its key. `scripts/dev.sh` generates dev keys and the registry
  (`build/dev/certs/caller-*.pem`, `caller-registry.json`). Format,
  provisioning and rotation: `docs/runbooks/caller-keys.md`.
- **Public means signed.** `RunSignalsGate/Transition`, `AppControl/Cancel`
  and `AppControl/EndThread` require an `X-Internal-Caller` JWS (typ
  `internal-caller+jwt`, EdDSA, aud `Service/Handler`, a `key` claim, a body
  hash, at most 60 s of life, a 128-bit `jti` claimed once in the new NATS KV
  bucket `caller_jti`) from a caller the registry lists for that handler.
  The `key` claim names the Restate key the call targets (empty for the
  unkeyed `AppControl`; the target RunSignals object for the gate), so a
  token cannot be replayed to another object. Every refusal is the same
  opaque 403 `caller refused`; the reason goes only to the new metric
  `agentruntime.callerauth.verify{outcome=ok|missing|invalid|expired|replay|forbidden}`.
- **`RunSignals/Transition` is removed; callers outside Restate use the new
  public, unkeyed `RunSignalsGate/Transition`.** It verifies the caller at
  admission (so a genuine token never expires while waiting on the object's
  lock), refuses a `Binding` on a non-creation transition (400), and forwards
  to the new ingress-private `RunSignals/TransitionInternal`, which the run,
  `Run/Abandon` and `AppControl` call directly. `RunSignals/Rearm`
  (ingress-private) registers a re-armed approval awakeable. **Re-register
  after upgrade.** A script that called `RunSignals/Transition` must call
  the gate with `{"object_key": ..., "transition": {...}}` and a caller token.
- **Approvals act on the record, never on the awakeable payload.** A run
  woken on its approval awakeable re-reads the approval record in a
  journaled step and acts only on its state (decided, cancelled, expired,
  held). A record still pending is checked for an operator's tool switch;
  otherwise the wake is spurious and the run waits again on a fresh
  awakeable, registered on the record (new field `awakeable`) through
  `RunSignals/Rearm`. `ApprovalDelivery/Deliver`, the in-flight stopper and
  `AppControl` resolve the awakeable the record names; their payload is
  advisory. A run that keeps no approval record (a legacy, non-app thread)
  can no longer be approved by resolving its awakeable: only an operator's
  tool switch or the timeout ends its wait (nothing in the product decided
  such approvals other than a direct resolve). After 32 unexplained wakes in
  one wait, the run stops listening on an awakeable and relies on the
  delivery-backstop poll, which from then on runs every 60 s without
  doubling, so a genuine decision is acted on within about a minute.
- **A continuation acts only on the record.** Before it runs or rejects the
  held action, a continuation run reads the held approval's record and
  requires it decided with the continuation's decision, action hash and
  approver; otherwise it ends `approval_mismatch`. The check comes before
  the run claims the held state, so a forged continuation never takes the
  claim and a genuine one is never refused `continuation_expired` because of
  it.

**Journal changes (run workflow, `RunSignals`, `Run/Abandon`, `AppControl`):**

1. Every Restate-side approval transition (the run's own transitions,
   `Run/Abandon`, `AppControl/Cancel`, `AppControl/EndThread`) now calls
   `RunSignals/TransitionInternal` where it called `RunSignals/Transition`:
   the journaled call's target handler differs.
2. App-thread approval wait (`waitApprovalRecord`): on an awakeable wake the
   run journals a record-read step (`readApprovalRecord`) and no longer reads
   the awakeable's result. When the record is pending it journals the
   operator-switch step for the tool (`d.stopped`), then, for a spurious
   wake, a new awakeable and a `RunSignals/Rearm` call, and loops (a new
   `journaledNow` step and timer per iteration, as the poll loop already
   did).
3. Non-app approval wait (`waitApprovalNoRecord`): replaces the single
   `WaitFirst(awakeable, timer)`. It journals a `journaledNow` step for the
   wait's start, then per iteration a `journaledNow` step and a timer for the
   remaining wait; a wake journals the operator-switch step and, when
   spurious, a new awakeable.
4. `AppControl/Cancel` and `AppControl/EndThread` journal a new first step,
   `callerauth.verify` (the verification outcome).
5. A continuation run journals a new step, `continuation.approval_record`
   (the held approval's record), as its first step: before the held-state
   claim step, which used to come first. A mismatch now journals no claim
   and no unclaim step.

Runs and invocations in flight across this deploy may hit a Restate journal
mismatch on replay. **Before deploying, drain in-flight runs (a run waiting
on an approval included: decide, cancel or let it time out), in-flight
`Run/Abandon`, `AppControl/Cancel`, `AppControl/EndThread` and
`RunSignals/Transition` invocations; then deploy, register, and only then
start the gateway with its caller key** (an unsigned gateway's decisions,
continuations and controls are refused).

### Restate: private internal handlers and explicit retry policies (R3 Task 16)

- **Upgrade: re-register after upgrade; private handlers stop answering from
  the ingress.** Restate reads handler options only at registration
  (`mise run restate:register`, or the deploy pipeline's `POST /deployments`).
  Until then the new runtime runs under the old options.
- **Ingress-private handlers.** Every handler that only another handler calls
  is now ingress-private: the ingress answers it with a 4xx. That includes
  `RunSignals/Enqueue`, `Head`, `Ack`, `Fail`, `Drop` and
  `RunSignalDelivery/Attempt`,
  plus `Run/Run`, `Run/DeliveryExhausted`, `Thread/SetIdleTimeout`,
  `Complete`, `Expire`, `StateKeys`, `RunSignalAudit/Publish` and
  `SandboxSession/Ensure`, `Do`, `Archive`, `SetIdleTimeout`, `Expire`,
  `Destroy`. Handlers that `cmd/apigw`, `cmd/bridge` or the runtime's own
  sweepers, in-flight stopper and ops scanner call through the ingress stay
  public; `RunSignals/Transition` and `QueueState` stay public.
  **`RunSignals/Enqueue` is now private:** it had no ingress caller, and from
  the ingress anyone could queue a forged `run_stopped` or
  `approval_resolved` to a real app and take its signal id.
  Nothing in this repository calls a now-private handler through the ingress;
  a script or tool outside it that does must call through a Restate handler
  instead. The list with reasons: `docs/runbooks/restate-handlers.md`.
- **Every handler has an explicit retry policy; none falls back to the server
  default** (500 ms doubling to 1 minute, 70 attempts, then a silent pause).
  The reads only the ingress calls (`Thread/Capabilities`,
  `ThreadIndex/Owner`, `RunSignals/QueueState`) are killed after about 30
  seconds (200 ms doubling to 5 s, 10 attempts). Reads another handler waits
  on (`RunSignals/Head`, `Thread/Settings`, `SandboxSession/GetAssignment`,
  and `Thread/StateKeys`) pause after about an hour instead: a killed callee
  is a terminal error in its Restate caller, so a runtime restart longer
  than 30 s would otherwise stall a signal chain or fail a run for good. `Run/Cancel` is killed after about 2.5 minutes. The
  `AppControl` handlers are killed after about 11 minutes (the existing
  `Cancel` numbers; `Cancel` used to pause after them, and `EndThread` had the
  default); the app re-signs the same command (fresh `jti`, same `seq`),
  which redoes the remaining steps and answers `stale` only once they are
  done (contract change P-4, conformance CAN-10; already the runtime's
  behaviour, now pinned by a test). `Run/Run` keeps its policy. Every handler that changes state pauses
  after about an hour (500 ms doubling to 1 minute, 70 attempts), as before
  but now stated per handler.
- **Run/Abandon checks its own eligibility.** It stays public (the stuck-run
  sweep calls it through the ingress), so it now refuses, changing nothing
  (no mark, no `run_stopped`, no live-set change), a run with no maximum end
  or not yet past its maximum end plus the one-hour grace. The check is part
  of the record CAS, with the clock read inside Abandon's existing journaled
  record step (no new journal entry). The sweep sends it with the
  idempotency key `abandon:<run>:<unix hour>:<MAC>`, the MAC being
  HMAC-SHA256 over the run id and the hour, keyed by an HKDF-SHA256 subkey
  (info `agent-runtime/abandon-idempotency/v1`) of the runtime's tenancy-tag
  secret (OpenBao KV `runtime/telemetry/tenancy-tag`, already read by every
  replica), truncated to 16 bytes, base64url. Every key derived from a shared
  secret now uses HKDF with its own versioned info string. Sweeps on every replica in the same hour attach to one
  invocation per stuck run. A refused Abandon is cached under its key for
  Restate's idempotency retention, which is **1 day** on Restate 1.8.1 (the
  `idempotency_retention` the dev server reports for `Run`); because the key
  changes every hour and cannot be computed without the secret, a refusal
  (from clock skew, or planted by someone at the ingress) delays the real
  abandon by at most an hour, well inside the 24 h signal window after the
  maximum end. The sweep also asks only past `stuckRunGrace` plus a 5-minute
  skew margin, while Abandon checks `stuckRunGrace`. An unreadable secret
  skips that run for the sweep (counted as failed) until it can be read.
  Making Abandon private behind a scheduled singleton sweeper is R4.
- **Logs.** The in-flight stopper's failure logs (stop run, stop sandbox)
  no longer carry the run or sandbox id or the ingress error; they carry a
  bounded `reason` (`http_4xx`, `http_5xx`, `timeout`, `transport`).
- **Alert on any paused invocation.** Run
  `restate invocations list --status paused`, or the per-handler count in
  `docs/runbooks/restate-handlers.md` (`restatex.PausedInvocationsQuery`, also
  through the admin `POST /query`), at least every 5 minutes; any row pages.
  Resume with `restate invocations resume <id>` after fixing the cause.
- **In-flight invocations.** No journal changes. An invocation already in
  flight at the upgrade is not refused: ingress-private applies only to new
  ingress requests, and every in-flight call to a now-private handler came from
  another handler. An invocation already retrying at the re-register may
  finish its retries under the old policy (Restate pins an invocation to its
  deployment); new invocations get the new one. An invocation already paused
  under the old default stays paused: list them with the query above before
  the upgrade and resume them once the runtime is back.

### Skills: shared per-tenant skill store (R3 Task 15)

- A run's approved skill bundles reload on any node. Loads go local cache,
  then the tenant's shared store, then the source. A bundle the tenant's own
  load verified is written through to its store (one bounded write, skipped
  when the store already holds a fresh copy). The store is a JetStream object
  store per tenant key, `skills-<tenant key>`, keyed by bundle hash
  (`sha256/<hex>`). Every object is sealed under the tenant's KEK
  (`agent-runtime-<tenant key>`) with a DEK minted for that object; the
  wrapped DEK and the plaintext size are written in the same single Put as
  the data. The DEK scope `skill.bundles` can never equal a thread id. NATS
  never holds a plaintext bundle.
- **The local skill cache is per tenant**: `<SKILL_CACHE_DIR>/<tenant
  key>/<hex>`, owner-only. A hash is not a capability: tenant B naming
  tenant A's hash gets A's bundle from neither the cache nor A's store.
  Entries of the old layout are removed at startup. Every cache read
  re-hashes the entry and serves an in-memory copy of exactly the verified
  files, so removal or replacement never disturbs a reader.
- Retention is the bucket TTL (the object stream's MaxAge): 16 days. A load
  rewrites its stored copy once it is 12 h old (with 1 h of clock-skew
  allowance against the server's timestamp), so a copy outlives the longest
  run (7 d) plus the longest hold (7 d) with 35 h of margin.
- Every bundle returned is re-hashed. A bad cached copy, or a stored copy
  that fails twice on the same object version (it does not decrypt, its
  digest or hash does not match), is evicted, counted on
  `agentruntime.skills.store.integrity{layer}` and logged, and the same load
  goes on to the next layer. `skills.ErrIntegrity` (wrapping the source's
  error) is returned only when no layer delivers. A key-service error,
  including a refused unwrap, or a read that overlapped a rewrite, never
  evicts. New counter `agentruntime.skills.store.result{result}`
  (`hit|miss|fallback|unavailable|write_failed`). Store layer deadline 10 s,
  write 5 s; after a store or key failure the rest of the Resolve skips the
  store.
- Log lines are fixed messages with only `layer` and `reason`
  (`nats|keys|timeout|other`), both now on the log allow-list: no skill name,
  hash, tenant key or raw error. The hash-mismatch warning no longer names
  the skill or the hashes.
- `skills.Source.Fetch` and `skills.Resolve` take the run's verified tenant
  key. Without a key manager the store is disabled (logged once at startup)
  and loads behave as before. `SKILL_SOURCE=dir` is not wrapped.
- **The skill store has its own NATS account.** `skills-*` buckets live in
  the `SKILLS` account, whose only user is the runtime's second connection
  `runtime-skills`; no exports or imports. Every other identity, sandbox
  nodes included, is in `CORE`, where those streams do not exist, so no node
  can see, write, read or purge a skill store.
- **Upgrade step:** create the `SKILLS` account and the `runtime-skills`
  user (`nsc`, see the README "NATS TLS and credentials"), mount its
  credentials into the runtime and set `SKILL_STORE_NATS_CREDS` (dev:
  `SKILL_STORE_NATS_USER`/`SKILL_STORE_NATS_PASSWORD`, which `mise run dev`
  sets). With `RUNTIME_ENV=production` the runtime refuses to start without
  it; in development it runs without the store and logs that once. The dev
  `nats.conf` now puts every existing user in a `CORE` account with its
  permissions unchanged.
- **Memory.** A bundle is capped at 20 MiB, compressed and uncompressed
  (the extraction limit; skill hash v1 itself allows 100 MiB, which only the
  development `SKILL_SOURCE=dir` can reach). A load's transient cost is about
  4–6× its bundle (archive, extracted files, verification copy, and the
  packed and sealed write-through copies). Concurrent loads share a
  node-wide budget, `SKILL_LOAD_MEMORY_BYTES` (default 256 MiB): each
  reserves 6× its expected uncompressed size (the cache entry's size, the
  store object's recorded `ar-bundle-bytes`, or else the 20 MiB cap) and
  waits at most 30 s; past that it fails as unavailable
  (`result="unavailable"`), never as an integrity failure. A run's skill
  load that hits this (`skills.ErrLoadBusy`) is retried by Restate, on the
  first load as on a replay: it never journals a failed load. Runs of one
  tenant share one immutable verified copy of a bundle (a 64 MiB LRU), so a
  bundle is held once however many runs use it.
- **Production checks.** With `RUNTIME_ENV=production` the skill store
  connection takes `SKILL_STORE_NATS_CREDS` only and the runtime refuses to
  start if that connection can see `RUN_EVENTS`. The `SKILLS` account has
  finite JetStream limits (README).
- Eviction of a corrupt stored copy purges only the chunks of the version
  that was read; see docs/runbooks/skill-store.md for the remaining window.
- **R5:** the tenant shred must purge `skills-<tenant key>` as well as
  `ws-<tenant key>`.

### Run signals: repeated cancels finish what a failed first try left

- A cancelled run record now carries the canceller's `run_stopped` reason
  (`stop_reason`), written in the same compare-and-swap as the state. Records
  written before this change keep no reason; they still read and list, and
  nothing guesses one for them.
- An app `cancel_run` replayed with the same `seq` re-runs the handler's
  remaining steps. On a run that is already cancelled it re-enqueues
  `run_stopped` with the recorded reason (never the replayer's own), and only
  when the run's approval is no longer pending or held. A lower `seq` is still
  `STALE` with no effect.
- **Invariant: a cancelled run record's `stop_reason` always equals the
  reason of the `run_stopped` actually emitted.** Every cancelling approval
  Transition that emits `run_stopped` (the app's and end_thread's held branch,
  and the run's own held -> cancelled on its hold path) stores that reason on
  the approval record (`stop_reason`) in the same write; RunSignals refuses a
  move to cancelled that carries `run_stopped` without it. Every later move of
  the run record to cancelled (the run's own hold and final paths, another
  canceller, a replay) takes the reason from that stored resolution, ignoring
  its own. A *losing* cancelling Transition whose `run_stopped` is the first
  queued for the run (the approval was cancelled by a transition that sent
  none, so no reason is stored) stores its reason before queueing the signal;
  when a reason is already stored it stores nothing and queues no
  `run_stopped` of its own. Approval records without a stored reason (older
  ones, or ones no `run_stopped`-sending Transition reached) keep the previous
  behaviour.

### Telemetry: stuck-work, signal and control gauges (Task 14b)

- New instruments: `agentruntime.runs.in_progress`, `agentruntime.approvals.pending`
  and `agentruntime.runs.held` ({app, age}); `agentruntime.signals.backlog`,
  `agentruntime.signals.oldest_age` and `agentruntime.signals.stalled` ({app});
  `agentruntime.controls.active` ({kind}); `agentruntime.ops.scan_age`
  ({source}): observable gauges from a 30 s scan. Also the counter
  `agentruntime.signals.attempts` ({app, kind, outcome}). Every instance
  scans the same stores, so the dashboards take these gauges' `max by (...)`
  across instances, never their sum. New dashboard
  `deploy/observe/dashboards/signals.json`; `overview.json` gains stuck-work panels.
- **Live sets, not the retention window.** The scan reads three small KV
  buckets: `runs_live` (one entry per running or held run), `approvals_live`
  (one per pending approval) and `signal_backlog` (one per run with pending
  signals). The live entries are written and deleted by `runrecord` and
  `approvalstate` in the same store call as the record (inside the step that
  already makes it), idempotently: an absolute put or create, or a delete,
  and a retried step whose record is already terminal clears a leftover
  entry. A run's live write makes up to three attempts of 200 ms each, an
  approval's (made under the RunSignals lock) two of 150 ms; it is best
  effort and never fails the record's write (a final failure is counted on
  `agentruntime.dependency.errors{kind="nats"}`).
- **Every live entry is checked against its record, on one instance.** Every
  instance counts; only the holder of the repair lease (below) reads records
  and queues to reconcile. It confirms each live run and approval against its
  record, never-seen and rewritten entries first, then those last confirmed
  more than ten minutes ago, within 100 record reads per source per scan and a
  5-second wall-time cap shared by the confirm and queue reads (2/5 runs, 2/5
  approvals, 1/5 queues); each source's read of its live set has its own
  5-second deadline, so a slow store never freezes the later sources. What is
  due and unread shows on `agentruntime.ops.confirm_backlog{source}`. A run
  whose record is gone or terminal, or an approval no longer pending, is
  removed, and a state that disagrees is rewritten from the record. That
  removes the phantoms of a failed delete and of a delayed put that lost a
  race with a delete. A pending approval whose run is missing from the live
  set is removed only when the run's record is gone or terminal. A running
  run an hour past its maximum end (or its start plus the 7-day maximum run
  life) and a held run three hours past its held_until are not counted. The
  holder removes the held one, and a running one with no maximum end; a
  running one with a maximum end stays in the set for the stuck-run sweep,
  which ends it (`Run/Abandon`, whose `SetAbandoned` clears the entry). Every removal is guarded by the revision the scan
  read, so a newer write wins.
- **Repair pass.** Once every five minutes, one instance (the holder of the
  `live-repair` lease in the `ops_leases` bucket: KV `Create` to take it,
  revision-guarded `Update` to renew, a 15-minute MaxAge so a dead holder
  loses it, deleted at its revision on graceful shutdown) re-adds every
  running or held run (not past its maximum life) and every pending approval
  missing from the live sets. It reads each bucket's stream from a point, not
  oldest first: a recent phase from now minus 15 minutes, so a fresh failure
  is repaired on the next pass however large the bucket; then a window phase
  that resumes from a cursor kept with the lease (or starts at now minus the
  live window, 7 days + 3 hours), reads at most 50,000 records and stores
  where it stopped, starting over once it reaches the end. Each pass is
  bounded to one minute (20 s recent, 40 s window). A walk that sees nothing
  arrive in time ends only when the stream has nothing pending; a slow server
  mid-range stops it not done at its sequence, so the cursor resumes instead
  of starting over. `agentruntime.ops.leader` is 1 on the lease holder and 0
  elsewhere; the signals dashboard shows its sum across instances, so both no
  holder (0) and two holders (2) show. The repo has no alert rules yet; alert
  on that sum being other than 1. **No-holder gap:** after a holder crashes (no graceful release),
  no instance confirms, repairs or reports the holder-only gauges until its
  lease ages out (15 minutes) and another instance's next pass takes it (up
  to 5 more minutes): about 20 minutes. The holder caches the run-record
  answer for an approval whose run is missing from the live set for one
  minute per approval revision, and a confirmed queue's cutoff answer with
  it; removing dead entries is charged to the read budget.
  `agentruntime.ops.scan_age` shows a frozen snapshot per source.
- **The backlog index** holds, per run with pending signals, its app name,
  each pending seq with the time it was first pending, the run's maximum end,
  the last write time and the stall bound (3 x the outbox's maximum backoff).
  No body, signal id or token. The handler is the authority: Restate
  serializes a run's handlers, so a write landing between a handler's read and
  write is a delayed stale one; every handler write is revision-guarded
  (`Update`, `Create`, `Delete` with `LastRevision`) and, on a conflict, reads
  again and writes again (at most three tries, all within its 250 ms). The
  scanner's own deletes are revision-guarded the other way: a newer handler
  write wins. An entry not rewritten within its stall bound counts as stalled
  only when the new `RunSignals/QueueState` handler (shared, read-only, and
  answering only `present` and `length`: no binding, id, seq or body) confirms
  the run still has a queue, at most 50 reads per scan, a confirmation trusted
  for five minutes for the same entry revision; with no queue it is the
  phantom of a lost final write and is removed; when the queue could not be
  read it counts on `agentruntime.signals.stalled_unconfirmed{app}`, so an
  outage never reads as zero stalled. A confirmed stalled entry stays until
  `max(max end, held_until) + 24 h`. Its MaxAge is the run retention, a
  backstop that never expires an entry before its cutoff. An app without
  `signals` writes nothing to it. The runtime refuses to start with a maximum
  backoff whose stall bound reaches the bucket's MaxAge.
- Run records gain `started` and `held_since` (Unix seconds). Records written
  before them count their age from the live entry's write.
- **Attempt counting.** `signals.attempts` counts at least once on a crash: a
  call whose `Ack` or `Fail` step did not complete is sent again and counted
  again. An `Ack` or `Fail` that arrives after the head moved on (ignored, and
  counted only on `agentruntime.app.signals{outcome="ignored_answer"}`) is
  not counted as an attempt, though its call was made. A failure to open the
  body or sign the call token counts as `failed`, like a failed call. Paused
  attempts (suspended capability, unreadable registry, unknown cutoff) make no
  call and are not attempts.

### Deploy: journal determinism (accepted; no runs deployed)

Restate journals change shape in the run workflow, the RunSignals object and
the AppControl service.

**Run workflow (`Run`):**

1. **Hold path, cancel:** a run that notices a cancel right after its hold
   now journals, in this order: the `cancelStopReason` step (skipped when the
   reason is already known), the seal of its `run_stopped`, its own
   held -> cancelled Transition (now carrying `run_stopped` and its
   `StopReason`), then the run-record CAS. It used to move the record first,
   then make a Transition with no `run_stopped`, and read the reason only on
   the final path.
2. **Hold path, record not held (`!heldWon`):** the run's held -> cancelled
   Transition now also seals and carries its `run_stopped` (`failed`, or
   `policy` for an operator's kill switch) and `StopReason`: one extra seal
   step and a changed Transition input.
3. **Final path, reordered:** on a cancelled run's final path,
   `cancelStopReason` is now journaled *before* the run-record CAS (it used to
   run after the record changed and the audit record was published).
4. **Second step dropped:** when the hold path already decided the reason,
   the final path reuses it and journals no second `cancelStopReason` step.

**RunSignals object (`RunSignals/Transition`):**

5. A losing cancelling Transition whose `run_stopped` is the run's first
   journals one extra step (storing the reason on the approval) before it
   queues signals.

**AppControl service (`AppControl/Cancel`, `AppControl/EndThread`):**

6. `cancelHeld` sends `StopReason` in its Transition input.
7. On a lost held -> cancelled record CAS with no approval, `cancelHeld`
   journals a `readCancelRunState` step, then (when the run is cancelled) the
   held-state discard and `reemitRunStopped`'s read and enqueue steps.
8. `Cancel` on a run whose record is already cancelled journals a
   `PeekCancel` step and, on a Repeat, `reemitRunStopped`'s steps.
9. `finishCancel` on a Repeat whose re-read finds the run cancelled journals
   `reemitRunStopped`'s steps.
10. An equal-`seq` Cancel (Repeat) now runs `finishCancel`'s steps where it
    used to return after the cancel-record step.

**Run workflow, finishing (Change P-3, R3 Task 9):**

11. The run's finishing run-record step (normal output path and the
    non-cancelled error path) now calls `runrecord.SetFinished` with the
    reason of the `run_stopped` the run then sends, so the record and the
    signal carry one value. The step's shape (one `restate.Run`, a boolean
    result) is unchanged; only what it writes changes.
12. A run ended by an app control `stop` now enqueues `run_stopped` with
    reason `policy` where it used to send `stopped_by_app`: the journaled
    `RunSignals/Enqueue` call's input differs for such a run.
13. **Export-delivery failure:** the run now journals a run-record step
    (`SetFinished` from running with `failed`) after `Thread/Complete` and
    before its audit step; it used to leave the record `running`. The
    workflow now ends with the delivery's terminal error; it used to return
    an empty success (a shadowed error).
14. **Terminal failure before the loop** (an invalid start label, or the
    approved-skill load): the run now journals `Thread/Complete`, a
    run-record step (`SetFinished` from running with `failed`), and the seal
    and `RunSignals/Enqueue` of `run_stopped{failed}` before it returns the
    error. It used to return at once, leaving the record `running` and the
    thread's active-run slot taken. `Thread/Complete` now also runs for a
    legacy (non-app) run whose skill load fails; the record and signal steps
    are no-ops for it.
15. **Skill-load verdict journaled:** the approved-skill load now runs inside
    a new `restate.Run` step that journals its verdict: the failure message,
    or the loaded set's identity (each skill's name, the hash the token
    approved and a digest of its files). A replay follows the first
    attempt's verdict. A replay of a successful load loads the skills again
    outside the journal and accepts only the journaled set: a failed reload,
    or a set with a skill missing, added or with other files, is a
    non-terminal error that Restate retries (counted on
    `agentruntime.dependency.errors{kind="skill_source"}` with a fixed log
    message), never a failed load and never a run on another set. The
    control scope's skills stay the token's approved refs from the journaled
    run input.
16. **Export-delivery exit:** the error the workflow returns after
    journaling `RUN_ERROR` and `run_stopped` is now always terminal
    (`restate.ToTerminalError` when it was not), so a transient error there no
    longer retries the run forever.
17. **Stuck runs:** an app run now journals one `SetState` (`abandon`: the
    tenant key, thread and signal binding) right after its run record. The
    new `Run/Abandon` shared handler (its own journal: a record step, a
    `Thread/Complete` call, seal steps and a `RunSignals` call) ends a run
    whose record is still `running` past its maximum end plus one hour. The
    hold sweeper's loop calls it for such runs, at most 50 runs and 20 s per
    sweep; no journal of the stuck invocation changes. A stuck invocation
    that keeps failing (a skill reload that never works after its run was
    abandoned) cannot end itself mid-replay, so the `Run` handler now has an
    explicit invocation retry policy: 1 s doubling to a 5-minute cap, killed
    after 2,340 attempts (about 8 days and 1 hour: the 7-day maximum run
    life, the 1-hour abandon margin and a day). Restate's server default it
    replaces is 500 ms doubling to 1 minute, 70 attempts, then pause. Its
    reload failures after the abandon are read against the record (outside
    the journal) and are neither counted on `skill_source` nor logged.
18. **Fencing an abandoned run** (applies to every app run, including
    every one that finishes normally): the cancel check's journaled step
    (`checkCancelled`, before every model call, every tool call and after an
    approval decision, before a continuation's held action, and on the hold
    path) now also reads the run record and its output gains `Abandoned`.
    A new journaled `checkAbandoned` step runs before `RUN_STARTED`, before
    the archive (so before export delivery and the finish), before the
    approval-creating `RunSignals/Transition`, at the start of the
    terminal-error path, after any lost finish CAS and after a 409 from
    `Thread/Complete`. The finish paths (normal output, terminal error,
    export failure, pre-loop failure) send `run_stopped` and resolve an open
    approval only when their own record CAS won (a re-run of the run's own
    applied write counts as won); a lost CAS journals no `RunSignals` call and
    no approval transition. The local-tool and export-upload `restate.Run`
    closures read the mark at the start of each attempt (not a journaled
    step). `SandboxSession/Do` journals a new step that reads the mark before
    a run's queued command. The replay-time early return for an abandoned
    run after a skill reload (introduced with item 17) is removed: ending the
    handler mid-replay was itself a journal mismatch. `RunSignals/Transition`
    now answers a terminal 410 to an approval creation once the run's
    `run_stopped` reached the object (its state gains `run_stopped`, absent
    in older state; the seen `run_stopped` signal id is checked too), and
    the run ends quietly on that answer, journaling nothing more. The flag
    is only set when the object has a sealer; without one (dev and test
    setups only) it is never set and only the seen-id check applies.

**Stuck-work gauges (R3 Task 14b): no journal change.**

19. `RunSignals` `Ack` and `Fail` record `agentruntime.signals.attempts`
    inside the journaled counting step they already make, so a replay never
    counts twice and the journal keeps its shape. The signal backlog index is
    written outside any step (at most 250 ms per handler), as a
    revision-guarded absolute value. The run's start time and the hold's
    start are read inside the existing run-record steps, whose journaled
    results are unchanged, and the `runs_live` and `approvals_live` writes
    happen inside the record's own store calls (`Put`, the state CAS,
    `SetFinished`, `SetCancelled`, `SetHeld`, `SetAbandoned`; approval
    `Create` and `Transition`), so they journal nothing either. The new
    `RunSignals/QueueState` handler is shared and read-only.

Workflows and invocations in flight across this deploy may hit a Restate
journal mismatch on replay. **Before deploying, drain in-flight runs and
in-flight `AppControl/Cancel`, `AppControl/EndThread`,
`SandboxSession/Do` and `RunSignals/Transition` invocations** (a creating
`Transition` now reads the outbox state).

### App control stops end with `policy` (Change P-3)

- **Apps receive `policy` instead of `stopped_by_app` for app-control
  stops.** A running run ended by an `ApplyAppControl` `stop` now emits
  `run_stopped` with reason `policy`, outcome `stopped`, like the operator's
  kill switch (P-2). A stop ends a run when it covers the run itself (its
  tenant, space, thread or run, or a skill its message token names, whether
  or not it activated it), at the start check or
  a step check; a `tool` stop withholds the tool and the run goes on, and
  ends a run only when it covers a continuation's held action (the
  re-check before the action, or the held step itself). A pending approval
  the stop covers is resolved first with `approval_resolved{cancelled}`.
  Such a run is stopped, not cancelled: its record ends `finished`, a later
  `cancel_run` of its `mjti` answers `stale`, and it lands as `STOPPED` once
  landing exists (R4, LND-4); in R3 no `LandRun` follows, so the app treats
  `run_stopped{policy, stopped}` as final. `stopped_by_app` (outcome
  `cancelled`) is sent only for the app's `cancel_run`. The name
  `stopped_by_app` survives only inside the runtime: in the workflow's
  `RunOutput.StopReason`, in in-process telemetry, and as the outcome on the
  approval record of a pending approval an app stop cancels. `RUN_FINISHED`
  does not carry it (its outcome is blank for every stop but
  `awaiting_approval`), and it is never a `run_stopped` reason for a stop.
- **Invariant: whenever a run emits `run_stopped`, its run record's
  `stop_reason` equals that reason.** A cancelled record always carries it;
  a finished record carries it when the run was stopped (`policy`,
  `limit_steps`, `limit_time`, `controls_unavailable`,
  `decision_delivery_failed`, `failed`), written in the same compare-and-swap
  that moves it to finished (`runrecord.SetFinished`). A normal finish or a
  hold records none. Finished records written before this change have no
  reason and still read.
- A run whose export delivery fails, or that fails terminally before its
  loop (invalid start label, approved skills that cannot be loaded), now
  ends `finished` with `run_stopped{failed}`; it used to stay `running`
  (and, before the loop, kept its thread busy).

### Stuck runs are abandoned past their maximum end

- A replay that cannot reload a run's journaled skills (the bundle cache is
  node-local and signed URLs expire, so a run that resumes on another node
  or after an eviction can hit this) is retried by Restate, and every failed
  reload is counted on `agentruntime.dependency.errors{kind="skill_source"}`
  and logged with a fixed message. The hold sweeper now also abandons every
  run whose record is still `running` one hour past its maximum end
  (`Run/Abandon`): the record becomes `finished` with `failed` and an
  `abandoned` mark, a pending approval resolves `cancelled`, the thread's
  active-run slot is released and exactly one `run_stopped{failed}` is sent.
  An abandoned run causes no further side effects, except an external call
  already in flight at the moment of abandonment (a tool or sandbox command
  already running, an upload already sending). Every check before a model
  call, a tool call or each retry attempt of one, a queued sandbox command, a
  continuation's held action, an approval's creation, the archive, export
  delivery and its own finish reads the mark, and a run that recovers ends
  quietly (no `RUN_ERROR`, no `RUN_FINISHED`, no record write, no second
  `run_stopped`). The approval window is closed: the run's outbox refuses
  to create an approval once the run's `run_stopped` reached it (a terminal
  410), so an approval can never be created after Abandon's `run_stopped`,
  and the run, told so, stops quietly. When a run's own finish races Abandon, exactly
  one wins the record CAS and sends the one `run_stopped`; the loser adopts
  the recorded outcome and emits nothing. A retried step whose write already
  applied counts as its own win, so a retry never drops the run's
  `run_stopped` or leaves the thread busy.
- **The runs KV is now on every app run's checks.** A runs-KV outage stops
  every app run at its next check as `controls_unavailable` (the same
  fail-closed rule as the controls records).
- **Sweep cost.** A sweep handles at most 50 runs in a 20 s budget, but one
  `Run/Abandon` call may take up to 30 s, so a sweep can take about 50 s. It
  reads Task 14b's `runs_live` set (running and held runs only), not the
  whole `runs` bucket; a run whose live write was lost is re-added by the ops
  repair pass within about five minutes (the repair re-adds a stuck running
  run with a maximum end for this sweep), and the stuck-work scan leaves such
  an entry in the set (not counted) for the sweep to end while its record
  still runs. The sweep reads each candidate's record before it asks
  `Run/Abandon`: an entry whose record is gone or no longer running is a
  phantom of a lost live-set write, is removed, and does not use the sweep's
  bound, so phantoms never keep a real stuck run from being abandoned; when
  `Abandon` answers that it did nothing, the entry is made to agree with the
  record. The scan's holder removes the same phantoms (record gone or
  terminal), and `SetAbandoned` on a missing record clears the entry. It logs
  fixed messages only.

### Approval continuation (§9a, R3 Task 8)

- `threads.v1.ThreadService/SendMessage` now accepts a `continuation`
  (`prev_run_id`, `app_approval`) of a held run. The gateway checks, before it
  answers: the app still has `signals` and `landing` (else
  `continuation_expired`), the approval command and its bindings, the held
  state (`continuation_expired`), the action hash and approval id
  (`approval_mismatch`), the held label against the current ceiling
  (`label_above_ceiling`), the app's stops for the held tool and skill
  (`tool_not_allowed`), and last moves the approval held -> decided through
  `RunSignals/Transition` (author `continuation:<continuation run id>`). A
  continuation carrying messages, input files or dev files is
  `invalid_argument`; the legacy v1 `SendMessage` refuses a continuation
  (`unimplemented`).
- The continued run claims the held state with its own run id, re-checks the
  issuer registry, operator and app stops, the ceiling and its own mjti's
  cancel record (or the thread's end_thread tombstone) right before the held
  action, runs (or, on reject, refuses) the held action with the stored
  arguments, releases the state, moves the held run's record held -> finished
  and carries on from the held transcript. The held call's tool result, and a
  "not run" result for each later call of the held assistant turn, lead the
  run's `RUN_FINISHED.new_messages` and output messages, so the app's
  transcript answers every tool call.
- Every exit that ends a continuation run after its claim goes through one
  cleanup: before the held action was attempted the claim is given back (new
  `heldstate.Store.Unclaim`; the action stays claimable), after it the held
  state is consumed and the held run's record ends. A stop that the held tool
  step itself meets is a failed re-check (the run ends stopped), never a
  result the model reads. A Release or Unclaim that finds another claimant's
  marker is a terminal error instead of a step retried forever.
- `heldstate.Store.Claim` deletes its own marker again (compare-and-delete on
  its revision) when it then finds the state past `held_until` or gone, so a
  late claim leaves no orphaned marker.

**Journal (Run workflow):** no existing step is added or reordered for a run
without a continuation. A continuation run journals, after the run-start
checks and before its first model step: the claim step; the re-check (the
issuer-registry read, the operator stop reads, the app-control check, the
settings read and the cancel read); the held tool's steps (step id `h1`); the
release step and the held run's record CAS. A continuation that ends after
its claim journals instead the unclaim step (action not attempted) or the
release step and the record CAS (action attempted). Nothing deployed carries
a continuation yet.

**Hold sweeper (`SweepHeldExpiries`; `ExpireHeldPastUntil` and the
capability-removal expiry share `expireOneHeld`):**

- A held run whose approval a continuation already decided, but whose held
  state no live continuation holds (its start failed and was never retried,
  its claim landed after `held_until`, or its run ended without consuming the
  state), is no longer left held forever. Its held -> expired Transition still
  loses (nothing is queued). The sweeper then retires the held state with the
  new `heldstate.Store.Retire`, which takes the claim marker itself before it
  removes the sealed object, so a continuation racing it (also on the
  capability-off path, which runs before `held_until`) either already holds
  the claim or gets `continuation_expired`: the held action runs at most
  once. It then moves the run record held -> finished, so `GetRunStatus`
  answers `ended` and later passes stop listing it. No
  `approval_resolved{expired}` is published or queued: the app already got
  `approval_resolved{decided}`.
- A claim held by a continuation whose run record is still running is left
  alone; that continuation ends the record, and its Release and record CAS are
  no-ops if the sweeper ran first. A claim whose claimant's run record exists
  and is no longer running is orphaned and removed anyway.
- Each pass now also runs `heldstate.Store.Sweep` over every tenant's
  `held-<tenant key>` store (objects past `held_until` + 1 h, claim markers
  whose object is gone), with the same interval and the fixed log line
  `agent: sweep held states failed`.
- None of this is journaled: the sweeper runs outside Restate handlers.

### Ordering: WatchRun events versus RunSignals

Two paths now enqueue `run_stopped` before the run publishes `RUN_ERROR` and
its audit record:

- a replayed `cancel_run` that re-enqueues `run_stopped` for a cancelled
  *running* run while that run is between its record CAS and its final steps;
- a run that cancels itself on its hold path, whose own held -> cancelled
  Transition now carries `run_stopped`.

Signal order (by per-run `seq`) still holds; the event-before-signal order of
W3-3 does not. **Apps must not depend on the order between WatchRun events and
RunSignals.**

### Known limit

An `end_thread` replay cannot repair a `run_stopped` whose enqueue failed for
good: EndThread's replay lists only running and held runs, so a run its first
try already moved to cancelled is not revisited and its `run_stopped` is not
re-sent. (Pre-existing; not fixed in this release.)
