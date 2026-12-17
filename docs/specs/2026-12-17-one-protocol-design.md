# One protocol, capabilities per app — design

- **Date:** 2026-12-17
- **Status:** Approved by the owner 2026-12-17 (direction: one product,
  app-agnostic; optional capabilities per app; neutral names with **no**
  aliases). The contract rename needs the Kin lead's agreement.
- **Supersedes:** the "profiles" part (§3, §5, and the lite rows of §6–§8) of
  `docs/specs/2026-12-17-multi-app-design.md`. Tenant separation (§4 there)
  stands unchanged.
- **Related:** contract `docs/contracts/kin-skills-v1/` (to be renamed,
  §7 here); observability design (telemetry rules unchanged); R3 plan
  (`docs/r3-plan`, head `10ef8cc`), changed per §9.

## 1. Intent

The runtime is **one product** that serves any app. There is no "Kin mode" and
no "lite mode" in the runtime. Every app speaks the same core protocol and
declares, per app, which optional services it provides. A service an app does
not provide is replaced by a built-in default. **Kin is one app with every
capability on**; a small app turns them all off and still gets the same
security (signed objects, separation, controls, telemetry rules).

Why: two profiles read as two products, doubled the code paths
("is this a Kin thread?"), and kept a second, weaker authentication path (the
run token with an approver role) alive.

## 2. The core every app uses

| Area | Core behaviour |
|---|---|
| Identity | The app is an issuer entry: its JWKS, its deployment id as `aud`, its pinned client certificate (production), its capabilities. |
| Threads | App-signed thread settings (`app-thread-settings+jwt`): ceiling, limits, model policy, optional space (E-4), ctx. `CreateThread`, `UpdateThreadSettings`. |
| Messages | App-signed message token (`app-message+jwt`), context only, one use; inputs digest; and, when the app has no `context` capability, a **history digest** (§3.1). |
| Approvals | App-signed approval commands (`app-approval+jwt`) for **every** app; E-3 idempotency. The role-based approval path is removed. |
| Controls | App-signed control commands (`app-control+jwt`): stop/resume per target, `cancel_run`, `end_thread` (new action, replaces the unsigned `EndThread`), later `shred`, `erase_subject`, `disconnect`. |
| Live view | `WatchRun` with an app-signed watch token (`app-watch+jwt`) for every app. |
| Status | `GetRunStatus` (client certificate only, no content). |
| Files | Input links (presigned GET, fetched by the runtime) and output grants (presigned POST + `age`). |
| Separation | Tenant key = (issuer, tenant) everywhere (tenant-separation design, contract §16). |
| Telemetry | Contract §15 and the observability design, unchanged. |

**Authentication of every app → runtime call:** the app's pinned client
certificate (production; dev and tests may run without a pin on loopback)
**plus** the signed object the call carries. `ListModels` (deployment info, no
tenant data) needs the client certificate only. There is no unsigned path.

## 3. Capabilities

Each capability is declared in the issuer entry, has **one interface** in the
runtime, and a **built-in default** used when the app does not declare it.

| Capability | When declared (app provides it) | Built-in default |
|---|---|---|
| `context` | runtime calls the app's `GetRunContext` (history, focus, pinned, `allowed_tools`) | the app sends history in `SendMessage.messages`, bound by the message token's `history` digest; `allowed_tools` = the skill's tools ∩ the deployment's tools |
| `skills` | the app's `SkillDelivery` (suggested, status, search, bundle GET) | the runtime's per-app skill directory (`skills_dir`), hash-pinned with skill hash v1 |
| `memory` | `MemoryTools` and `DataTools` call the app | no memory or data tools are offered |
| `landing` | `LandRun` and the transcript grant | results stay in run events (`WatchRun`) and output grants; no transcript upload |
| `signals` | the runtime pushes `ReportRunSignal` from its outbox | none pushed; the app learns state through `GetRunStatus` and `WatchRun` |
| `connections` | per-person credentials, the broker, connection descriptors, context tokens | no outside tool credentials; outside tools need none or are not offered |
| `jobs` | `RunJob` / `ReportJobResult` | no jobs |

### 3.1 History digest (the `context` default)

Without `context`, the history comes in the request, not from the app's API.
To keep the message signed end to end, the message token gains an optional
claim `history`: `"sha256:" + hex(sha256(JCS(messages)))` over the request's
messages. It is **required** when the app lacks `context` and **refused** when
the app has it (history then comes from `GetRunContext`). The 2 KiB token cap
still holds (one digest).

### 3.2 Issuer-entry schema

```yaml
deployment_id: agent-runtime:prod-eu-1
issuers:
  - iss: https://kin.example.eu
    jwks_url: https://kin.example.eu/.well-known/jwks.json
    client_cert_sha256: "…"            # required in production
    dev: false                           # production refuses dev: true
    quotas: {runs_per_minute: 120, concurrent_runs: 50}
    skills_dir: ""                       # used only without `skills`
    capabilities:                        # all default to off
      context:     {endpoint: https://kin.example.eu/svc, audience: kin-agents}
      skills:      {endpoint: https://kin.example.eu/svc, audience: kin-skills}
      memory:      {endpoint: https://kin.example.eu/svc, audience: kin-memory}
      landing:     {endpoint: https://kin.example.eu/svc, audience: kin-agents}
      signals:     {endpoint: https://kin.example.eu/svc, audience: kin-agents}
      connections: {endpoint: https://kin.example.eu/svc, audience: kin-files}
      jobs:        {endpoint: https://kin.example.eu/svc, audience: kin-files}
```

- Audiences, scopes, endpoint base URLs and paths are **per-app
  configuration**, never runtime constants. The runtime ships the scope names
  of the protocol (`run.context`, `run.land`, `run.signal`, `skills.status`,
  …); the audience each capability's calls carry is the configured one.
- A capability without `endpoint` or `audience` is refused at load.
- Production refuses: a dev entry; an entry without `client_cert_sha256`; a
  plain-http endpoint or JWKS URL that is not loopback.
- `typs` is gone: every app accepts exactly the neutral names (§4); which
  objects an app may sign follows from its capabilities (e.g.
  `app-connect+jwt` only with `connections`, `app-job+jwt` only with `jobs`).

## 4. Neutral names, no aliases

Signed by the app: `app-thread-settings+jwt`, `app-message+jwt`,
`app-approval+jwt`, `app-control+jwt`, `app-watch+jwt`, `app-connect+jwt`,
`app-connect-confirm+jwt`, `app-connection+jwt`, `app-job+jwt`.
Signed by the runtime (unchanged): `runtime-call+jwt` (and its job, sync and
connect variants), `runtime-tool-context+jwt`.

There are **no aliases**: no `kin-…` names anywhere in runtime code, config or
tests. Kin has not built its signer yet (its P4 plan is unwritten), so nothing
deployed depends on the old names. Every `typ` check stays strict: one object
type per endpoint.

## 5. Removed

- The **legacy run-token path** (`authn.RunClaims`, `APP_ISSUER`,
  `APP_JWKS_URL`, the unsigned `SendMessage` path) and the **role-based
  approval path**. Every app signs its messages and approvals.
- The **lite profile** as a separate thing: it is "an app with no
  capabilities".
- The unsigned `CancelRun` and `EndThread` RPCs: replaced by app-signed
  `cancel_run` and the new `end_thread` control action.
- `GetArtifact` from the public API: results leave through output grants; the
  dev CLI uses an output grant to the dev SeaweedFS (the dev issuer presigns,
  as it already does for inputs).
- `kin-…` names, the `Kin` prefix on runtime types and packages, and the
  per-issuer alias rules (contract §16's alias part and conformance NAM-1).

## 6. Development

The dev issuer (`cmd/devissuer`, port 18095) is an app like any other: it
signs `app-…` objects with its own key, is registered as a `dev: true` entry
with no capabilities by default, and can be started with fake capability
endpoints for tests (`internal/appfake`, ex-`kinfake`). `artctl chat` drives
the runtime only through it: thread settings, message tokens (with the history
digest), approvals, cancel, watch token, and an output grant for `/get`.

## 7. Contract impact

- **Rename:** `kin-skills-v1` → **`app-runtime-v1`** (the app ↔ runtime
  protocol). The directory moves to `docs/contracts/app-runtime-v1/`;
  `docs/contracts/kin-skills-v1/README.md` becomes a one-paragraph redirect.
  Kin's own protos (`kin/skills/v1`, `kin/agents/v1`, …) are renamed to a
  neutral package (`app.skills.v1`, `app.agents.v1`, …); Kin implements them.
- **§16 simplified:** neutral names only; the alias rules, the per-issuer name
  restrictions and NAM-1 are removed; NAM-2 (one object type per endpoint)
  stays.
- **New:** the capability table (§3), the `history` claim (§3.1), the
  `end_thread` control action, `typs` replaced by capabilities.
- **New declared code:** `approval_unavailable` (an approval needed while the
  thread's `approval_wait_seconds` is 0), and the hold rule of §9a(1): no
  hold without both `signals` and `landing`.
- **Unchanged:** every other rule (§2–§15, §17 W-1 once approved), the
  conformance list except NAM-1 and the renamed ids.
- **Needs the Kin lead's agreement** before merging.

## 8. Migration of what is on main

| Area | Change |
|---|---|
| Packages | `internal/kinauth` → `internal/appauth`; `internal/kinclient` → `internal/appclient`; `internal/kinfake` → `internal/appfake`; `internal/apigw/kin.go` → `internal/apigw/app.go`. Neutral names, because the packages are the protocol, not Kin. |
| Constants | `typ` constants become `app-…`; `Issuer.Typs` → `Issuer.Capabilities`. |
| Thread key | `InternalThreadID` prefix `kt_` → **`at_`** ("app thread"), same derivation (iss, thread). The prefix is visible in logs and keys, so it must not name an app. Telemetry allow-list key `kt` → `at`. |
| Run input | `RunInput.KinThread` → removed (every thread is an app thread); `MJTI` stays. |
| Telemetry | `agentruntime.kin.typ` → `agentruntime.app.typ`; metric `agentruntime.kin.refusals` → `agentruntime.app.refusals`; label value `kin` → `app`. |
| Contract copy | the vendored contract and `runtime.proto` copy move with the rename. |
| Data | dev data reset (`mise run dev:reset`): keys and thread ids change. No production data exists. |
| Tests | renamed with the code; the conformance ids keep their numbers except NAM-1 (removed). |

## 9. R3 delta (changes to the R3 plan at `10ef8cc`)

1. **Names:** every `kin-approval+jwt`, `kin-control+jwt`, `kin-watch+jwt`
   becomes `app-…`; `KinControl`, `KinSignals`, `kincontrols`, `kincred`
   become `AppControl`, `RunSignals`, `appcontrols`, `appcred`; KV prefixes
   `kin.`, `kincancel.`, `kinmjti.` become `app.`, `appcancel.`, `appmjti.`.
2. **"Kin thread" checks** become "every thread": signed approvals and signed
   controls apply to all apps. The durable run record still decides fail-closed
   behaviour, but no longer stores a Kin/lite flag.
3. **The role-based `Approve` path is removed** (no `PermissionDenied` branch
   for lite; a missing `kin_approval` → renamed `app_approval` is
   `unauthenticated`). Tests that used the role path move to signed approvals.
4. **Run signals** (`ReportRunSignal`) are sent **only** to apps with the
   `signals` capability; others get none, and `GetRunStatus` is their
   reconciliation. **Landing** waits for R4 and only applies with `landing`.
5. **Watch token** for every app (no lite run-token exception).
6. **`end_thread`** control action added to the control task (replaces
   `EndThread`); **`CancelRun`** (unsigned) removed in favour of `cancel_run`.
7. **Last R3 task:** remove the legacy run-token path and `authn.RunClaims`
   from the gateway once signed approvals, controls and watch are in.
8. **Conformance:** NAM-1 removed from the mapping; ids otherwise unchanged.

## 9a. Capability behaviour

**(1) Approvals without `signals` and/or `landing`.**
- The **in-run wait** works for every app: the app learns of a pending
  approval from `WatchRun`'s `approval.requested` event (live view) and from
  `GetRunStatus` (`awaiting_approval`, no content), and answers with a signed
  `app-approval+jwt`.
- **Holding** (pausing up to `approval_hold_seconds`, §9a of the contract)
  needs **both** `signals` and `landing`: without them the app could never
  learn that the run was held or resolved. For an app missing either, the
  runtime treats `approval_hold_seconds` as 0: an unanswered approval times
  out and the tool call is refused (fails closed); the run is never held.
- An app that wants **no approvals at all** sets `approval_wait_seconds` to 0:
  a tool that needs approval is refused at once with the declared code
  `approval_unavailable`.
- Why: nothing is lost silently. Without the capabilities a held run would
  need, a missed approval can only ever **refuse** the action, never leave it
  waiting unseen or run it.

**(2) Capability changes while threads are live.** Capabilities are
snapshotted into the thread record at `CreateThread`.
- Turning a capability **off** on the issuer entry is a tightening (like
  §2.8) and applies **at once** to live threads:
  - `connections`: credentials stop being injected at the next tool call;
  - `signals`: delivery stops; pending signals are dropped, counted and
    audited;
  - held runs of that app expire at their hold end without continuation
    (`approval_resolved` can no longer be pushed; the app's own deadline
    handles it); the other capabilities likewise stop being called from the
    next step.
- Turning a capability **on** applies to **new threads only**.
- Each case has a test in the migration plan (Task 2b).

**(3) Built-in defaults store no tenant data.** The `context` default is
caller-sent history (the runtime stores nothing beyond the run as today); the
`memory` default is none; the `skills` default reads static per-app
directories configured by the operator (not tenant content). There is nothing
new to seal or shred.

**(4) Cut-over is a hard cut.** Kin is not live and its signer (P4) is not
built, so there is no drain window. From migration Task 1, old `kin-…` `typ`
values are refused (`unauthenticated`, identical to an unknown `typ`). Dev
data is reset with `mise run dev:reset`.

## 10. Decisions

| Decision | Choice | Why |
|---|---|---|
| Mode switch | per-app capability flags, not a deployment flag | one deployment serves several apps; one code path |
| Aliases | none | nothing deployed uses the old names; aliases are permanent debt |
| Protocol name | `app-runtime-v1` | names the relationship, not an app |
| Thread-key prefix | `at_` | neutral; same derivation |
| Packages | `appauth`, `appclient`, `appfake` | they implement the protocol |
| Unsigned RPCs | removed (`CancelRun`, `EndThread`, `GetArtifact`) | one authentication model |
| History without `context` | signed digest in the message token | keeps the message signed end to end |

## 11. Left to the builder

- Exact Go interface names per capability and their default implementations.
- The `artctl` UX for the new signed flows.
- Migration order details inside each task.
