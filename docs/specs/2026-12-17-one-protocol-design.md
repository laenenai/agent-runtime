# One protocol, capabilities per app — design

- **Date:** 2026-12-17
- **Status:** **Approved by the owner 2026-12-17 (final, after Kin's review rounds 1–2 and R2-6); agreed by the Kin lead.** §12–§13 override earlier text where they differ.
  app-agnostic; optional capabilities per app; neutral names with **no**
  aliases). The contract rename needs the Kin lead's agreement.
- **Supersedes:** the "profiles" part (§3, §5, and the lite rows of §6–§8) of
  `docs/specs/2026-12-17-multi-app-design.md`. Tenant separation (§4 there)
  stands unchanged.
- **Related:** contract `docs/contracts/app-runtime-v1/` (renamed from
  `kin-skills-v1`, §7 here); observability design (telemetry rules unchanged); R3 plan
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
| Messages | App-signed message token (`app-message+jwt`), context only, one use; inputs digest; the required **`messages` digest** over exactly the request's messages, for every app (§3.1); sent to `threads.v1.ThreadService/SendMessage`. |
| Approvals | App-signed approval commands (`app-approval+jwt`) for **every** app; E-3 idempotency. The role-based approval path is removed. |
| Controls | App-signed control commands (`app-control+jwt`): stop/resume per target, `cancel_run`, `end_thread` (new action, replaces the unsigned `EndThread`, §12.6). **Erasure is core for every app, whatever the capabilities:** `shred` (run and thread), `erase_subject`, `disconnect`, `offboard_tenant` (§12.3). |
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
| `context` | runtime calls the app's `GetRunContext` (history, focus, pinned, `allowed_tools`) and `GetThreadSettings` (the §2.8 fetch when a message token names a newer `settings_version`) | the app sends the full history in `SendMessage.messages`, bound by the message token's `messages` digest and counted at the thread's ceiling label; `allowed_tools` = the issuer's `default_tools` (empty by default), ∩ the skill's tools once a skill is active (§12.4); no settings fetch: the app must push `UpdateThreadSettings` before sending a message with a newer `settings_version`, otherwise the message is refused |
| `skills` | the app's `SkillDelivery` (suggested, status, search, bundle GET) | the runtime's per-app skill directory (`skills_dir`), hash-pinned with skill hash v1 |
| `memory` | `MemoryTools` and `DataTools` call the app | no memory or data tools are offered |
| `landing` | `LandRun` and `GetTranscriptGrant` (the transcript upload is part of landing) | results stay in run events (`WatchRun`) and output grants; no transcript upload |
| `signals` | the runtime pushes `ReportRunSignal` from its outbox | none pushed; the app learns state through `GetRunStatus` and `WatchRun` |
| `connections` | per-person credentials, the broker, connection descriptors, context tokens, and `ReportSecretOutdated` (it concerns connection secrets) | no outside tool credentials; outside tools need none or are not offered |
| `files` (new) | the run reads app files mid-run (`GetFileLink`, C1) and asks the app for upload grants (`GetOutputGrant`, C2) | files only through input links in the message, and outputs only through an output grant passed in `SendMessage`; nothing is fetched or granted mid-run |
| `restore` (new) | the restore sweep reads the app's `ListCommandsSince` (contract §12d.6) | the runtime replays the app's applied commands from its own **command journal**, kept outside the restorable stores (the same mechanism as operator destructions, §12d.6 F7), under the four rules of §12.9 |
| `jobs` | `RunJob` / `ReportJobResult` | no jobs |

### 3.1 Messages digest (every app; changed 2026-12-18, contract §2.4)

> **Changed 2026-12-18 (owner-approved, contract change M-1):** the claim is
> now `messages` and is **required for every app**, computed over exactly the
> messages in the request: the one new message for an app with `context`, the
> full history for an app without it, the empty list for a continuation. A
> token carrying the former `history` claim is refused as an unknown member.
> Apps start runs with `laenenai.agentruntime.threads.v1.ThreadService/SendMessage`.

Every message is signed end to end: the message token carries the required
claim `messages`: `"sha256:" + hex(sha256(JCS({"v":1,"messages":[…]})))` over
exactly the request's messages (the exact form is in contract §2.4). With
`context` that is the one new message (earlier history comes from
`GetRunContext`); without it, the full history the app sends; for a
continuation, the empty list. The 2 KiB token cap still holds (one digest).
(Before 2026-12-18 this was an optional `history` claim, required only
without `context`; that claim is now refused.)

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
      files:       {endpoint: https://kin.example.eu/svc, audience: kin-files}
      restore:     {endpoint: https://kin.example.eu/svc, audience: kin-files}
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

There are **no aliases**: no `kin-…` names in runtime code, constants or tests.
Values an app chooses for itself (audiences, endpoints) are exempt (§12.5). Kin has not built its signer yet (its P4 plan is unwritten), so nothing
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
the runtime only through it: thread settings, message tokens (with the
`messages` digest), approvals, cancel, watch token, and an output grant for `/get`.

## 7. Contract impact

- **Rename (done):** `kin-skills-v1` → **`app-runtime-v1`** (the app ↔
  runtime protocol), now at `docs/contracts/app-runtime-v1/`;
  `docs/contracts/kin-skills-v1/README.md` is a one-paragraph redirect.
  Kin's own protos (`kin/skills/v1`, `kin/agents/v1`, …) are renamed to a
  neutral package (`app.skills.v1`, `app.agents.v1`, …); Kin implements them.
- **§16 simplified:** neutral names only; the alias rules, the per-issuer name
  restrictions and NAM-1 are removed; NAM-2 (one object type per endpoint)
  stays.
- **New:** the capability table (§3), the `messages` claim (§3.1; first an optional `history` claim, changed by M-1), the
  `end_thread` control action, `typs` replaced by capabilities.
- **New declared code:** `approval_unavailable` (an approval needed while the
  thread's `approval_wait_seconds` is 0), and the hold rule of §9a(1): no
  hold without both `signals` and `landing`.
- **Unchanged:** every other rule (§2–§15, and §17 W-1, approved by the owner on 2026-12-18 and merged at `d9d2fbd`), the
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
   (`app.` records stay in the `controls` bucket; `appcancel.` records moved
   to their own `app_cancels` bucket in R3 Task 12a, so the runtime, which
   writes them, never needs write access to `controls`.)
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
  runtime refuses a settings document asking for `approval_hold_seconds > 0`
  (`failed_precondition hold_unavailable`, §12.1). "Treat as 0" applies only
  when a live thread later loses the capability.
- An app that wants **no approvals at all** sets `approval_wait_seconds` to 0:
  a tool that needs approval is refused at once with the declared code
  `approval_unavailable`.
- Why: nothing is lost silently. Without the capabilities a held run would
  need, a missed approval can only ever **refuse** the action, never leave it
  waiting unseen or run it.

**(2) Capability changes while threads are live.** Capabilities are
snapshotted into the thread record at `CreateThread`.
- **Effective capabilities = snapshot ∩ current entry** (§12.2), checked at
  every step, every outbound call and before verifying any signed object.
- **Suspended** (the capability's endpoint or audience changed): no calls to
  it; nothing is destroyed. Held runs keep waiting until their hold end;
  stored credentials are kept but not injected; pending signals and landings
  wait (and are dropped, counted and audited only if their cutoff passes).
- **Removed** (the capability deleted from the entry, confirmed by the
  operator): applies at once to live threads:
  - `connections`: no injection from the next tool call; stored credentials
    destroyed;
  - `signals` or `landing`: every held approval moves `held → expired` at
    once through the outbox object (`Transition`, author `capability_off`);
    pending signals and landings are dropped through the outbox object,
    counted and audited;
  - other capabilities stop being called from the next step.
- Turning a capability **on** applies to **new threads only**. A thread
  created on a node whose registry view was stale keeps the snapshot it got;
  the app detects that through the snapshot `CreateThreadResponse` returns.
- Each case has a test in the migration plan (Task 2b).

**(3) Built-in defaults store no tenant data.** The `context` default is
caller-sent history (the runtime stores nothing beyond the run as today); the
`memory` default is none; the `skills` default reads static per-app
directories configured by the operator (not tenant content). The defaults add
no new store, but without `landing` the run events (8 days) are the only copy
of a conversation, so `shred` (run and thread) is core for every app from the
first version (§12.4).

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

## 12. Revisions after the Kin lead's review (normative)

### 12.1 Approvals and holds
- A settings document with `approval_hold_seconds > 0` for an app lacking
  `signals` or `landing` is **refused** at `CreateThread` and
  `UpdateThreadSettings` with `failed_precondition`, code `hold_unavailable`.
  "Treat as 0" applies only to a live thread whose app later loses a
  capability.
- Without `signals`, the in-run wait depends on the app watching
  (`WatchRun`) or polling `GetRunStatus`. That is acceptable only because a
  missed approval is refused, never run.
- The `approval.requested` event carries the qualified tool name and
  `action_hash` exactly as W-1's signal does, so an app without `signals`
  can recompute the hash.

### 12.2 Effective capabilities and propagation
- **Effective = the thread's snapshot ∩ the current issuer entry.** A changed
  `endpoint` or `audience` **suspends** that capability for live threads (no
  calls, nothing destroyed; see §9a(2)) and applies to new threads as the new
  value. Only an explicit **removal** of the capability is destructive.
  **Removing an issuer entry** stops its live runs at once (reason `policy`)
  and refuses its signed objects; the operator purges its data with
  `offboard_tenant` per tenant.
- **Propagation:** the issuer registry lives in a NATS KV bucket
  (`issuers`, written only by the operator command `artctl issuers apply`
  from `ISSUERS_FILE`; history 1). Every node watches it; a change reaches
  every node within **5 s**. Every run step, every outbound capability call
  **and every verification of a signed object** first reads the entry's
  **generation** from the KV (authoritative), so a stale node never accepts a
  removed issuer or a replaced JWKS, and never uses a suspended or removed
  capability.
- **KV unreachable → fail closed:** signed objects are refused
  (`unavailable`), and running runs stop with reason `registry_unavailable`
  (like `controls_unavailable`).
- **`artctl issuers apply`** prints the diff (entries, capabilities,
  endpoints, audiences) and requires an explicit `--confirm` for any
  capability removal or entry removal; without it, nothing is written.
- `landing` OFF with landings pending: dropped, counted and audited, like
  signals.

### 12.3 Turning a capability OFF mid-run
- **Held runs:** on **removal** of `signals` or `landing` (not on suspension),
  every held approval of that app moves `held → expired` **at once** through
  the run's outbox object
  (W-1's single writer, `Transition`, author `capability_off`). A
  continuation then gets `continuation_expired`; `GetRunStatus` answers
  `ended`.
- **Signal drops** (on removal) go through the outbox object: removal is a
  flag each delivery attempt reads (like the cutoff), and the exclusive
  handler drops; no bulk delete. On suspension, attempts pause and resume.
- **Connections:** an injected credential lives at most until the current
  step's deadline; the next tool call gets none. `disconnect` and stop are the
  immediate cuts.
- **Erasure never depends on a capability:** `shred` (run and thread),
  `erase_subject`, `disconnect` and `offboard_tenant` are **core** and accepted
  whatever the capabilities. Stored per-person credentials are destroyed only
  when `connections` is **removed**, never on an endpoint or audience change.

### 12.4 Defaults
- **`shred` is core from the first version** for every app, keyed
  (issuer, tenant): without `landing` the 8-day run events are the only copy
  of a conversation.
- **`default_tools`:** a per-issuer allow-list, **empty by default** (fail
  closed). Without `context`, `allowed_tools` = `default_tools`; at skill
  activation it is intersected with the skill's tools. It is re-applied to a
  held action on continuation.
- **Caller-sent history counts at the thread's ceiling label:** the run label
  starts at the join of the inputs' labels and the ceiling (the §11.1 interim
  rule), never lower.
- **Skills default:** every tenant of the app sees every skill in its
  `skills_dir`; there is no per-tenant or per-person visibility.
- **Continuations without `context`:** contract §9a.5's live re-check
  (`context_revoked`) is replaced by the app's own re-check before it re-signs
  the approval; `default_tools` is re-applied to the held action.

### 12.5 Cross-app safety
- At load, refuse duplicate `audience`, `jwks_url` (and key thumbprint),
  `client_cert_sha256`, or capability endpoint origin across entries.
- Each capability endpoint's origin must equal the origin of the entry's
  `iss` (a dev-only override exists and is refused in production).
- Runtime call tokens gain an `app` claim (the entry's `iss`), so the
  receiving app checks the token is meant for it.
  **Superseded (2026-12-18, contract change A-1):** `app` is the issuer's app
  key `ap_…`, not the `iss` URL, in every runtime token that carries it;
  see contract §2.5 and Appendix A, Change A-1.
- The §2.6 `act` table is keyed **by scope**, not by audience; one audience
  may not be shared between a runtime-act capability (`context`, `landing`,
  `signals`, `skills`) and a skill- or tool-act one (`memory`,
  `connections`).
- The "no `kin-…` names" rule applies to runtime code and constants; values an
  app chooses (audiences, endpoints) are exempt.

### 12.6 `end_thread`
- Final: cancels running and held runs in W-1 order
  (`approval_resolved{cancelled}` then `run_stopped`, reason `thread_ended`).
- Leaves a **permanent tombstone** keyed (issuer, thread key), holding only
  that key and the end time (no tenant data). It is never expired and survives
  `shred` and `offboard_tenant`, because a settings document has no `exp` or
  `jti` and could otherwise be replayed later. `CreateThread` (including a
  replay), `UpdateThreadSettings` and `SendMessage` answer
  `failed_precondition thread_ended`, and **run start checks it atomically**
  (like an early cancel, §10a.5), so a message accepted just before
  `end_thread` never starts its run.
- A later `resume`, whatever its `seq`, never revives the thread.
- It does not shred; `shred` stays separate.

### 12.7 Renames and cut-over
- W-1 (§17), §10a and §15 are renamed to neutral terms **first**:
  `stopped_by_app`, `cancelled {by: app}`, `ApplyAppControl`,
  `app.agents.v1.RunSignals`, `at_`. This is the migration's first
  deliverable and merges before Kin's P4 S1 vendors the contract.
- `ApproveRequest.kin_approval = 5` → `app_approval = 5`: the binary wire
  format is unchanged, but JSON and Connect field names change.
- Kin's generator annotations (`kin.field`, `kin.method`, `kin.errors`) stay
  Kin's; they are not part of the runtime's names.
- `CreateThreadResponse` returns the capability snapshot, so the app can
  detect a misconfigured entry.

### 12.9 The command journal (the `restore` default; Kin's conditions on R2-6)
- **(a) Content:** only the signed command envelopes the app already sent
  (controls, approvals, settings documents, connection descriptors), exactly
  as received. No message content, no person names; per-person commands carry
  only the app's opaque person id inside the envelope.
- **(b) Sealing:** entries are sealed per tenant, under a DEK wrapped by the
  tenant key's KEK. Entries whose envelope names a person (`disconnect`,
  `erase_subject`, and any connection descriptor or confirm keyed to a person)
  are sealed under a **per-person sub-key** (tenant key, person), so they can
  be erased one person at a time without editing a signed envelope.
- **(c) Retention:** at least the longest supported restore point: the 30-day
  backup retention (contract §12d.6) plus a margin, so **31 days**; older
  entries are deleted.
- **(d) Erasure:** `offboard_tenant` destroys the tenant's journal DEK (the
  KEK is destroyed with the tenant) and deletes the entries; `erase_subject`
  destroys that person's sub-key and deletes the entries sealed under it.
  Signed envelopes are never edited: they are deleted, and crypto-erased by
  the destroyed key in any copy that remains until deletion completes.
- The journal sits outside the restorable stores, so a restore can never bring
  an erased entry back.

### 12.8 Conformance groups

| Group | Cases | Owner |
|---|---|---|
| CAP | CAP-1 a capability without endpoint or audience refused at load; CAP-2 duplicate audience, endpoint origin, JWKS or certificate refused; CAP-3 `app-connect+jwt`/`app-job+jwt` without the capability refused, bytes identical to an unknown typ; CAP-4 no signals pushed without `signals` even when reachable; CAP-5 a hold > 0 refused without `signals`+`landing` (`hold_unavailable`); CAP-6 wait 0 → `approval_unavailable`; CAP-7 OFF mid-run takes effect at the next step or tool call, per capability; CAP-8 ON never reaches an existing thread; CAP-9 after `signals` OFF a held run's continuation gets `continuation_expired` and `GetRunStatus` answers `ended`; CAP-10 an endpoint or audience change acts as OFF; CAP-11 erasure and disconnect accepted after `connections` OFF; CAP-12 a capability endpoint whose origin differs from `iss` refused | migration Tasks 2, 2b, 2c; CAP-9 and CAP-11 complete in R3/R5 |
| HIS | HIS-1 every app's message token carries `messages`; HIS-2 with `context` the digest covers exactly the one new message, earlier messages refused; HIS-3 a digest mismatch refused; HIS-4 every vector in `messages-vectors.json`; HIS-5 a continuation signs the empty-list digest; HIS-6 the token stays ≤ 2 KiB; HIS-7 caller-sent history is labelled at the ceiling; HIS-8 a token with the former `history` claim refused as an unknown member; HIS-9 (side both) for every app, no messages and no continuation refused, and a continuation with messages or input files refused. HIS-5 is side both (the app signs the empty list). HIS-10 (side both) the output grant in `SendMessage` is bound by the `outputs` claim; a grant without the claim, a claim without a grant, or a mismatch is refused. The exact message form is in contract §2.4 | migration Task 4; HIS-1/2/8/9/10 R3 Task 13 |
| END | END-1 running and held runs cancelled with signals in order; END-2 tombstone: `CreateThread` replay, `UpdateThreadSettings`, `SendMessage` refused; END-3 a later `resume` never revives; END-4 another tenant's thread refused; END-5 a re-signed `end_thread` answers `applied` or `stale` | R3 (control task) |
| RM | RM-1 unsigned `CancelRun`, `EndThread`, `GetArtifact` not served; RM-2 `Approve` without `app_approval` → `unauthenticated` for every app; RM-3 every legacy run token refused | R3 delta 7 (last R3 task) |
| CUT | CUT-1 every `kin-*` typ refused, bytes identical to an unknown typ | migration Task 1 |
| TEL | TEL-1 `at` is an allowed key; the only app identity in metric labels is `app` = the issuer entry's registry `name` (changed 2026-12-18 by the owner, contract change T-1; previously no app name at all); never an `iss` URL or an id | migration Task 3; R3 Task 14a |
| JRN | JRN-1 after `offboard_tenant`, the command journal holds no readable entries for that tenant; JRN-2 after `erase_subject`, it holds no readable entries naming that person, and entries of other persons of the tenant stay readable; JRN-3 entries hold only signed envelopes (no message content); JRN-4 entries older than 31 days are gone; JRN-5 a restore replays the journal's commands before the store serves anything | migration Task 2d |

**Pinned messages form (HIS-4).** `messages` (formerly `history`) = `"sha256:"` + lowercase hex of
SHA-256 over the contract's JCS profile (§9.1) of
`{"v":1,"messages":[...]}`, where each message is the proto `Message` in its
canonical JSON with **every field present** and default values written out:
`{"id", "role", "content", "tool_calls":[{"id","name","arguments_json"}],
"tool_call_id", "label"}`; strings are UTF-8, `arguments_json` stays a string
(not parsed), and messages keep request order. Vectors:

```
{"messages":[{"content":"Summarise the attached brief.","id":"m1","label":"","role":"user","tool_call_id":"","tool_calls":[]},{"content":"Here is the summary.","id":"m2","label":"","role":"assistant","tool_call_id":"","tool_calls":[]}],"v":1}
→ sha256:eb764f90119f9c901bf795cac9871f1bb0baf1d27f0c91bb6762964239db107b

{"messages":[],"v":1}
→ sha256:f4c58647ca26dc59ce0cd08d2f55ecf9d9cff4cce9b050e98b7f641d3a16b822
```

More vectors (round 2), all computed with the contract's
`reference/jcs.py`:

```
# assistant tool call, then the tool result (nested key order arguments_json, id, name)
{"messages":[{"content":"What is the weather in Ghent?","id":"m1","label":"internal","role":"user","tool_call_id":"","tool_calls":[]},{"content":"","id":"m2","label":"internal","role":"assistant","tool_call_id":"","tool_calls":[{"arguments_json":"{\"city\":\"Ghent\"}","id":"call_1","name":"weather"}]},{"content":"12°C, light rain","id":"m3","label":"internal","role":"tool","tool_call_id":"call_1","tool_calls":[]}],"v":1}
→ sha256:070f274841b601707e95d890347dae0ee6dbe23969fd7da8a40ca5a4e3894a95

# escapes: " \ \n \t U+0000 U+001F and non-ASCII é (raw UTF-8)
{"messages":[{"content":"Quote \" backslash \\ newline\n tab\t nul\u0000 unit\u001f café","id":"m1","label":"","role":"user","tool_call_id":"","tool_calls":[]}],"v":1}
→ sha256:36bf2f560a60abedf08b1c7c258cc6c51939b5c4d4bfceb8729caf8337ad6797

# non-BMP: U+1F680 and U+1D400, written as raw UTF-8 (4 bytes each), never as surrogate escapes
{"messages":[{"content":"Rocket 🚀 and math 𝐀","id":"m1","label":"","role":"user","tool_call_id":"","tool_calls":[]}],"v":1}
→ sha256:b5e788daf411d2c4544daefb6f02b194362cc0e13541f4de531bd066e20eaefe
```

**`Message.label` in the digest and the run.** `label` is **included** in the
canonical form exactly as sent (a level name, or `""`), so a label cannot be
changed after signing. The thread's ceiling is the **floor**: an empty or lower
label counts as the ceiling; a label above the ceiling is refused
(`label_above_ceiling`); an unknown level is refused (`invalid_argument`).
These vectors are in `conformance/messages-vectors.json` (renamed from `history-vectors.json` on 2026-12-18, plus a `single-new-message` vector).

## 13. Review response (Kin lead, review of `acd0754`)

| # | Finding | Response |
|---|---|---|
| 1 | Hold silently treated as 0; WatchRun dependence; event fields | Accepted: `hold_unavailable` at settings time (§12.1); dependence stated; `approval.requested` carries the qualified tool and `action_hash` as W-1 defines them. |
| 2 | Effective set, endpoint/audience change, entry removal, propagation, `landing` OFF | Accepted: snapshot ∩ current; a change acts as OFF; removal stops runs (`policy`) and is followed by `offboard_tenant`; NATS KV registry with a 5 s bound plus a per-step generation check; pending landings dropped and audited (§12.2). |
| 3 | OFF races: held runs, signal drops, credentials, stranded erasure | Accepted: `held → expired` at once via `Transition` (author `capability_off`); drops through the outbox object; credential lifetime ≤ step deadline; erasure is core and credentials are destroyed on OFF (§12.3). |
| 4 | Defaults: shred, `allowed_tools`, history label, skill visibility | Accepted: `shred` core from v1; `default_tools` empty by default; history at the ceiling; skill visibility stated (§12.4). |
| 5 | Audience confusion and cross-app endpoints | Accepted: uniqueness at load, endpoint origin = `iss` origin, `app` claim in call tokens, act table by scope (§12.5). |
| 6 | No-`kin` rule vs. app-chosen audiences | Accepted: app-chosen values exempt (§12.5). |
| 7 | `end_thread` semantics | Accepted: final, tombstone, W-1 order with `thread_ended`, no revival, no shred (§12.6). |
| 8 | Names pinned in W-1, §10a, §15; `kin_approval` JSON break | Accepted: renamed first as migration Task 1's first deliverable, before Kin's P4 S1; the JSON/Connect break called out (§12.7). |
| 9 | Properties after the rename; lost `context_revoked` without `context` | Accepted: stated, with `default_tools` re-applied (§12.4). |
| 10 | Kin's P4 changes | Noted (Kin side). Confirmed: `kin.field`, `kin.method`, `kin.errors` stay Kin's generator annotations; `CreateThreadResponse` returns the capability snapshot (§12.7); the client certificate is required on every call. |
| 11 | Missing conformance cases | Accepted: CAP, HIS (with the pinned vector), END, RM, CUT, TEL (§12.8). |

## 14. Round 2 response (Kin lead, review of `0c3bc88`)

| # | Finding | Response |
|---|---|---|
| R2-1 | Stale text in §2, §3, §4, §9a(2), §9a(3) | Fixed in place (§2 Controls row, §3 `context` row, §4, §9a(2), §9a(3)); §12 stays as the changelog. |
| R2-2 | The 5 s window | Generation checked before every signed-object verification (§12.2); KV unreachable fails closed (`registry_unavailable`); an endpoint or audience change **suspends** (no calls, nothing destroyed, held runs wait to their hold end) and only an explicit removal is destructive (§9a(2), §12.2–§12.3); `artctl issuers apply` shows the diff and needs `--confirm` for any removal; a stale `CreateThread` snapshot is detectable through the returned snapshot. |
| R2-3 | Tombstone retention | Permanent, keyed (issuer, thread key), no tenant data, survives `shred` and `offboard_tenant`; checked at `CreateThread`, `UpdateThreadSettings`, `SendMessage` and atomically at run start (§12.6). |
| R2-4 | Thin history vectors; `label` | Three more vectors (tool calls, escapes, non-BMP) from `reference/jcs.py`; `label` included as sent, ceiling is the floor, above the ceiling refused, unknown refused (§12.8). |
| R2-6 | Which capability owns each runtime→app call (coordinator clarification) | Every runtime→app call now has an owner, so an app without capabilities receives no callbacks at all: `GetThreadSettings` → `context` (default: the app pushes `UpdateThreadSettings` first, otherwise a newer `settings_version` is refused); `GetTranscriptGrant` → `landing`; `ReportSecretOutdated` → `connections`; **new `files` capability** for `GetFileLink` and `GetOutputGrant` (default: input links and an output grant in the message); **new `restore` capability** for `ListCommandsSince` (default: the runtime's own off-backup command journal). Confirmed by Kin, with four conditions on the `restore` default, now §12.9 (envelopes only, sealed per tenant with per-person sub-keys, 31-day retention, erased by `offboard_tenant` and `erase_subject`) and conformance JRN-1…5. Erasure stays core regardless (§12.3). |
| R2-5 | Kin P4 notes | Recorded for Kin's side: the call-token verifier accepts and checks the `app` claim before the runtime emits it (verifiers before signers); the settings outbox treats `thread_ended` as terminal. **Superseded for the `app` value (2026-12-18, contract change A-1):** `app` is the `ap_` key, not the `iss` URL. |

