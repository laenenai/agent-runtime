# Multiple apps on one runtime: design

- **Date:** 2026-12-17
- **Status:** Direction approved by the owner (2026-12-17): keep the lite
  profile, fix tenant separation, and do all six items below. **Design
  approved by the owner 2026-12-17.** The generic names (§5) are agreed by
  the Kin lead (contract addendum N-1) with three conditions: aliases are per
  issuer (kin-… names only from Kin's entry); one object type per endpoint
  stays strict across aliases; and the issuer is part of every
  runtime-internal key that holds tenant data (threads, runs, sandboxes,
  workspaces and KEKs, events and run ownership, audit, approvals, controls,
  connections, jobs and the replay store).
- **Related:** contract `docs/contracts/kin-skills-v1/` (§2.2 issuers and
  deployment ids, §15 telemetry); `docs/specs/2026-12-17-observability-design.md`;
  `docs/specs/2026-12-16-content-service-design.md`; roadmap
  `docs/superpowers/plans/2026-12-16-kin-runtime-roadmap.md`.

## 1. Intent

Kin is the first app on the runtime, not the only one. A second app must be
able to use the runtime without building everything Kin builds, and without
any way to see or affect another app's data. The current code has one real
gap here. A tenant id becomes a key, a subject and a bucket name exactly as
the app sent it, so two apps that both have a tenant `t1` would share
threads, workspaces, encryption keys, audit subjects and run ownership.

**Goals**
- Two integration profiles, chosen per issuer: **home** (Kin's, the full
  contract) and **lite** (minimal).
- Tenant separation by construction: every key, subject and bucket is
  derived from (issuer, tenant), never from the raw tenant id.
- Neutral token names (`app-…+jwt`), with Kin's `kin-…` names accepted as
  aliases.
- Onboarding an app is configuration (an issuer entry), not code.
- Skills for lite apps without a skill registry of their own.
- An app developer can integrate from the docs, generated clients and a
  reference app.

**Non-goals**
- A self-service app console or billing. Operators onboard apps by
  configuration.
- Changing the home profile's contract beyond the names.
- The shared skill registry or content service (a later option, §7).

**Anti-goals** (a failure even if it works)
- Any read, write, stop, watch or erasure that crosses from one issuer's
  tenant to another's, including through a guessed or colliding id.
- A raw tenant id as a Restate key, NATS subject, bucket name, KV key,
  encryption-key name, or in telemetry (contract §15).
- A lite app being able to call home-profile APIs, or the reverse.

## 2. Approaches

| | Approach | Trade-off |
|---|---|---|
| A | **Profiles per issuer, plus derived tenant keys** (chosen) | One registry and one verifier per profile. The keying fix is mechanical and testable. |
| B | One profile only, with every app implementing Kin's home APIs | Simplest runtime, but too heavy for a small app. Rejected: this is the reason for the lite profile. |
| C | A separate runtime deployment per app | Hard isolation, but operating 12 bare-metal nodes per app doesn't scale and wastes sandbox capacity. Kept as an option for an app that requires it (deployment ids already allow it). |

## 3. Profiles

> **Superseded (2026-12-17)** by `docs/specs/2026-12-17-one-protocol-design.md`: there are no profiles; every app uses one protocol with optional capabilities, and neutral names have no aliases. Kept for history.


Each issuer entry in the registry names its `profile`.

| | **home** (Kin) | **lite** |
|---|---|---|
| App signs | thread settings, message tokens, approvals, controls (contract §2–§10) | one **run token** per message (today's `authn.RunClaims`: sub, tenant, space, thread, roles, skills, label, jti, ≤ 15 min), with header `typ: app-run+jwt`. This is the runtime's own lite API, not part of Kin's contract |
| History | runtime fetches it (`GetRunContext`, R4) | the app sends it in `SendMessage.messages` |
| Skills | from the app's registry (`SkillDelivery`, R2) | from runtime-managed directories per app (§7) |
| Files | `GetFileLink`, output grants (§12a) | `input_files` (presigned GET) and output grants, as today |
| Approvals | Kin-signed commands (§9) | `Approve` with the app's run token and the approver role in it (today's path) |
| Controls | Kin-signed commands (§10) | operator controls only |
| Results | `LandRun`, events | `WatchRun` events and `GetArtifact` |
| Memory, conversation, landing | yes | no |
| Runtime calls the app back | yes (call tokens) | **never** |

- **Selection:** the gateway reads the token's unverified `iss`, looks up the
  issuer entry, and verifies with that entry's profile. An issuer has exactly
  one profile. A home issuer's token is refused on lite-only paths and the
  reverse: the profile is fixed per issuer, never chosen by the token.
- **Lite verifier:** `authn.Verifier` today supports one app (`APP_ISSUER`,
  `APP_JWKS_URL`). It becomes one verifier per lite issuer entry, keeping
  every existing check (alg allow-list, aud, lifetime, `natsx.ValidID`,
  replay).
- **Replay keys:** lite jtis are keyed `app:<sha256(iss ‖ 0x00 ‖ jti)>`, so
  one app can't burn another's jti (today the raw jti is the key).
- **The Kin-thread guard** (legacy tokens can't reach `kt_` threads) stays,
  and is generalised: a thread belongs to exactly one issuer and one profile.

## 4. Tenant separation

> Still current: tenant separation is unchanged by the one-protocol design.

**The tenant key**

```
tenant_key = "tn_" + lowercase hex(sha256("tenant" ‖ 0x00 ‖ iss ‖ 0x00 ‖ tenant))[:32]
```

It is 35 characters and always `natsx.ValidID`-safe. The issuer is the
verified `iss` of the token or document. Kin threads keep `kt_` (which
already includes `iss`).

**Rules**
- Every place a tenant becomes a key, subject, bucket or key name uses
  `tenant_key`. The raw tenant id stays only inside claims (it is needed for
  tool tokens and audit content) and never becomes an address.
- Events and audit records carry `tenant_key`, not the raw tenant. Run
  ownership (`runTenant`) compares `tenant_key`s, so a caller of one issuer
  can never watch, cancel or approve another issuer's run with the same
  tenant id.
- Encryption: the workspace KEK becomes `agent-runtime-<tenant_key>`, so two
  apps never share a KEK, and erasing one issuer's tenant can't touch
  another's.
- Telemetry: no change. Neither the raw tenant nor `tenant_key` appears
  (contract §15).
- Operator controls keyed by tenant (`tenant.<tenant>.runs`) take the
  `tenant_key`; `artctl` resolves (issuer, tenant) to the key.

**Where a tenant becomes an address today** (all to change):

| Kind | Where | Count |
|---|---|---|
| Restate Thread object key `tenant/thread` | `apigw/kin.go` (3), `apigw/server.go` (2), `agent/run.go` (3) | 8 call sites |
| Sandbox session id `sha256(tenant/thread)` | `sandbox/session/session.go` | 1 |
| Workspace object-store bucket `ws-<tenant>` | `natsx.WorkspaceBucket`; callers in apigw (2), agent (1), sandbox node (1), session (2) | 1 definition, 6 callers |
| Workspace KEK name `agent-runtime-<tenant>` | `natsx.WorkspaceKEKID` | 1 |
| Audit subjects `audit.<tenant>.{run,input,control}` | `audit.Subject`, `InputSubject`, `ControlSubject` | 3 |
| Controls KV key `tenant.<tenant>.runs` | `controls.Key`, `ParseKey` | 1 pair |
| Run ownership by `Event.Tenant` | `events.Event`, `apigw.runTenant` (3 callers) | 1 field, 3 checks |
| Replay cache key (raw jti, per issuer) | `authn` verifier | 1 |

**Legacy and dev data.** All existing data is dev data: no production
deployment holds tenants yet. The migration is a dev reset (purge the `ws-*`
buckets, controls KV, Restate state and the RUN_EVENTS stream), documented in
the runbook with a `mise run dev:reset`. No dual-read period.

## 5. Generic names (contract proposal, needs Kin's agreement)

> **Superseded (2026-12-17)** by `docs/specs/2026-12-17-one-protocol-design.md`: there are no profiles; every app uses one protocol with optional capabilities, and neutral names have no aliases. Kept for history.


Proposed contract change (kin-skills-v1 addendum N-1, or v2):

> **Neutral `typ` names.** Each signed object has a neutral name:
> `app-thread-settings+jwt`, `app-message+jwt`, `app-approval+jwt`,
> `app-control+jwt`, `app-connect+jwt`, `app-connect-confirm+jwt`,
> `app-connection+jwt`, `app-job+jwt`. An issuer entry lists the names it
> uses. Kin's entry keeps the `kin-…` names, which the runtime accepts as
> aliases of the neutral ones, unchanged and indefinitely; Kin need not
> change its signer. The runtime's own `runtime-call+jwt` (and its job,
> sync and connect variants) and `runtime-tool-context+jwt` are already
> neutral. Each object's claims and rules are unchanged. A name is still
> checked against what the endpoint expects, so an alias can't stand in for
> another object type. The audiences `kin-skills`, `kin-agents`,
> `kin-memory` and `kin-files` are Kin's own and stay; another home app
> names its own audiences in its entry.

Until Kin agrees, the runtime accepts only the names already in the
contract. The registry code is written so the neutral names are one table
entry each (§8, lite plan Task 4).

## 6. App onboarding

An app is onboarded by one issuer entry (`deploy/<env>/issuers.yaml`, today
`kin-issuers.yaml`):

```yaml
- iss: https://app.example
  profile: lite            # or home
  jwks_url: https://app.example/.well-known/jwks.json
  typs: [app-run+jwt]      # lite: the run token; home: the §5 names
  client_cert_sha256: ...  # required in production for home; optional for lite
  quotas: {runs_per_minute: 60, concurrent_runs: 20, sandboxes: 10}
  skills_dir: /var/lib/agent-runtime/skills/app-example   # lite only (§7)
```

- **Deployment id:** shared by every app on a deployment (contract §2.2).
  `aud` binds a token to the deployment, and `iss` to the app.
- **Quotas per app:** enforced at the gateway (runs per minute, concurrent
  runs) and at sandbox assignment (sandboxes). A quota breach answers
  `resource_exhausted` with `Retry-After`. Counters live in NATS KV, keyed
  by the issuer's key (`ap_` + truncated sha256(iss)), never by the raw iss.
- **Per-app audit and usage:** audit records carry the issuer key. A usage
  record per run (model calls, tokens, sandbox seconds) goes to
  `usage.<issuer_key>.<tenant_key>` for metering. It is not telemetry and
  carries no content.
- **Production refusals:** an entry without `profile`, a home entry without
  a client-certificate pin, a dev issuer, or a plain-http JWKS URL
  (loopback excepted only in dev).

## 7. Skills for lite apps

> **Superseded (2026-12-17)** by `docs/specs/2026-12-17-one-protocol-design.md`: there are no profiles; every app uses one protocol with optional capabilities, and neutral names have no aliases. Kept for history.


- **v1:** each lite issuer entry names a runtime-managed `skills_dir`. Only
  the run token's `skills` claim selects from that directory (by name and
  skill hash v1). An app can never reach another app's directory or the
  shared vendored skills, unless the operator lists them for it in
  `skills_dirs`. Skills are hashed with skill hash v1 (§4 of the contract)
  and staged as today.
- **Later:** the shared skill registry / content service (content-service
  design §4) can replace per-app directories. It is not needed for v1.

## 8. Developer experience

> **Superseded (2026-12-17)** by `docs/specs/2026-12-17-one-protocol-design.md`: there are no profiles; every app uses one protocol with optional capabilities, and neutral names have no aliases. Kept for history.


- **Generated clients:**
  - **Go:** from the existing protos (`gen/go`).
  - **TypeScript:** `@connectrpc/connect` and `@bufbuild/protobuf` with
    `buf generate`, a new target in `buf.gen.yaml` under `gen/ts`,
    pinned versions, CI-checked like the Go generation.
- **"Integrate your app" guide** in `docs/api/guide.md` (served at `/docs`),
  covering:
  - the lite profile end to end: the issuer entry, signing a run token
    (claims, lifetime, jti), `SendMessage` with history, `WatchRun`,
    `GetArtifact`, `Approve`, and input files and output grants;
  - errors and quotas;
  - a short "when to choose home" section.
- **Reference app** in `examples/lite-app/`: a minimal Go program (and a
  TypeScript one if cheap) that signs run tokens with its own key, serves its
  JWKS, sends a message with history and streams the run. It runs against
  the dev stack (`mise run example:lite`). It is the conformance proof of
  the lite profile.

## 9. Decisions

1. Profiles per issuer: home and lite. The profile is fixed in the issuer
   entry, never chosen by a token.
2. Lite uses today's run token, unchanged except for per-issuer
   verification and namespaced replay keys.
3. `tenant_key` = `tn_` + 32 hex of sha256 over ("tenant", iss, tenant), used
   for every address. Events, audit and ownership use it.
4. A dev reset, not a migration.
5. Neutral `app-…+jwt` names with `kin-…` aliases: a contract proposal.
6. Onboarding by issuer entry, quotas per app keyed by the issuer key, and
   usage records for metering.
7. Lite skills from per-app runtime-managed directories.
8. DX: generated Go and TS clients, the guide, and a lite reference app as
   the profile's proof.

## 10. Left to the builder

- The exact quota algorithm (a token bucket in KV, or a sliding window).
- Whether `artctl` gets an `apps` command to list issuers and quotas.
- The TypeScript reference app, if the Go one covers the proof.
