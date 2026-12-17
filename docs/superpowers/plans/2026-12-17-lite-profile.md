# App Defaults, Quotas and Developer Experience (formerly: Lite Profile) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.


> **Revised 2026-12-17 for the one-protocol design** (`docs/specs/2026-12-17-one-protocol-design.md`). There is no lite profile: every app uses one protocol, and an app without a capability gets the built-in default. This plan now covers only **the built-in default per capability, quotas, usage, client libraries, the guide and a reference app**. Tasks 1–4 are **removed** (their work moved to `2026-12-17-one-protocol-migration.md` and the R3 delta). Tasks 5–6 stay. Tasks 7 and 9 are **changed** as noted. Task 8 stays. New Task 10 adds the defaults for the remaining capabilities. Where the text below says "lite issuer", read "an app without the capability"; where it says `kin-…`/`kinauth`, read `app-…`/`appauth`.

**Goal (revised):** the built-in default per capability, per-app quotas and usage records, the TypeScript client, the guide and a reference app. **Original goal, kept for history:** Let several apps use one runtime: a per-issuer registry with a `home` or `lite` profile, the lite profile as a supported integration (today's run-token path), per-app quotas, usage records and skill directories, neutral token names (behind Kin's agreement), and the developer experience (TypeScript client, guide, reference app).

**Architecture:** One issuer registry file (`ISSUERS_FILE`, formerly `KIN_ISSUERS_FILE`) lists every app with its profile. Home issuers keep the Kin-contract verification (`internal/kinauth`). Lite issuers get one `authn.Verifier` each. The gateway picks the verifier from the token's issuer entry; the token never chooses its profile. Tenant separation (`2026-12-17-tenant-separation.md`) is a prerequisite.

**Tech Stack:** Go, Connect, `buf` (with `@bufbuild/protoc-gen-es` for TypeScript), NATS KV (quotas), NATS JetStream (usage records).

**Spec:** `docs/specs/2026-12-17-multi-app-design.md`

## Global Constraints

- Prerequisite: every task of `2026-12-17-tenant-separation.md` is merged (`tenancy.Key`, `tenancy.IssuerKey`).
- The profile is a property of the issuer entry: `home` or `lite`. A token or document can never select or change it. An entry without `profile` is refused.
- A lite run token carries header `typ: app-run+jwt` (required for every lite issuer), plus today's claims and checks (`authn.RunClaims`, ≤ 15 min, replay per issuer).
- Lite issuers never receive a call from the runtime. There is no call-token audience for them.
- Production refuses: a dev issuer; a home entry without `client_cert_sha256`; a plain-http JWKS URL that isn't loopback; an entry without `profile`.
- Quotas and usage are keyed by `tenancy.IssuerKey` and `tenancy.Key`, never the raw `iss` or tenant. No issuer, tenant or app id in telemetry (contract §15).
- The neutral names `app-thread-settings+jwt`, `app-message+jwt`, `app-approval+jwt`, `app-control+jwt`, `app-connect+jwt`, `app-connect-confirm+jwt`, `app-connection+jwt` and `app-job+jwt` are added **only after Kin agrees** (Task 4). Until then the registry accepts exactly the contract's `kin-…` names for home issuers.
- New modules pinned to a release at least 2 weeks old, recorded in the commit message. TypeScript tooling runs only through mise.
- Go only through mise; tests without `-short`; `mise run check` green. Keep file edits small.

## Review Focus

1. A lite token presented to the home APIs (CreateThread, ApplyKinControl, an `Approve` with `kin_approval`), or a home message token on a lite path: refused, with the same error as an unknown issuer. Test: Task 3 `TestProfileIsFixedPerIssuer`.
2. App B naming a skill that exists only in app A's directory: refused, and absent from B's prompt. Test: Task 7 `TestLiteSkillsPerApp`.
3. A burst from app A must not consume app B's quota. Test: Task 5 `TestQuotaPerApp`.
4. A thread created by issuer A addressed with issuer B's token: refused. The thread is bound to its issuer. Test: Task 3 `TestThreadBoundToIssuer`.
5. The reference app run against a fresh dev stack, from the guide only: it must work as documented. Test: Task 9 `TestLiteReferenceApp`.

---

### Task 1: One issuer registry with profiles

> **REMOVED:** moved to the migration plan, Task 2 (issuer entry with capabilities).


**Files:**
- Modify: `internal/kinauth/registry.go` (the `Issuer` gains `Profile` (`home`|`lite`), `Quotas`, `SkillsDirs`; the loader accepts `ISSUERS_FILE`, and `KIN_ISSUERS_FILE` as a deprecated alias), `cmd/apigw/main.go`, `deploy/dev/kin-issuers.yaml` → `deploy/dev/issuers.yaml` (the Kin dev entry plus a lite dev entry for the dev issuer), `scripts/dev.sh`.
- Test: `internal/kinauth/registry_profile_test.go`

**Interfaces:**
- Produces: `type Profile string` (`ProfileHome`, `ProfileLite`); `Issuer.Profile`; `Issuer.Quotas {RunsPerMinute, ConcurrentRuns, Sandboxes int}`; `Issuer.SkillsDirs []string`; `func (r *Registry) Lookup(iss string) (Issuer, bool)`.

- [ ] **Step 1: Write the failing tests**
  - `TestRegistryRequiresProfile`;
  - `TestRegistryProductionRefusals` (each production refusal in Global Constraints);
  - `TestRegistryLiteEntry` (it loads, and `Lookup` returns `ProfileLite`);
  - `TestKinIssuersFileAlias`.
- [ ] **Step 2:** Run `mise exec -- go test ./internal/kinauth/ -run Registry -count=1`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `mise exec -- go test ./internal/kinauth/ ./cmd/apigw/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(issuers): one registry with home and lite profiles`

### Task 2: Lite verification per issuer

> **REMOVED:** there is no lite verifier; every app signs app-… objects (migration plan Task 1, R3 delta 7 removes the run-token path).


**Files:**
- Modify: `internal/authn/authn.go` (`NewVerifier` per issuer; require header `typ: app-run+jwt`), `internal/apigw/auth.go` and `internal/apigw/server.go` (choose the verifier by the issuer entry), `cmd/apigw/main.go` (build one verifier per lite entry; `APP_ISSUER` and `APP_JWKS_URL` become a deprecated single lite entry in dev only), `cmd/devissuer/main.go` (sign `typ: app-run+jwt`), `internal/cli/chat` if it builds run tokens.
- Test: `internal/apigw/lite_multi_test.go`

**Interfaces:**
- Consumes: `Registry.Lookup`, `ProfileLite` (Task 1); `tenancy.KeyFor` (tenant separation).
- Produces: `caller.issuer tenancy.IssuerKey`.

- [ ] **Step 1: Write the failing tests**
  - `TestTwoLiteIssuers`: two lite issuers with their own keys each send a message. Each token verifies only against its own issuer's JWKS.
  - `TestLiteTokenNeedsTyp`: a token without `typ: app-run+jwt` is refused.
  - `TestUnknownIssuerRefused`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `mise exec -- go test ./internal/apigw/ ./internal/authn/ ./cmd/... -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(apigw): lite run tokens verified per issuer`

### Task 3: Profile enforcement and threads bound to their issuer

> **REMOVED:** no profiles to enforce. Binding a thread to its issuer is already done by tenant separation and the thread key (issuer, thread).


**Files:**
- Modify: `internal/apigw/server.go`, `internal/apigw/kin.go` (refuse a lite issuer on the home APIs: `CreateThread`, `UpdateThreadSettings`, `ApplyKinControl`, `Approve.kin_approval`, `SendMessage.continuation`; refuse a home issuer on run-token paths), `internal/agent/thread.go` (the Thread state records the `IssuerKey` on first use; any later call with another issuer key is refused).
- Test: `internal/apigw/profile_test.go`, `internal/agent/thread_issuer_integration_test.go`

**Interfaces:**
- Consumes: `caller.issuer` (Task 2), `Issuer.Profile` (Task 1).

- [ ] **Step 1: Write the failing tests**
  - `TestProfileIsFixedPerIssuer`: a lite token on each home API, and a home message token on each lite path, is refused with the same code and message as an unknown issuer (Unauthenticated).
  - `TestThreadBoundToIssuer`: a thread created by issuer A, addressed by issuer B with the same tenant and thread id, lands on a different Thread (tenant separation) and never sees A's state. Directly calling A's Thread object with B's issuer key is refused.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `mise exec -- go test ./internal/apigw/ ./internal/agent/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(apigw): profiles enforced per issuer; threads bound to their issuer`

### Task 4: Neutral token names (WAITS for Kin's agreement on addendum N-1)

> **REMOVED:** neutral names without aliases are migration plan Task 1.


**Files:**
- Modify: `internal/kinauth/jws.go` and `registry.go` (an alias table: each neutral name ↔ its `kin-…` name, both mapped to one object type; the endpoint check compares object types), `docs/contracts/kin-skills-v1/README.md` (addendum N-1, as agreed), `docs/contracts/kin-skills-v1/conformance/tests.yaml` and `.json` (new IDs NAME-1, NAME-2).
- Test: `internal/kinauth/names_test.go`

**Interfaces:**
- Produces: `func ObjectTypeOf(typ string) (ObjectType, bool)`.

- [ ] **Step 1: Write the failing tests**
  - `TestNeutralAndKinNamesAreAliases`: for each pair, both names verify as the same object type when the issuer lists them.
  - `TestAliasCannotCrossTypes`: `app-message+jwt` where a settings document is expected is refused.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement. Do not merge before the contract addendum is merged.
- [ ] **Step 4:** Run `mise exec -- go test ./internal/kinauth/ ./internal/conformance/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(kinauth): neutral app-… names with kin-… aliases (addendum N-1)`

### Task 5: Quotas per app

**Files:**
- Create: `internal/quota/quota.go`, `internal/quota/quota_test.go`
- Modify: `internal/apigw/server.go` and `kin.go` (check before starting a run), `internal/sandbox/session/session.go` (the sandbox quota at assignment).

**Interfaces:**
- Consumes: `Issuer.Quotas` (Task 1), `tenancy.IssuerKey`.
- Produces: `type Limiter interface { AllowRun(ctx, tenancy.IssuerKey) (retryAfter time.Duration, err error); Acquire(ctx, tenancy.IssuerKey, kind string) (release func(), err error) }`, NATS-KV-backed (`quota.<issuer key>.<kind>`).

- [ ] **Step 1: Write the failing tests**
  - `TestQuotaPerApp`: app A over its `runs_per_minute` gets `resource_exhausted` with a `Retry-After`; app B is unaffected.
  - `TestConcurrentRunsReleased`: a finished run releases its slot.
  - `TestQuotaAcrossGateways`: two gateway instances share the count.
- [ ] **Step 2:** Run `mise exec -- go test ./internal/quota/ -count=1`. Expected: FAIL.
- [ ] **Step 3:** Implement. A KV failure fails closed (refuse) for runs.
- [ ] **Step 4:** Run `mise exec -- go test ./internal/quota/ ./internal/apigw/ ./internal/sandbox/... -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(quota): per-app run and sandbox quotas`

### Task 6: Usage records and the issuer on audit

**Files:**
- Create: `internal/usage/usage.go`, `internal/usage/usage_test.go`
- Modify: `internal/agent/run.go` (publish one usage record per finished run), `internal/audit/audit.go` (records carry `IssuerKey`), `deploy/dev/nats/nats.conf` (permission for `usage.>`; a stream `USAGE` in the existing stream setup).

**Interfaces:**
- Produces: `type Record struct { Issuer tenancy.IssuerKey; Tenant tenancy.Key; Run string; ModelCalls, InputTokens, OutputTokens int64; SandboxSeconds float64; Outcome string }` on subject `usage.<issuer key>.<tenant key>`, with Nats-Msg-Id `usage/<run>`.

- [ ] **Step 1: Write the failing tests**
  - `TestUsageRecordPerRun`: one record per run; replay doesn't duplicate it; it carries no content.
  - `TestAuditCarriesIssuerKey`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `mise exec -- go test ./internal/usage/ ./internal/agent/ ./internal/audit/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(usage): per-run usage records per app and tenant`

### Task 7: Skills for lite apps

> **CHANGED:** this is the built-in default of the `skills` capability: an app without `skills` uses its `skills_dir`. Read `Issuer.SkillsDirs` as `Issuer.SkillsDir` from the issuer entry; no profile check.


**Files:**
- Modify: `internal/skills/dirs.go` (load skill sets per issuer from `Issuer.SkillsDirs`), the run start in `internal/agent/run.go` (a lite run's skills are resolved only within its issuer's set, by name and skill hash v1), `cmd/runtime/main.go`.
- Test: `internal/skills/perapp_test.go`

**Interfaces:**
- Consumes: `Issuer.SkillsDirs` (Task 1), `skillhash.FromDir` (merged).
- Produces: `func (s *Sets) For(issuer tenancy.IssuerKey) (*Source, bool)`.

- [ ] **Step 1: Write the failing tests**
  - `TestLiteSkillsPerApp`: app B naming a skill present only in A's directory gets it refused, and it's absent from B's system prompt.
  - `TestLiteSkillHashMismatchRefused`: a `skills` claim whose hash differs from the directory's skill hash v1 is refused.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement. The global `SKILLS_DIR` stays as the dev default for the dev lite entry only.
- [ ] **Step 4:** Run `mise exec -- go test ./internal/skills/ ./internal/agent/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(skills): runtime-managed skill directories per lite app`

### Task 8: Generated TypeScript client

**Files:**
- Modify: `buf.gen.yaml` (a target `gen/ts` with `@bufbuild/protoc-gen-es`, pinned), `mise.toml` (node/pnpm pinned if needed; `generate` covers TS; `generate-check` covers `gen/ts`), `.gitignore` if needed.
- Create: `gen/ts/package.json` (name `@laenenai/agent-runtime-client`, private, pinned deps `@bufbuild/protobuf`, `@connectrpc/connect`), `gen/ts/README.md`.

- [ ] **Step 1:** Add a check to `generate-check` that fails when `gen/ts` is stale. Expected to fail before generation.
- [ ] **Step 2:** Configure, run `mise run generate`, and commit the generated code.
- [ ] **Step 3:** Run `mise run check`. Expected: exit 0.
- [ ] **Step 4: Commit** `feat(clients): generated TypeScript client`

### Task 9: Guide and lite reference app

> **CHANGED:** the reference app is "an app with no capabilities": it signs app-thread-settings, app-message (with the history digest), app-approval, app-control and app-watch objects with its own key, and gets results through WatchRun and an output grant. No run token, no GetArtifact.


**Files:**
- Create: `examples/lite-app/main.go` (signs run tokens with its own Ed25519 key, serves `/.well-known/jwks.json`, sends a message with history and an input file, streams `WatchRun`, fetches the artifact), `examples/lite-app/README.md`, `internal/apigw/lite_reference_integration_test.go`
- Modify: `docs/api/guide.md` (the "Integrate your app" chapter), `mise.toml` (`example:lite`), `deploy/dev/issuers.yaml` (an entry for the example app on loopback).

- [ ] **Step 1: Write the failing test** `TestLiteReferenceApp`. It runs the example's client code (importable package `examples/lite-app/liteapp`) against an in-process gateway, with the example registered as a lite issuer. It asserts a final run, a streamed answer and a fetched artifact.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** Write the example and the guide chapter. The guide covers:
  - the issuer entry, the run-token claims and lifetime, jti and replay;
  - `SendMessage` with history, `WatchRun`, `GetArtifact`, `Approve`;
  - input files and output grants;
  - errors, quotas, and when to choose home.
- [ ] **Step 4:** Run `mise exec -- go test ./internal/apigw/ -run TestLiteReferenceApp -count=1`, then `mise run check`. Expected: PASS, exit 0.
- [ ] **Step 5: Commit** `docs(api): integrate-your-app guide and a lite reference app`

### Task 10: Built-in defaults for the other capabilities (NEW)

**Files:**
- Modify: `internal/appauth/registry.go` (capability lookup), `internal/agent/run.go` and the tool registry (memory/data tools offered only with `memory`; landing only with `landing`; signals only with `signals`; jobs and connections refused without their capability), with a test per capability: `TestCapabilityDefaultsWhenOff` (each capability off → its default; no call to an app endpoint is ever made), `TestCapabilityOnUsesApp` (on → the app's endpoint with the configured audience).

## Order

- Tasks 1 → 2 → 3 in sequence.
- Task 4 waits for Kin.
- Tasks 5, 6 and 7 can run in parallel after Task 3, but each touches `run.go` or `server.go`, so merge one at a time.
- Task 8 is independent and can start any time.
- Task 9 is last.
