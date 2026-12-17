# Tenant Separation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make every address the runtime builds from a tenant (Restate keys, sandbox ids, buckets, KEK names, audit subjects, controls keys, run ownership, replay keys) derive from (issuer, tenant), so two apps with the same tenant id can never share or reach each other's data.

**Architecture:** A new `internal/tenancy` package defines a typed `Key` (`tn_` + 32 hex of sha256 over ("tenant", iss, tenant)). Every address builder takes a `tenancy.Key` instead of a string, so passing a raw tenant id no longer compiles. The gateway derives the key from the verified `iss` on both paths (Kin and run token) and carries it next to the raw tenant, which stays only in claims (tool and call tokens).

**Tech Stack:** Go, Restate Go SDK, NATS JetStream (object store, KV, streams), keyring/seal (`internal/keyring`, `internal/seal`).

**Spec:** `docs/specs/2026-12-17-multi-app-design.md` §4

## Global Constraints

- `tenancy.KeyFor(iss, tenant)` = `"tn_" + lowercase hex(sha256("tenant" ‖ 0x00 ‖ iss ‖ 0x00 ‖ tenant))[:32]`: 35 characters, always `natsx.ValidID`-safe.
- The raw tenant id never becomes a Restate key, NATS subject, bucket name, KV key or KEK name. It stays only inside claims (tool tokens, Kin call tokens) and in the Kin settings documents.
- Neither the raw tenant nor the tenant key appears in telemetry (contract §15; observability design). Existing telemetry rules are unchanged.
- Kin threads keep `kt_` (`kinauth.InternalThreadID`). Their Restate key becomes `<tenant key>/<kt_ id>`.
- Every address builder takes `tenancy.Key`, not `string`. Converting a string to `tenancy.Key` is allowed only inside `internal/tenancy` and in tests: `tenancy.KeyFor` is the only constructor, plus `tenancy.ParseKey` for values read back from storage, which validates the format.
- No migration: dev data is reset (`mise run dev:reset`). No dual reads.
- Go only through mise (`mise exec -- go test ...`), tests without `-short` before claiming a pass, `mise run check` green. Keep each file edit small.
- No new dependencies.

## Review Focus

1. Two issuers, same tenant id, same thread id: must be two Threads, two sandboxes, two buckets, two KEKs. Test: Task 2 `TestSameTenantTwoIssuersSeparateThreads`, Task 3 `TestWorkspaceBucketPerIssuer`.
2. A caller of issuer B with tenant `t1` asking for issuer A's run (WatchRun, CancelRun, Approve, GetArtifact): must be NotFound, identical to an absent run. Test: Task 4 `TestRunOwnershipAcrossIssuers`.
3. A value read back from storage (event, KV key) that isn't a well-formed key: must be refused, never used as an address. Test: Task 1 `TestParseKeyRefusesMalformed`.
4. An operator stop for (issuer A, t1) must not stop (issuer B, t1). Test: Task 5 `TestTenantStopIsPerIssuer`.
5. Issuer B reusing issuer A's run-token jti must not be refused as a replay, and A's jti can't be burned by B. Test: Task 5 `TestReplayKeysPerIssuer`.

---

### Task 1: `internal/tenancy`

**Files:**
- Create: `internal/tenancy/tenancy.go`, `internal/tenancy/tenancy_test.go`

**Interfaces:**
- Produces: `type Key string`; `func KeyFor(iss, tenant string) Key`; `func ParseKey(s string) (Key, error)` (accepts only `^tn_[0-9a-f]{32}$`); `func (k Key) String() string`; `type IssuerKey string`; `func IssuerKeyFor(iss string) IssuerKey` = `"ap_" + hex(sha256("issuer" ‖ 0x00 ‖ iss))[:32]`; `func ParseIssuerKey(s string) (IssuerKey, error)`.

- [ ] **Step 1: Write the failing tests**
  - `TestKeyForStable`: the same (iss, tenant) gives the same key across calls; it matches `^tn_[0-9a-f]{32}$` and `natsx.ValidID`.
  - `TestKeyForSeparatesIssuers`: `KeyFor("https://a", "t1") != KeyFor("https://b", "t1")`.
  - `TestKeyForNoConcatAmbiguity`: `KeyFor("a", "bc") != KeyFor("ab", "c")`.
  - `TestParseKeyRefusesMalformed`: "", "t1", "tn_XYZ", "tn_" + 31 hex, "kt_…", and a key with a trailing newline are all refused.
  - `TestIssuerKeyFor`: stable, `^ap_[0-9a-f]{32}$`, and differs from `KeyFor` for the same string.
- [ ] **Step 2:** Run `mise exec -- go test ./internal/tenancy/ -count=1`. Expected: FAIL (package missing).
- [ ] **Step 3:** Implement as specified in Global Constraints.
- [ ] **Step 4:** Run again. Expected: PASS.
- [ ] **Step 5: Commit** `feat(tenancy): tenant and issuer keys derived from the verified issuer`

### Task 2: Threads, runs and sandboxes keyed by tenant key

**Files:**
- Modify: `internal/apigw/auth.go` (the `caller` gains `tenantKey tenancy.Key`, derived from the verified run token's `iss`), `internal/apigw/kin.go` (3 Restate keys), `internal/apigw/server.go` (2 Restate keys), `internal/agent/thread.go` (`SendInput` gains `TenantKey`), `internal/agent/run.go` (`RunInput.TenantKey`; the 3 Restate keys including `completeThread`), `internal/sandbox/session/session.go` (`SandboxID(tenancy.Key, thread string)`).
- Create: `internal/agent/threadkey.go` (`func ThreadKey(k tenancy.Key, thread string) string`)
- Test: `internal/agent/tenant_separation_integration_test.go`, `internal/apigw/tenant_test.go`

**Interfaces:**
- Consumes: `tenancy.KeyFor`, `tenancy.Key` (Task 1).
- Produces: `agent.ThreadKey(k tenancy.Key, thread string) string` (= `k + "/" + thread`), the only way to build a Thread object key; `RunInput.TenantKey tenancy.Key` (json `tenant_key`); `SendInput.TenantKey`; `session.SandboxID(k tenancy.Key, thread string) string`. `RunInput.Tenant` stays the raw tenant, for claims only.

- [ ] **Step 1: Write the failing tests**
  - `TestSameTenantTwoIssuersSeparateThreads` (integration, Restate from testenv): the Kin path (kinfake issuer, tenant `t1`) and the run-token path (dev issuer, tenant `t1`) each create a thread with the same thread id. They get two different Thread object keys, two runs, and two different `SandboxID`s. A send on one doesn't change the other's state.
  - `TestThreadKeyOnlyFromTenancyKey`: `ThreadKey(tenancy.KeyFor("https://a","t1"), "th")` = `"tn_…/th"`.
  - In `internal/apigw/tenant_test.go`: `TestCallerCarriesTenantKey`. A verified run token yields `caller.tenantKey == tenancy.KeyFor(iss, tenant)`.
- [ ] **Step 2:** Run `mise exec -- go test ./internal/agent/ ./internal/apigw/ -run 'TenantKey|SeparateThreads|ThreadKeyOnly' -count=1`. Expected: FAIL.
- [ ] **Step 3:** Implement. Replace every `tenant + "/" + thread` with `agent.ThreadKey`; derive the key in the interceptor (run-token path) and in `kinSend`, `CreateThread` and `UpdateThreadSettings` (Kin path, from the verified document's `iss`).
- [ ] **Step 4:** Run `mise exec -- go test ./internal/agent/ ./internal/apigw/ ./internal/sandbox/... -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(tenancy): threads, runs and sandboxes keyed by (issuer, tenant)`

### Task 3: Workspace buckets and KEKs per tenant key

**Files:**
- Modify: `internal/natsx/sealed.go` (`WorkspaceBucket(ctx, js, k tenancy.Key, km)`, `WorkspaceKEKID(k tenancy.Key)`), and the callers: `internal/apigw/server.go` (2), `internal/agent/run.go` (1), `internal/sandbox/node/daemon.go` (1), `internal/sandbox/session/session.go` (2); `internal/sandbox/proto/proto.go` (`CreateMsg.Tenant` carries the tenant key; rename the field to `TenantKey`, json `tenant_key`).
- Test: `internal/natsx/sealed_test.go`, `internal/sandbox/session/tenant_test.go`

**Interfaces:**
- Consumes: `tenancy.Key` (Task 1); `RunInput.TenantKey` (Task 2).
- Produces: bucket names `ws-<tenant key>` and KEK ids `agent-runtime-<tenant key>`.

**Avoid conflicts with:** Task 2, which touches the same `run.go`, `server.go` and `session.go`. Start after Task 2 is merged.

- [ ] **Step 1: Write the failing tests**
  - `TestWorkspaceBucketPerIssuer`: for `KeyFor("https://a","t1")` and `KeyFor("https://b","t1")`, two different bucket names and KEK ids. An object put through A's store isn't listable or readable through B's.
  - `TestCreateMsgCarriesTenantKey`: a `CreateMsg` whose `TenantKey` isn't a well-formed key is refused by the node (`tenancy.ParseKey`).
- [ ] **Step 2:** Run `mise exec -- go test ./internal/natsx/ ./internal/sandbox/... -run 'PerIssuer|CarriesTenantKey' -count=1`. Expected: FAIL.
- [ ] **Step 3:** Change the signatures; fix every caller (the compiler finds them).
- [ ] **Step 4:** Run `mise exec -- go test ./internal/natsx/ ./internal/sandbox/... ./internal/apigw/ ./internal/agent/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(tenancy): workspace buckets and KEKs per (issuer, tenant)`

### Task 4: Events, run ownership and audit by tenant key

**Files:**
- Modify: `internal/events/event.go` (`Event.Tenant` becomes `Event.TenantKey tenancy.Key`, json `tenant_key`), `internal/apigw/server.go` (`runTenant` returns a `tenancy.Key` via `tenancy.ParseKey` and compares it with `caller.tenantKey`), `internal/audit/audit.go` (`Subject`, `InputSubject` and `ControlSubject` take `tenancy.Key`; record field `TenantKey`), `internal/agent/run.go` and `internal/agent/audit.go` (populate them).
- Test: `internal/apigw/ownership_test.go`, `internal/audit/audit_test.go`

**Interfaces:**
- Consumes: `tenancy.ParseKey` (Task 1), `RunInput.TenantKey` (Task 2).
- Produces: audit subjects `audit.<tenant key>.{run,input,control}`.

**Avoid conflicts with:** Task 3 (`server.go`, `run.go`). Start after Task 3 is merged.

- [ ] **Step 1: Write the failing tests**
  - `TestRunOwnershipAcrossIssuers`: a run started by (issuer A, t1). A caller with (issuer B, t1) gets NotFound from WatchRun, CancelRun, Approve and GetArtifact, the same answer as for a non-existent run id.
  - `TestRunTenantRefusesMalformedKey`: an event whose `tenant_key` isn't well-formed makes `runTenant` answer Internal, never a match.
  - `TestAuditSubjectsPerIssuer`: records for (A, t1) and (B, t1) land on different subjects.
- [ ] **Step 2:** Run `mise exec -- go test ./internal/apigw/ ./internal/audit/ -run 'Ownership|Malformed|SubjectsPerIssuer' -count=1`. Expected: FAIL.
- [ ] **Step 3:** Implement. Update the NATS dev permissions in `deploy/dev/nats/nats.conf` only if a subject pattern names the tenant position. The `audit.*.run` wildcards still match.
- [ ] **Step 4:** Run `mise exec -- go test ./internal/apigw/ ./internal/audit/ ./internal/events/ ./internal/agent/ -count=1`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(tenancy): events, run ownership and audit by (issuer, tenant)`

### Task 5: Operator controls and replay keys per issuer

**Files:**
- Modify: `internal/controls/controls.go` (`Key(kind, name string, k tenancy.Key)`, and `ParseKey` returns a `tenancy.Key` via `tenancy.ParseKey`), `internal/controls/watcher.go`, `internal/agent/controls.go`, `internal/cli/control/*` (`artctl` resolves `--issuer` and `--tenant` to the key with `tenancy.KeyFor`), `internal/authn/authn.go` (the replay key = `"app:" + hex(sha256(iss ‖ 0x00 ‖ jti))`).
- Test: `internal/controls/controls_test.go`, `internal/authn/authn_test.go`

**Interfaces:**
- Consumes: `tenancy.KeyFor`, `tenancy.ParseKey` (Task 1).

- [ ] **Step 1: Write the failing tests**
  - `TestTenantStopIsPerIssuer`: a stop on `Key(KindTenant, "runs", KeyFor(A,"t1"))` blocks runs of (A, t1) only. A run of (B, t1) proceeds.
  - `TestControlsParseKeyRefusesRawTenant`: the key `tenant.t1.runs` is refused.
  - `TestReplayKeysPerIssuer`: the same jti from issuers A and B are both accepted once; a second use from A is refused.
- [ ] **Step 2:** Run `mise exec -- go test ./internal/controls/ ./internal/authn/ -count=1`. Expected: FAIL.
- [ ] **Step 3:** Implement. `artctl control stop --tenant` now requires `--issuer`, with a clear error without it.
- [ ] **Step 4:** Run again, plus `./internal/cli/... ./internal/agent/`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(tenancy): operator controls and replay keys per issuer`

### Task 6: Dev reset, runbook and the end-to-end isolation proof

**Files:**
- Modify: `mise.toml` (task `dev:reset`), `scripts/dev.sh` (calls the reset when `RESET=1`), `docs/specs/2026-12-15-agent-runtime-design.md` (one paragraph in the tenancy section linking the multi-app design), `README.md` (a runbook line).
- Create: `scripts/dev-reset.sh`; test `internal/apigw/tenant_isolation_e2e_integration_test.go`

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Write the failing test** `TestTenantIsolationEndToEnd` (integration, in-process stack as in `TestKinR1EndToEnd`). Issuer A (kinfake, tenant `t1`) and issuer B (dev run-token issuer, tenant `t1`), same thread id. Assert:
  - each sends a message with a dev file and gets its own run;
  - B can't watch, cancel or approve A's run, or get its artifacts;
  - two buckets and two KEK ids;
  - audit records on two subjects;
  - an operator stop for B leaves A running;
  - no span, log or metric carries `t1`, either tenant key, or A's raw thread id (reuse the observability canary helper if it's merged; otherwise assert on the captured exporters).
- [ ] **Step 2:** Run it. Expected: PASS if Tasks 1–5 are complete; otherwise FAIL names the gap.
- [ ] **Step 3:** Write `scripts/dev-reset.sh`. It stops the dev stack, deletes the `ws-*` object stores, the controls KV and the RUN_EVENTS stream, and resets Restate's state (or its volume). It names exactly what it deletes, and refuses to run unless `RUNTIME_ENV` is empty or `dev`.
- [ ] **Step 4:** Run `mise run check`. Expected: exit 0.
- [ ] **Step 5: Commit** `test(tenancy): end-to-end isolation of two issuers with the same tenant id; dev reset`

## Self-review notes

- Every row of the spec §4 table maps to a task: Restate keys → T2; sandbox id → T2; buckets and KEK → T3; audit and ownership → T4; controls and replay → T5.
- Typed keys make a missed call site a compile error, not a review finding.
- Tasks 2 → 3 → 4 run in sequence (shared files). Task 5 can run in parallel with Task 3. Task 6 is last.
