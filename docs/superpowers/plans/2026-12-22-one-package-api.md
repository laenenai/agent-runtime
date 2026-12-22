# One-Package Public API Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove the legacy run-token protocol completely and restructure the public API into one app package (`laenenai.agentruntime.v1`) with typed lifecycle verbs, a split operator surface (`laenenai.agentruntime.ops.v1`), and honest guardrails — erratum E-6, owner-signed.

**Architecture:** Nine tasks in dependency order: the operator surface and its certificate auth arrive first (additive, so kill switches never lose an auth path), then the package merge (mechanical), then the legacy deletion, then the typed verbs, then `GetArtifact`'s replacement, then the guardrails, the SDK wrapper surface, the OIDC person path, and the docs re-base. The contract's master files change before or with the `proto/` mirror in every task; the byte-identity copy tests enforce it.

**Tech Stack:** Go, Connect, proto/buf, NATS, Restate, Dex (dev IdP), mise.

**Spec:** `docs/superpowers/specs/2026-12-22-one-package-api-design.md` (all decisions D1–D10; the plan argues from it)

## Global Constraints

- **Contract first:** the master files under `docs/contracts/app-runtime-v1/` change in the same task as their `proto/` mirror; the two stay byte-identical (`proto/contract_copy_test.go` proves it).
- **Signed objects are frozen (D6):** no change to any claim, member, action name, digest profile or vector. `messages`/`outputs` vectors keep passing unchanged.
- Every regen goes through `mise run generate` and the output is committed (`gen/`, `gen/openapi`, `sdk/go/gen`, `sdk/python` gen).
- Go only through mise: `mise exec -- go test ./internal/<pkg>/...`; `mise run fmt && mise run lint` before each commit. Do not run `mise run check` (the lead runs it).
- Tests first; every test from the plan runs before its implementation and fails for the right reason. Never weaken a test.
- Docker-dependent tests skip at run time (`testing.Short()` or a capability check); never build tags.
- No `fmt.Print*`, no `panic` outside `cmd/`; wrapped errors (`%w`); log through `log/slog`; every external id through `natsx.ValidID` before it reaches a subject, bucket or key.
- **No secrets in logs, errors or events** — operator tokens, presigned URLs and signed objects never appear in log lines (D10's rule).
- `buf breaking` is waived for Tasks 2–5's commits (the restructure is intentionally breaking); say so in each commit message. Task 6 wires it into the gate from then on.
- No new dependencies without naming and justifying them in the task's commit (Dex is configuration, not a Go dependency; expect no new Go modules).

## Review Focus

1. **Cross-tenant reach through the merged service:** a caller from issuer A naming issuer B's thread or run answers `not_found`, byte-identical to an absent one — `TestMergedServiceTenantIsolation` (Task 2).
2. **A legacy run token after removal:** every endpoint refuses it `unauthenticated` — `TestLegacyRunTokenRefused` (Task 3, RM-3).
3. **The wrong signed command on a typed endpoint:** a `cancel_run` command posted to `EndThread` (or any action/endpoint mismatch) is refused `invalid_argument`, never applied — `TestTypedEndpointActionMismatch` (Task 4).
4. **No credential in telemetry:** no operator token, presigned URL or signed object in any log line, span attribute or event payload — `TestNoCredentialInLogs` (Task 8).
5. **Digests survive the merge:** the pinned `messages` and `outputs` vectors still pass with zero fixture changes — `TestMessagesVectors` / `TestOutputGrantVectors` re-run green (Task 2).

---

### Task 1: ops.v1 SwitchService with pinned operator certificates (D3, D10 stage 1)

Additive: the operator switches get their own package and auth now, so Task 4 can delete them from the app package without a gap.

**Files:**
- Create: `proto/laenenai/agentruntime/ops/v1/ops.proto`
- Modify: `buf.gen.yaml` (generate the ops package)
- Create: `internal/apigw/operator.go` (+ `internal/apigw/operator_test.go`)
- Modify: `internal/apigw/server.go` (mount `ops.v1.SwitchService`), `internal/apigw/control.go` (handler bodies reused), `cmd/artctl` (`kill`/`resume`/`controls` call the ops endpoints), `deploy/dev/` operator config, `scripts/dev.sh` if it renders one
- Test: `internal/apigw/ops_switch_test.go`

**Interfaces:**
- `ops.proto`: package `laenenai.agentruntime.ops.v1`, `option go_package = "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/ops/v1;opsv1"`. `service SwitchService` with `Stop(StopRequest) returns (StopResponse)`, `Resume`, `List`, messages copied verbatim from `runtime.proto`'s control block (field numbers preserved: `StopRequest`, `StopResponse`, `ResumeRequest`, `ResumeResponse`, `ListRequest`, `ListResponse`, `Switch`). Comments rewritten to say `ops` and `operator` where they said the old service.
- `internal/apigw/operator.go`: `type Operator struct { Name string; ClientCertSHA256 string; PlatformAdmin bool; Tenants []string }`, `func LoadOperators(path string) ([]Operator, error)`, `func operatorAuth(ops []Operator, prod bool, next http.Handler) http.Handler`. Scope checks reuse `control.go`'s existing authorize logic with `Operator` in place of the run-token role caller.
- Auth rules: a client certificate pinned in config is required in production; a loopback peer without a certificate is accepted only when the deployment is not production (the `ListModels` dev rule). devissuer gains no new endpoint.

- [ ] **Step 1: Write failing tests** in `internal/apigw/ops_switch_test.go` and `operator_test.go`: `TestOpsSwitchServiceStopResumeList` (stop → tool refused in a run → resume → allowed, over the ops endpoints); `TestOperatorCertAuth` (pinned cert accepted, wrong cert `unauthenticated`); `TestLoopbackNoCertDevOnly` (loopback no-cert accepted non-production, refused production); `TestOperatorScopeTenantVsPlatform` (a tenant-scoped operator cannot set a global switch, `permission_denied`).
- [ ] **Step 2: Run** `mise exec -- go test ./internal/apigw/...`; expect the new tests FAIL (no ops service).
- [ ] **Step 3: Implement** `ops.proto`, `buf.gen.yaml` entry, `mise run generate`; `operator.go`; mount and handlers; point `artctl kill/resume/controls` at `laenenai.agentruntime.ops.v1.SwitchService/…`.
- [ ] **Step 4: Run** `mise exec -- go test ./internal/apigw/... ./cmd/artctl/...`; expect PASS.
- [ ] **Step 5: Commit** `feat(ops): ops.v1 SwitchService with pinned operator certificates (E-6)`

### Task 2: the package merge — threads.v1 becomes laenenai.agentruntime.v1 (D2)

Mechanical: the app protocol moves into the `v1` package in the contract and the mirror; every in-repo consumer follows. No semantics change.

**Files:**
- Move: `docs/contracts/app-runtime-v1/laenenai/agentruntime/threads/v1/threads.proto` → `docs/contracts/app-runtime-v1/laenenai/agentruntime/v1/threads.proto`; same move under `proto/`
- Modify: both `threads.proto` copies (package `laenenai.agentruntime.v1`; drop the `laenenai/agentruntime/v1/runtime.proto` import — same package now)
- Modify: `docs/contracts/app-runtime-v1/README.md` (§2.2, §2.4, §2.11 call paths `threads.v1` → `v1`; the Files list; any `conformance/tests.yaml` path strings), `proto/contract_copy_test.go`, `proto/modelclass_test.go`, `buf.gen.yaml` + `buf.gen.sdk-go.yaml` + `buf.gen.sdk-python.yaml` (M flag to `Mlaenenai/agentruntime/v1/threads.proto=github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1`, openapi `types` filter to `laenenai.agentruntime.v1`)
- Modify: every Go consumer of the threads gen package (`internal/apigw/*`, `internal/appclient`, `internal/appfake`, `cmd/devissuer`, `cmd/artctl`, `internal/cli`, tests) and the mux path constants (`/laenenai.agentruntime.threads.v1.ThreadService/…` → `/laenenai.agentruntime.v1.ThreadService/…`); `sdk/go/client/client.go`, `sdk/python`'s `client.py`, `sdk/rust/src/client.rs` path strings
- Test: `proto/contract_copy_test.go` now covers both mirrored files

**Interfaces:**
- `contract_copy_test.go`: `var mirrored = []string{"laenenai/agentruntime/v1/threads.proto", "laenenai/agentruntime/v1/runtime.proto"}` — each compared byte-for-byte with `docs/contracts/app-runtime-v1/`.
- `modelclass_test.go` reads `laenenai/agentruntime/v1/threads.proto`.

- [ ] **Step 1: Update the copy and enum tests** to the new paths (they fail: files not moved yet).
- [ ] **Step 2: Run** `mise exec -- go test ./proto/...`; expect FAIL.
- [ ] **Step 3: Move and edit** the files above in both trees; `mise run generate`; fix every consumer; keep `gen/` and both SDK gen trees committed.
- [ ] **Step 4: Run** `mise exec -- go test ./proto/... ./internal/... ./cmd/...` and `mise run fmt && mise run lint`; expect PASS — including `TestMessagesVectors`/`TestOutputGrantVectors` unchanged (Review Focus 5) and the new `TestMergedServiceTenantIsolation` (two issuers, same tenant id; A cannot see B's thread or run — port the existing ownership test onto the merged service).
- [ ] **Step 5: Commit** `refactor(proto): one app package laenenai.agentruntime.v1 (E-6 step 1; buf breaking waived for this commit)`

### Task 3: delete the legacy run-token path (D1 core)

The legacy `ThreadService` and the run-token verifier go (with `GetArtifact` moved to `RunService`, so the legacy service block dies entirely and the next task's package merge compiles); every remaining consumer already has an app-path twin.

**Files:**
- Modify: `docs/contracts/app-runtime-v1/laenenai/agentruntime/v1/runtime.proto` + its `proto/` mirror: delete `ThreadService` RPCs `SendMessage`, `ListModels`, `EndThread` and the messages used only by them (`SendMessageRequest`, `SendMessageResponse`, `DevFile`, the v1 `ListModelsRequest`/`ListModelsResponse`, `EndThreadRequest`, `EndThreadResponse`, the v1 `OutputGrant` (map form), the v1 `Continuation`); `reserved` the freed field/service numbers with a comment naming E-6. Move `GetArtifact` (with `GetArtifactRequest`, `ArtifactChunk`) from `ThreadService` to `RunService` unchanged, so the whole legacy `ThreadService` block goes — the next task's package merge needs it gone, because two services named `ThreadService` cannot share package `laenenai.agentruntime.v1`
- Modify: `docs/contracts/app-runtime-v1/README.md` legacy notes (the "refused for apps from R3 Task 12" sentences become "removed (E-6)"), `internal/apigw/server.go` (unmount the legacy routes), `internal/apigw/auth.go` (delete the run-token branch), `internal/authn/` (delete the run-token verifier and `RunClaims`; keep `ReplayCache`, `SkillRef` and the claims struct — `internal/tools`/`internal/toolauth` still consume them), `cmd/devissuer` (delete `POST /token` and role minting), `internal/cli/` (chat `/get` calls `RunService/GetArtifact` now), the ~9 apigw test files still on the legacy client (migrate to `appclient`/`appfake`)
- Test: `internal/apigw/legacy_removed_test.go`

**Interfaces:**
- Produces: no `agentruntimev1.ThreadService` anywhere; `internal/authn` exposes only the replay cache, `SkillRef` and claims types after this task.

- [ ] **Step 1: Write failing tests:** `TestLegacyRunTokenRefused` (a devissuer-minted run token is `unauthenticated` on every remaining endpoint — Review Focus 2, RM-3); `TestUnsignedRPCsNotServed` (legacy `SendMessage`/`ListModels`/`EndThread` routes answer 404/not-implemented, never auth-ambiguous — RM-1); `TestV1OutputGrantRefused` (an app sending the deleted v1 grant shape gets `invalid_argument`, never silence — RM side-condition).
- [ ] **Step 2: Run** `mise exec -- go test ./internal/apigw/...`; expect FAIL.
- [ ] **Step 3: Implement** the deletions in contract, mirror, gateway, authn and devissuer; migrate the tests; `mise run generate`.
- [ ] **Step 4: Run** `mise exec -- go test ./internal/... ./cmd/...`; expect PASS.
- [ ] **Step 5: Commit** `feat(gateway): remove the legacy run-token path (E-6; buf breaking waived)`

### Task 4: typed lifecycle verbs, Apply, signed-only Approve and CancelRun (D4, D6's §10/§17 rewrite)

The app's control surface becomes typed; `ApplyAppControl` shrinks to `Apply`; the last unsigned/role-based call paths die.

**Files:**
- Modify: contract + mirror `laenenai/agentruntime/v1/threads.proto`: add `EndThread(EndThreadRequest) returns (EndThreadResponse)` to `ThreadService` (`EndThreadRequest{string command = 1}`, empty response); move `ShredRun` from `ThreadService` to `RunService` (same request/response, same field numbers)
- Modify: contract + mirror `laenenai/agentruntime/v1/runtime.proto`: `CancelRunRequest{string command = 1}` (replaces the unsigned shape); `ApproveRequest{string approval = 1}` (the `app-approval+jwt`; the direct fields are deleted); `ApplyAppControl` → `Apply` (`ApplyRequest{string command = 1}`, `ApplyResponse{Result result = 1}` unchanged); delete `Stop`/`Resume`/`List` and their messages from `ControlService` (they live in `ops.proto` since Task 1)
- Modify: `docs/contracts/app-runtime-v1/README.md` §10 (delivery: the typed RPCs + `Apply`; the operator sentence points at `ops.v1.SwitchService`), §17's Change P-5 sentence (the tenant's unsigned direct cancel is removed; the typed `CancelRun` carries the signed `cancel_run` command and ends `stopped_by_app` per §10a), the `conformance/tests.yaml` SIG-35 row (rewritten to the signed path; re-check SIG-14's wording against the new text)
- Modify: `internal/apigw/control.go`/`app_control.go` handlers (typed endpoints verify the command's `action` matches the endpoint), `internal/apigw/approval` path, `cmd/devissuer` (already signs these objects), `cmd/artctl` (`cancel`/`end` commands on the typed endpoints), tests
- Test: `internal/apigw/typed_verbs_test.go`; rewritten cancel tests in `internal/agent`

**Interfaces:**
- Every typed endpoint takes exactly one `command`/`approval` field and checks the action: `EndThread` ↔ `end_thread`, `CancelRun` ↔ `cancel_run`, `ShredThread`/`ShredRun` ↔ `shred`. `Apply` accepts every §10 action and refuses none by kind.
- The typed `Approve` reads the decision, the run id and the typed confirmation phrase from the **verified** `app-approval+jwt` claims (contract §9 names the members; nothing is read from unverified request fields).

- [ ] **Step 1: Write failing tests:** `TestTypedEndThread` (an `end_thread` command on the typed RPC ends the thread; a `cancel_run` command posted there is `invalid_argument` — Review Focus 3); `TestTypedCancelRunStoppedByApp` (replaces `TestCancelRunRPCEmitsStoppedByOperator`; the run ends `stopped_by_app`, SIG-35's new meaning); `TestApproveRequiresSignedApproval` (no `app-approval+jwt` → `unauthenticated`, RM-2); `TestApplyRenamed` (`ControlService/Apply` applies a `stop` command; the old path is gone).
- [ ] **Step 2: Run** `mise exec -- go test ./internal/apigw/... ./internal/agent/...`; expect FAIL.
- [ ] **Step 3: Implement** the proto changes in both trees, the handlers, devissuer/artctl wiring; `mise run generate`; update SIG-35's Go tests. Update `TestUnsignedRPCsNotServed`'s EndThread row: the typed route serves again, so the assertion becomes `unauthenticated` without a signed command, not not-served.
- [ ] **Step 4: Run** `mise exec -- go test ./internal/... ./cmd/...`; expect PASS.
- [ ] **Step 5: Commit** `feat(api): typed lifecycle verbs and Apply; signed-only approve and cancel (E-6; buf breaking waived)`

### Task 5: GetArtifact dies; chat /get from the dev object store (D7)

The last legacy RPC goes; exports leave through output grants only, and dev fetches them where they were uploaded.

**Files:**
- Modify: contract + mirror `runtime.proto`: delete `GetArtifact`, `GetArtifactRequest`, `ArtifactChunk` (reserved with a comment; the RPC sits on `RunService` since Task 3's move)
- Modify: `cmd/devissuer` (`POST /get` takes `{name}` and answers `{"url": <presigned GET on the dev SeaweedFS>}` — devissuer already presigns there; the URL is returned, never logged), `internal/cli/` chat `/get` (GET the URL devissuer returns), `internal/apigw/server.go` (unmount)
- Test: `cmd/devissuer/get_test.go`, `internal/cli` chat test

**Interfaces:**
- devissuer `POST /get` request `{"name": string}`, response `{"url": string}`; chat downloads and saves locally as before (`/get` UX unchanged for the user).

- [ ] **Step 1: Write failing tests:** `TestGetArtifactNotServed` (the route is gone); `TestChatGetFromObjectStore` (a run's export lands in the SeaweedFS bucket via the output grant chat sent, and `/get` retrieves it — Docker/skip at run time if the store is unavailable).
- [ ] **Step 2: Run** `mise exec -- go test ./internal/cli/... ./cmd/devissuer/...`; expect FAIL.
- [ ] **Step 3: Implement**; `mise run generate`.
- [ ] **Step 4: Run** `mise exec -- go test ./internal/... ./cmd/...`; expect PASS.
- [ ] **Step 5: Commit** `feat(cli): chat /get from the dev object store; GetArtifact removed (E-6; buf breaking waived)`

### Task 6: guardrails — buf breaking in the gate, proto README, honest API schemes (D8)

**Files:**
- Modify: `mise.toml` (new task `proto-breaking`: `buf breaking` for the root module and `docs/contracts/app-runtime-v1` against `main`; the executor verifies the exact `--against` ref locally — CI checks out full history, so `'../.git#branch=main&subdir=…'` works), wire it into `check` after `lint`
- Create: `proto/README.md` (the five kinds of file, who owns each, the byte-identity rule, the generate commands)
- Modify: `docs/api/openapi.base.yaml` (delete the legacy `runToken` scheme; one scheme describing the pinned client certificate + the app-signed object per call), `internal/apigw/docs_test.go` (no "Legacy (removed in R3)" group; groups are the app protocol and deployment only), `buf.gen.yaml` openapi `types` (already `laenenai.agentruntime.v1` from Task 2)
- Test: `proto/README.md` has no test; the others are covered by `docs_test.go` and the task's own checks

- [ ] **Step 1: Update `docs_test.go`** to the expected new groups and scheme names; run `mise exec -- go test ./internal/apigw/ -run TestDocs`; expect FAIL.
- [ ] **Step 2: Implement** the base yaml, README, mise task; run `mise run generate`.
- [ ] **Step 3: Run** `mise exec -- buf breaking --against <ref>` twice (root and contract) against the pre-restructure `main` — expect **failures** (waived commits); against the branch tip after Task 5 — expect clean. Then `mise exec -- go test ./internal/apigw/...`; expect PASS.
- [ ] **Step 4: Commit** `feat(ci): buf breaking in the gate, proto map, honest API schemes (E-6)`

### Task 7: SDK wrapper surface (D9)

The generated trees followed the regens in Tasks 2–5; this task finishes the hand-written wrappers so all three SDKs compile and test against the one package.

**Files:**
- Modify: `sdk/go/client/client.go`, `sdk/python/src/agent_runtime_sdk/client.py` (paths from Task 2; add `EndThread`, `CancelRun`, `Apply` wrappers; drop wrappers for removed RPCs), `sdk/rust/src/client.rs` + `server.rs` + `verify.rs` (same), SDK READMEs/examples if they name removed calls
- Test: each SDK's existing test suite; add one wrapper test per new verb

- [ ] **Step 1: Add failing wrapper tests** (Go: `TestEndThreadWrapper` calling a fake connect server; Rust/Python equivalents in their suites).
- [ ] **Step 2: Implement the wrappers.**
- [ ] **Step 3: Run** `mise exec -- go test ./sdk/...`, `cargo test` in `sdk/rust`, the Python suite; expect PASS.
- [ ] **Step 4: Commit** `feat(sdk): wrapper surface for the one-package API (E-6)`

### Task 8: OIDC operator login (D10 stage 2)

The person path: Dex in dev, device-code login for `artctl`, the IdP token accepted by the ops interceptor; the certificate path stays as break-glass.

**Files:**
- Create: `deploy/dev/dex/` (compose service + static Dex config: local connector, users with groups `platform-admin` / `admin:<tenant>`), gateway config section `ops.oidc` (issuer, pinned JWKS URL, audience, group→scope mapping)
- Create: `internal/apigw/opsoidc.go` (+ test): verify the bearer against the pinned JWKS (reuse `internal/appauth`'s JWKS verification), map groups to `Operator` scope
- Modify: `internal/apigw/server.go` (the ops interceptor accepts cert **or** IdP token), `cmd/artctl` (`login` subcommand: device-code flow per RFC 8628 — print URL + code, poll, cache the access token under the user config dir, send as bearer; expired → re-login, no refresh), `scripts/dev.sh` (start Dex)
- Test: `internal/apigw/opsoidc_test.go`, `cmd/artctl` login test with a fake token endpoint

**Interfaces:**
- `artctl login` writes the token to `<user config dir>/artctl/ops-token` (0600) and every ops call sends `Authorization: Bearer <token>`. No token, URL or code is ever logged (Review Focus 4).
- Group mapping: `platform-admin` → `Operator{PlatformAdmin: true}`; `admin:<tenant>` → `Operator{Tenants: [<tenant>]}`. Unknown groups → no scope, `permission_denied`.

- [ ] **Step 1: Write failing tests:** `TestOIDCOperatorTokenAccepted` (a token signed by the fake JWKS with `platform-admin` is accepted; expired or wrong-audience → `unauthenticated`); `TestOIDCGroupScoping` (tenant admin cannot set a global switch); `TestNoCredentialInLogs` (a canary over spans/logs after a full stop/resume cycle — Review Focus 4). Dex-dependent e2e skips at run time without Docker.
- [ ] **Step 2: Run** `mise exec -- go test ./internal/apigw/... ./cmd/artctl/...`; expect FAIL.
- [ ] **Step 3: Implement** the verifier, the login command, the compose service.
- [ ] **Step 4: Run** the same commands; expect PASS.
- [ ] **Step 5: Commit** `feat(ops): OIDC operator login with Dex in dev; cert break-glass kept (E-6)`

### Task 8b: rename devissuer to devapp (owner decision, 2026-12-22)

The dev fixture's name should say what it stands in for — the app — not one of its roles (holding the issuer's keys) and not something that collides with the dev IdP (Dex, Task 8). Mechanical rename, one commit, DeepSeek tier.

**Files:**
- Move: `cmd/devissuer` → `cmd/devapp` (`git mv`; package and type names follow: `devissuer` → `devapp`, `devIssuer` → `devApp`); its tests move with it
- Modify: every tracked reference — `scripts/dev.sh`, the dev compose service and config under `deploy/dev/`, `README.md` (pieces table, dev sections), `docs/api/guide.md`, `mise.toml` dev tasks, `internal/cli/chat` error strings that name the issuer, the ES256 key filename (`devissuer-es256.key` → `devapp-es256.key`; dev data is reset via `mise run dev:reset`, no migration — the one-protocol precedent)
- Do NOT touch: release-notes and contract history mentions (history stays true to what shipped), and anything under `docs/contracts/`
- Test: no new tests — a rename is compile- and suite-gated, with a grep proving zero `devissuer` references remain outside history files

**Interfaces:**
- The binary serves the same endpoints on the same port; only names change. Chat's `cfg.Issuer` default stays `http://127.0.0.1:18095`.

- [ ] **Step 1: Grep** for `devissuer`, `devIssuer`, `DEV_ISSUER` and `devissuer-es256` across tracked files; list every hit that is not history.
- [ ] **Step 2: Rename** with `git mv` and fix every non-history hit; run `mise exec -- go test ./cmd/devapp/... ./internal/cli/...`, then the full `./internal/... ./cmd/...` once; `mise run fmt && mise run lint`.
- [ ] **Step 3: Grep again** — zero non-history hits — then commit `refactor(dev): devissuer becomes devapp — the fixture that plays the app (E-6)`

### Task 9: docs and the R3 re-base

**Files:**
- Modify: `README.md` (the Pieces table, the API-docs section: the legacy token example and the "Legacy (removed in R3)" paragraphs are deleted; the curl example uses the app path), `docs/api/guide.md` (drop the Legacy section; the app protocol is the only protocol), release notes if the repo keeps them per change
- Modify: `docs/superpowers/plans/2026-12-17-kin-r3-controls-approvals.md` — add a header note: Tasks 12 and 13's scope was absorbed and restructured by E-6 (link the spec and this plan); unchecked task texts that name `threads.v1` paths are re-issued by the lead against the merged package
- Test: none beyond `mise run lint` on prose

- [ ] **Step 1: Rewrite the docs** named above; grep the repo for `threads.v1` and `run token` leftovers outside contract history sections and clean them.
- [ ] **Step 2: Run** `mise run fmt && mise run lint` and `mise exec -- go test ./internal/apigw/ -run TestDocs`; expect PASS.
- [ ] **Step 3: Commit** `docs: the one-package API everywhere; R3 plan re-based onto E-6`

## Order

Task 1 (independent, may start now) → 3 → 2 → 4 → 5 → 6 → 7 → 8 → 8b → 9. Task 3 runs **before** the merge because two services named `ThreadService` cannot share package `laenenai.agentruntime.v1`: the legacy service must be gone (with `GetArtifact` moved to `RunService`) first. Task 8b (owner decision, 2026-12-22: rename devissuer to devapp) runs after 8 — Tasks 3 and 5 edit devissuer and must not race it — and before 9, so the docs write the final name. Tasks 6 and 7 are independent of each other and may interleave after 5; 8 after 1; 9 last.
