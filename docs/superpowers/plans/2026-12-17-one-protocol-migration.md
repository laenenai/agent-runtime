# One-Protocol Migration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the R1 code on main app-agnostic before R3 is built: neutral names with no aliases, issuer entries with capability flags (all off by default), the history digest for apps without `context`, the neutral thread key, and the renamed packages.

**Architecture:** A mechanical rename (`kinauth` → `appauth`, `kinclient` → `appclient`, `kinfake` → `appfake`, `apigw/kin.go` → `apigw/app.go`) plus three behaviour changes: `typ` names become `app-…` (no aliases), the issuer entry gains `capabilities`, and the message token gains `history` when the app has no `context`. The legacy run-token path and the role approval path are removed later, in R3 (R3 delta 7), once signed approvals, controls and watch exist for every app.

**Tech Stack:** Go, Connect, NATS, Restate, `buf`.

**Spec:** `docs/specs/2026-12-17-one-protocol-design.md`

## Global Constraints

- Runs **before** any R3 task starts. Contract rename (Task 1) merges only after the Kin lead agrees.
- **No aliases:** no `kin-…` string remains in runtime Go code, config or tests once all tasks are merged (`TestNoKinNamesInRuntime`, added in Task 1, greps for it; the contract's history sections are excluded). Until Task 1 lands, only the `typ` constants keep their current values.
- Capabilities default **off**; a capability without `endpoint` and `audience` is refused at load. Production refuses a dev entry, an entry without `client_cert_sha256`, and non-loopback plain http.
- The thread key prefix is `at_`; derivation unchanged (sha256 over iss ‖ 0x00 ‖ thread, first 58 hex).
- Telemetry rules unchanged (contract §15): `at` replaces `kt` in the allow-list; no ids in metrics.
- Dev data is reset (`mise run dev:reset`); no migration of stored data.
- Go only through mise; tests without `-short`, in the foreground; `mise run check` green; small file edits.

## Review Focus

1. A token signed with a `kin-…` typ after the rename: refused as an unknown typ (no alias). Test: Task 1 `TestOldTypRefused`.
2. An app without `context` sending a message whose history differs from the token's `history` digest: refused. Test: Task 4 `TestHistoryDigestMismatch`.
3. An app with `context` sending a `history` claim or request history: refused. Test: Task 4 `TestHistoryRefusedWithContext`.
4. A capability off: the runtime never calls that app endpoint. Test: Task 2 `TestCapabilityOffNoCallback`.
5. Old `kt_` keys in a dev store after the rename: unreachable; `dev:reset` documented. Test: Task 3 `TestThreadKeyPrefix`.

---

### Task 1: Neutral names in the contract and the verifier (WAITS for the Kin lead's agreement)

**Files:**
- Move: `docs/contracts/kin-skills-v1/` → `docs/contracts/app-runtime-v1/` (git mv); leave `docs/contracts/kin-skills-v1/README.md` as a one-paragraph redirect.
- Modify: the moved README (protocol name, every `kin-…+jwt` → `app-…+jwt`, §16 without aliases and without NAM-1, the capability table and the `history` claim from the design §3, `end_thread` action), the protos' package names (`kin.*.v1` → `app.*.v1`), `conformance/tests.yaml|json` (NAM-1 removed), `VENDORED.md`, `internal/conformance` paths, `proto/contract_copy_test.go` paths.
- Modify: `internal/kinauth` typ constants → `app-…`.
- Tests: `TestOldTypRefused` (each former `kin-…` typ is refused as unknown); `TestNoKinNamesInRuntime` (no `kin` identifiers or strings in Go code under `internal/` and `cmd/`, excluding the vendored contract's history and comments that cite contract sections).

- [ ] Write the test; run it (fails: old names accepted).
- [ ] Rename constants and contract; regenerate (`mise run generate`, `mise run conformance-json`); `buf lint` in the contract dir.
- [ ] Run `go test ./internal/... -count=1`; commit `refactor(contract): app-runtime-v1 with neutral names, no aliases`.

### Task 2: Issuer entries with capabilities

**Files:**
- Modify: `internal/kinauth/registry.go` (`Issuer.Typs` → `Issuer.Capabilities map[Capability]Endpoint{URL, Audience}`, plus `Quotas`, `SkillsDir`; loader reads `ISSUERS_FILE`; validation per Global Constraints), `cmd/apigw/main.go`, `cmd/runtime/main.go`, `deploy/dev/kin-issuers.yaml` → `deploy/dev/issuers.yaml` (dev issuer entry, no capabilities; a second dev entry with all capabilities pointing at `appfake` is test-only), `scripts/dev.sh`, `conformance/runtime-reference.md`.
- Produces: `type Capability string` with constants `CapContext, CapSkills, CapMemory, CapLanding, CapSignals, CapConnections, CapJobs`; `func (i Issuer) Has(c Capability) bool`; `func (i Issuer) Endpoint(c Capability) (Endpoint, bool)`.
- Tests: `TestCapabilitiesDefaultOff`, `TestCapabilityNeedsEndpointAndAudience`, `TestProductionIssuerRules`, `TestCapabilityOffNoCallback` (the settings fetch at a newer `settings_version` uses `CapContext`'s endpoint; with it off, the message is refused rather than calling out).

- [ ] Tests first; implement; run; commit `feat(appauth): issuer entries with capability flags (default off)`.

### Task 2b: Capability behaviour (design §9a)

**Files:**
- Modify: `internal/appauth/registry.go` (snapshot of capabilities into the thread record at `CreateThread`; a live lookup of the issuer entry for tightening), `internal/agent/thread.go` (store the snapshot), the settings path (`approval_hold_seconds` treated as 0 unless the thread's app has both `signals` and `landing`), the approval path (`approval_wait_seconds = 0` → `approval_unavailable`).
- Tests:
  - `TestNoHoldWithoutSignalsAndLanding` (unanswered approval times out and the tool is refused; never held);
  - `TestApprovalUnavailableWhenWaitZero`;
  - `TestCapabilityOffAppliesToLiveThreads` (connections stop injecting; signals stop and pending ones are dropped and audited; a held run expires at hold end without continuation);
  - `TestCapabilityOnOnlyNewThreads`.
  Parts that depend on R3 (held runs, signals) are written as skipped stubs naming the R3 task that enables them.

- [ ] Tests first; implement the snapshot, the hold rule and `approval_unavailable`; run; commit `feat(appauth): capability snapshot, tightening and approval rules`.

### Task 3: Rename packages, thread key and telemetry names

**Files:**
- Move: `internal/kinauth` → `internal/appauth`, `internal/kinclient` → `internal/appclient`, `internal/kinfake` → `internal/appfake`, `internal/apigw/kin.go` → `internal/apigw/app.go` (and their tests); update imports.
- Modify: `InternalThreadID` prefix `kt_` → `at_`; `RunInput.KinThread` removed (every thread is an app thread); telemetry allow-list `kt` → `at`, `agentruntime.kin.typ` → `agentruntime.app.typ`, metric `agentruntime.kin.refusals` → `agentruntime.app.refusals`, label value `kin` → `app`; log keys accordingly; docs/runbooks mentioning these.
- Tests: `TestThreadKeyPrefix` (at_ + 58 hex); a temporary `TestNoKinIdentifiers` that allows only the `typ` constant strings until Task 1.

- [ ] Mechanical moves with `git mv`; fix imports; run `go build ./...`.
- [ ] Rename identifiers; run `go test ./internal/... ./cmd/... -count=1 -timeout 30m`.
- [ ] Commit `refactor: neutral app names for the protocol packages, thread key at_`.

### Task 4: History digest for apps without `context`

**Files:**
- Modify: `internal/appauth/message.go` (optional claim `history`, `sha256:` + 64 hex), `internal/apigw/app.go` (`kinSend` → `appSend`: without `CapContext`, require `history` equal to `sha256(JCS(messages))` and accept the request history; with it, refuse both a `history` claim and request history), `cmd/devissuer` (sign `history`), `internal/cli/chat` (send history and the matching token), `internal/appfake`.
- Tests: `TestHistoryDigestMatch`, `TestHistoryDigestMismatch`, `TestHistoryRefusedWithContext`, `TestHistoryMissingWithoutContext`.

- [ ] Tests first; implement; run; commit `feat(appauth): history digest binds caller-sent history`.

### Task 5: End to end with two apps

**Files:**
- Create: `internal/apigw/two_apps_integration_test.go`: app A (dev issuer, no capabilities: history in the request, local skills dir) and app B (`appfake` with every capability), same tenant id; both create threads and send messages; A never triggers a callback; B's runtime calls go only to B's configured endpoints and audiences; neither sees the other's thread or run.
- Modify: `internal/conformance` coverage (NAM-1 removed; ids otherwise unchanged).

- [ ] Write; run; `mise run check`; commit `test: two apps, one protocol, capabilities on and off`.

## Order

Task 1 waits for the Kin lead. Tasks 2 and 3 can start now, on the current
`kin-…` constants (Task 1 swaps them later); Task 2b after Task 2; then Task 4, then Task 5. All
five merge before R3 Task 1 starts.
