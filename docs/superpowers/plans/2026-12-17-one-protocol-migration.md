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

### Task 1: Neutral names in the contract and the verifier (the Kin lead agreed with changes; design §12.7)

**First deliverable, merged on its own before anything else and before Kin's P4 S1:** rename the neutral terms in the contract text, including the unmerged W-1 (§17), §10a and §15: `stopped_by_kin` → `stopped_by_app`, `cancelled {by: kin}` → `cancelled {by: app}`, `ApplyKinControl` → `ApplyAppControl`, `kin.agents.v1.RunSignals` → `app.agents.v1.RunSignals`, `kt_` → `at_`, `ApproveRequest.kin_approval = 5` → `app_approval = 5` (wire format unchanged; JSON and Connect field names change: say so in the commit and the contract). Then the rest of this task.


**Files:**
- Move: `docs/contracts/kin-skills-v1/` → `docs/contracts/app-runtime-v1/` (git mv); leave `docs/contracts/kin-skills-v1/README.md` as a one-paragraph redirect.
- Modify: the moved README (protocol name, every `kin-…+jwt` → `app-…+jwt`, §16 without aliases and without NAM-1, the capability table and the `history` claim from the design §3, `end_thread` action), the protos' package names (`kin.*.v1` → `app.*.v1`), `conformance/tests.yaml|json` (NAM-1 removed), `VENDORED.md`, `internal/conformance` paths, `proto/contract_copy_test.go` paths.
- Modify: `internal/kinauth` typ constants → `app-…`.
- Conformance: CUT-1.
- Tests: `TestOldTypRefused` (each former `kin-…` typ is refused as unknown, bytes identical to an unknown typ); `TestNoKinNamesInRuntime` (no `kin` identifiers or strings in Go code under `internal/` and `cmd/`, excluding the vendored contract's history and comments that cite contract sections).

- [ ] Write the test; run it (fails: old names accepted).
- [ ] Rename constants and contract; regenerate (`mise run generate`, `mise run conformance-json`); `buf lint` in the contract dir.
- [ ] Run `go test ./internal/... -count=1`; commit `refactor(contract): app-runtime-v1 with neutral names, no aliases`.

### Task 2: Issuer entries with capabilities

**Files:**
- Modify: `internal/kinauth/registry.go` (`Issuer.Typs` → `Issuer.Capabilities map[Capability]Endpoint{URL, Audience}`, plus `Quotas`, `SkillsDir`; loader reads `ISSUERS_FILE`; validation per Global Constraints), `cmd/apigw/main.go`, `cmd/runtime/main.go`, `deploy/dev/kin-issuers.yaml` → `deploy/dev/issuers.yaml` (dev issuer entry, no capabilities; a second dev entry with all capabilities pointing at `appfake` is test-only), `scripts/dev.sh`, `conformance/runtime-reference.md`.
- Produces: `type Capability string` with constants `CapContext, CapSkills, CapMemory, CapLanding, CapSignals, CapConnections, CapJobs, CapFiles, CapRestore` (design §3; every runtime→app call belongs to exactly one); `func (i Issuer) Has(c Capability) bool`; `func (i Issuer) Endpoint(c Capability) (Endpoint, bool)`.
- Also (design §12.5): refuse duplicate audience, JWKS URL/key thumbprint, client certificate or endpoint origin across entries; each endpoint origin must equal the `iss` origin (dev-only override refused in production); a `default_tools` list per entry, empty by default; the `app` claim in runtime call tokens; the act table keyed by scope.
- Conformance: CAP-1, CAP-2, CAP-3, CAP-12.
- Tests: `TestCapabilitiesDefaultOff`, `TestDuplicateAcrossEntriesRefused`, `TestEndpointOriginMustMatchIss`, `TestCallTokenCarriesAppClaim`, `TestActTableByScope`, `TestDefaultToolsEmptyByDefault`, `TestCapabilityNeedsEndpointAndAudience`, `TestProductionIssuerRules`, `TestCapabilityOffNoCallback` (the settings fetch at a newer `settings_version` uses `CapContext`'s endpoint; with it off, the message is refused rather than calling out).

- [ ] Tests first; implement; run; commit `feat(appauth): issuer entries with capability flags (default off)`.

### Task 2c: Issuer registry in NATS KV with bounded propagation (design §12.2)

**Files:**
- Create: `internal/appauth/registrykv.go` (bucket `issuers`, history 1; entries with a `generation`; a watcher per node), `cmd/artctl` subcommand `issuers apply` (the only writer; reads `ISSUERS_FILE`, validates, writes).
- Modify: `cmd/apigw/main.go`, `cmd/runtime/main.go` (load from KV and watch), the run step and outbound capability calls (read the entry's generation from the KV before using a capability).
- Conformance: CAP-7, CAP-10.
- Also: the generation is read before every signed-object verification; KV unreachable → signed objects refused (`unavailable`) and running runs stop (`registry_unavailable`); `artctl issuers apply` prints the diff and refuses any capability or entry removal without `--confirm`.
- Tests: `TestRegistryChangeReachesNodesWithin5s` (two nodes), `TestStepChecksGeneration`, `TestVerifyChecksGenerationFirst` (a stale node refuses a removed issuer and a replaced JWKS), `TestRegistryUnavailableFailsClosed`, `TestEndpointChangeSuspends` (no calls; held runs wait; credentials kept), `TestIssuerRemovalStopsRunsWithPolicy`, `TestApplyNeedsConfirmForRemoval`.

- [ ] Tests first; implement; run; commit `feat(appauth): issuer registry in NATS KV, watched, with per-step generation check`.

### Task 2b: Capability behaviour (design §9a, §12.1–§12.4)

**Files:**
- Modify: `internal/appauth/registry.go` (snapshot of capabilities into the thread record at `CreateThread`; a live lookup of the issuer entry for tightening), `internal/agent/thread.go` (store the snapshot), the settings path (`approval_hold_seconds` treated as 0 unless the thread's app has both `signals` and `landing`), the approval path (`approval_wait_seconds = 0` → `approval_unavailable`); settings with `approval_hold_seconds > 0` for an app lacking `signals` or `landing` refused (`hold_unavailable`); caller-sent history labelled at the ceiling; credentials destroyed only when `connections` is removed (not on suspension); `CreateThreadResponse` returns the capability snapshot.
- Conformance: CAP-4, CAP-5, CAP-6, CAP-8, CAP-9 (stub until R3), CAP-11 (stub until R3/R5).
- Tests:
  - `TestHoldRefusedWithoutSignalsAndLanding` (`hold_unavailable` at CreateThread and UpdateThreadSettings);
  - `TestLostCapabilityTreatsHoldAsZero` (a live thread that loses the capability: unanswered approval times out, tool refused, never held);
  - `TestApprovalUnavailableWhenWaitZero`;
  - `TestCapabilityOffAppliesToLiveThreads` (connections stop injecting; signals stop and pending ones are dropped and audited; a held run expires at hold end without continuation);
  - `TestCapabilityOnOnlyNewThreads`.
  Parts that depend on R3 (held runs, signals) are written as skipped stubs naming the R3 task that enables them.

- [ ] Tests first; implement the snapshot, the hold rule and `approval_unavailable`; run; commit `feat(appauth): capability snapshot, tightening and approval rules`.

### Task 2d: The command journal, the `restore` default (design §12.9)

**Files:**
- Create: `internal/cmdjournal/journal.go`, `internal/cmdjournal/journal_test.go` (append the applied signed envelope, sealed under the tenant key's journal DEK, or under a per-person sub-key (tenant key, person) for envelopes that name a person; a store outside the restorable stores; 31-day retention; `EraseTenant`, `ErasePerson`; `Replay(since)` for the restore sweep).
- Modify: the paths that apply signed commands (settings, controls, approvals, connection descriptors) to append to the journal after they apply; the restore sweep reads it for apps without `restore`.
- Conformance: JRN-1 … JRN-5 (renamed from RST: the contract's RST-1…9 are the restore drill).
- Tests: `TestJournalHoldsOnlyEnvelopes`, `TestJournalSealedPerTenant`, `TestEraseSubjectErasesOnlyThatPerson`, `TestOffboardTenantLeavesNothingReadable`, `TestJournalRetention31Days`, `TestRestoreReplaysJournalFirst`. Parts that need R3/R7/R8 objects use the R1 settings documents now and stubs for the rest.

- [ ] Tests first; implement; run; commit `feat(cmdjournal): sealed per-tenant command journal for the restore default`.

### Task 3: Rename packages, thread key and telemetry names

**Files:**
- Move: `internal/kinauth` → `internal/appauth`, `internal/kinclient` → `internal/appclient`, `internal/kinfake` → `internal/appfake`, `internal/apigw/kin.go` → `internal/apigw/app.go` (and their tests); update imports.
- Modify: `InternalThreadID` prefix `kt_` → `at_`; `RunInput.KinThread` removed (every thread is an app thread); telemetry allow-list `kt` → `at`, `agentruntime.kin.typ` → `agentruntime.app.typ`, metric `agentruntime.kin.refusals` → `agentruntime.app.refusals`, label value `kin` → `app`; log keys accordingly; docs/runbooks mentioning these.
- Conformance: TEL-1.
- Tests: `TestThreadKeyPrefix` (at_ + 58 hex); `TestNoAppNameInMetricLabels`; a temporary `TestNoKinIdentifiers` that allows only the `typ` constant strings until Task 1.

- [ ] Mechanical moves with `git mv`; fix imports; run `go build ./...`.
- [ ] Rename identifiers; run `go test ./internal/... ./cmd/... -count=1 -timeout 30m`.
- [ ] Commit `refactor: neutral app names for the protocol packages, thread key at_`.

### Task 4: History digest for apps without `context`

**Files:**
- Modify: `internal/appauth/message.go` (optional claim `history`, `sha256:` + 64 hex), `internal/apigw/app.go` (`kinSend` → `appSend`: without `CapContext`, require `history` equal to `sha256(JCS(messages))` and accept the request history; with it, refuse both a `history` claim and request history), `cmd/devissuer` (sign `history`), `internal/cli/chat` (send history and the matching token), `internal/appfake`.
- Pinned form and vectors: design §12.8 (JCS profile §9.1 over `{"v":1,"messages":[…]}` with every field present; five vectors; `label` included as sent, ceiling as floor). Add them to the contract as `conformance/messages-vectors.json` and check them with `reference/jcs.py` and the Go implementation.
- Conformance: HIS-1 … HIS-7.
- Tests: `TestHistoryDigestMatch`, `TestHistoryDigestMismatch`, `TestHistoryRefusedWithContext`, `TestHistoryMissingWithoutContext`, `TestHistoryVectors` (both pinned vectors), `TestHistoryEmptyAndContinuation`, `TestHistoryTokenWithin2KiB`, `TestHistoryLabelledAtCeiling`, `TestHistoryLabelAboveCeilingRefused`, `TestHistoryUnknownLevelRefused`.

- [ ] Tests first; implement; run; commit `feat(appauth): history digest binds caller-sent history`.

### Task 5: End to end with two apps

**Files:**
- Create: `internal/apigw/two_apps_integration_test.go`: app A (dev issuer, no capabilities: history in the request, local skills dir) and app B (`appfake` with every capability), same tenant id; both create threads and send messages; A never triggers a callback; B's runtime calls go only to B's configured endpoints and audiences; neither sees the other's thread or run.
- Modify: `internal/conformance` coverage (NAM-1 removed; ids otherwise unchanged).

- [ ] Write; run; `mise run check`; commit `test: two apps, one protocol, capabilities on and off`.

## Order

Task 1's first deliverable (the contract renames) merges first, before Kin's P4 S1; the rest of Task 1 follows. Tasks 2 and 3 can start now; Task 2c after Task 2; Task 2b after Tasks 2 and 2c; Task 2d after Task 2; then Task 4, then Task 5. All merge before R3 Task 1 starts. END-1…5 and RM-1…3 belong to R3 (design §9 and §12.8).
