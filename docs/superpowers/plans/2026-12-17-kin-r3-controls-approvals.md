# R3: controls, approvals and continuation — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

## Owner summary

What R3 and W-1 deliver, in plain words (for the owner's approval):

- **Stop, resume and cancel, signed by the app.** An app can stop a skill, a tool,
  a thread or a whole tenant (or one space), resume it, cancel a single run, or
  end a thread for good. Each command is signed by the app, short-lived, used
  once and ordered, so an old or replayed command can never undo a newer one.
- **Approvals, signed by the app.** A risky tool call waits for a signed
  approval tied to exactly that call (tool and arguments, hashed). Without one
  it is refused, never run. There is no role-based shortcut any more.
- **Long waits without a running process.** If no one answers in time, an app
  that receives signals and landings can have the run *held* for up to its hold
  time; the run stops, and later continues exactly where it was once approved.
  Apps without those capabilities cannot hold: the action is simply refused.
- **Held state is locked away.** What a held run remembers is encrypted under its
  own key (tenant → thread → run); it can be resumed once only, and is destroyed
  when it expires, is cancelled or is shredded.
- **The app is told, not polled (W-1).** An app with the `signals` capability gets
  each "approval needed", "approval resolved" and "run stopped" pushed to its
  API, reliably and in order, even after an outage. Apps without it check
  `GetRunStatus`. Live viewing (`WatchRun`) needs a fresh app-signed watch token.
- **Ending a thread is final.** `end_thread` cancels its runs and leaves a
  permanent marker, so the thread can never be revived or replayed.
- **Old run tokens are removed; safety stays first:** only signed commands
  remain, anything unclear fails closed, and no person or tenant ids reach logs.

**Builds on the merged one-protocol migration** (`docs/superpowers/plans/2026-12-17-one-protocol-migration.md`, design `docs/specs/2026-12-17-one-protocol-design.md`): main already has `internal/appauth`, `internal/appfake`, `internal/appclient`, `internal/apigw/app.go`, `app-*` typs with no aliases, issuer capabilities with the snapshot (`CreateThreadResponse.capabilities`), the issuer registry in NATS KV (`Registry.Current`, per-step generation check, `Registry.Verify` reads the generation before verifying), `EffectiveCapabilities`/`EffectiveHoldSeconds` (hold treated as 0 after a capability loss), `hold_unavailable` and `approval_unavailable`, `internal/cmdjournal`, and the history digest. The contract is `docs/contracts/app-runtime-v1/` (conformance side `app`). R3 starts from that main.

**Revision 6** (2026-12-17), **APPROVED** by independent review at 667740a; this commit adds three implementation-review notes. Answers the independent review rounds 1–5 and contract errata E-3, E-4 and E-5
(`r3-plan-review.md`), Kin's rulings 1–4 and contract errata E-3 and E-4. See
"Review response" and "Review response, rounds 2 to 5" at the end.

**Goal:** Every app can stop, resume and cancel runs and approve actions with signed
commands; a run can wait for an approval longer than it may live and continue
later; and the state it holds while waiting is sealed under a per-run key in
the tenant → thread → run key hierarchy.

**Architecture:** Kin-signed approval and control commands are verified by
`internal/appauth` (new typ handlers; no aliases). The app's stops and
cancels live in the `controls` KV under their own key spaces, one record per
target holding `{seq, state, …}` updated by compare-and-swap on the record's
revision, so ordering and state change together. Start and step checks read the
authoritative KV records (bounded timeout, fail closed), not only a watcher
snapshot. Cancel is applied through a Restate handler, so the signal to a
waiting run is durable. A held run's working state is sealed under a run key
wrapped by its thread key, wrapped by the tenant KEK, and claimed once by a
Restate-journaled continuation. Landing (`LandRun`) and the live re-check
(`GetRunContext` resume mode, `GetStatus`) are R4/R2: R3 defines interfaces with
R3 implementations, marked `// R4:`.

**Tech Stack:** Go, Restate Go SDK, NATS JetStream (KV, object store), go-jose v4,
`internal/keyring` + `internal/seal`, `internal/jcs`, `internal/tenancy`, Connect.

**Spec:** `docs/contracts/app-runtime-v1/README.md` §2.2, §2.7, §2.8, §2.9, §9,
§9.1, §9a, §10, §10a, §12.5, §12.7, §15, §16; roadmap
`docs/superpowers/plans/2026-12-16-kin-runtime-roadmap.md` (R3);
`docs/specs/2026-12-17-multi-app-design.md` (lite apps keep the role path);
`docs/specs/2026-12-17-observability-design.md` (causation, no ids).

## Global Constraints

- Approval and control commands: `typ` `app-approval+jwt` / `app-control+jwt` (no aliases: every `kin-…` typ is refused since the one-protocol migration), `alg` ES256, `exp − iat` ≤ 300 s, `aud` = this deployment id, replay-checked in the shared store (`app:<iss>:<jti>`, hashed by `appauth`).
- One object type per endpoint: an object of another `typ` is refused with the same error as an unknown typ (§16, NAM-2). Every verifier goes through `Registry.Verify`, which reads the issuer's generation from the KV registry first (fail closed if it is unreachable: `unavailable`).
- Action hash v1: `"sha256:" + hex(sha256(JCS({"v":1,"tool":…,"arguments":…})))` with `internal/jcs` (§9.1); a profile refusal refuses the approval request itself.
- **Caller authentication (§2.2):** `Approve` with `app_approval` and `ApplyAppControl` require the pinned client certificate **of the command's issuer** (in dev, an issuer entry without a pin is accepted only when `RUNTIME_ENV` is not `production`); the tenant key is `tenancy.KeyFor(cmd.Iss, cmd.Tenant)` and must equal the run's/thread's owner key.
- **One protocol (design §9.2–9.3):** signed approvals and signed controls apply to **every** thread of every app; there is no Kin/lite distinction and no role-based `Approve` path. `Approve` without `app_approval` → `unauthenticated` (RM-2). A missing run record, a lookup error or a decode error → refuse (`PermissionDenied`), fail closed.
- **Capabilities (design §9a, §12.1–§12.3):** run signals only for apps with `signals`, landing only with `landing` (R4). Holding needs **both**: a settings document with `approval_hold_seconds > 0` for an app lacking either is refused at `CreateThread`/`UpdateThreadSettings` (`failed_precondition hold_unavailable`); a live thread whose app later loses either treats the hold as 0. `approval_wait_seconds` = 0 refuses an approval-needing tool at once (`approval_unavailable`). When `signals` or `landing` is **removed** mid-run, every held approval of that app moves `held → expired` at once through `RunSignals/Transition` (author `capability_off`), and pending signals are dropped through the outbox (a removal flag read by each attempt), counted and audited.
- **One record per target:** a Kin stop target's record holds `{seq, state (stopped|resumed), decided, duration_seconds, reason_present, version}`; it is written only with `kv.Update(key, value, lastRevision)` (or `kv.Create` for a new target) and retried on a revision conflict; resume writes state `resumed` (never deletes). A command is applied only if `cmd.seq > record.seq`, else `stale` (same seq, new jti included).
- **Stop key (ruling 3):** `app.<tk>.<kind>.<name>.<hash|_>.<space|_>`, each segment escaped, `_` for absent; a space-scoped stop and a tenant-wide stop of the same skill are different targets with separate seq. A space-scoped stop matches only runs whose thread settings carry that exact space; **a run with no space (`""`) is never matched by a space-scoped stop**; tenant-wide and thread stops still apply. A run whose space cannot be determined is refused (fail closed). Kin threads come in three kinds (Kin lead, 2026-12-17): space conversations (space always set), direct conversations between named people (no space), and private assistant threads under a message in a shared conversation (space = the source conversation's space; none under a direct conversation). Tests cover all three.
- **Cancel (rulings 1, 2):** `cancel_run` uses its own record `appcancel.<tk>.<at>.<mjti>` `{seq, state, decided, until}`, selected by `action == cancel_run` (never by target kind), with seq per (issuer, tenant, thread, mjti) — never shared with thread stop/resume seq. `until = decided + 900 + 604800 + 60` (= decided + 605760), a constant independent of the thread's settings. The mjti is refused for the whole window; each refusal is counted on a metric outcome with no ids. Expiry is an `until` field checked on read plus a sweeper; the `controls` bucket never gets a `MaxAge`.
- Timed stops end at `decided + duration_seconds`, whatever the delivery delay.
- Kin's stops are separate from operator stops; a Kin resume never lifts an operator stop and vice versa; a resume lifts exactly its target. A pinned version stop (`skill` with `hash`) matches only that `(name, hash)`; a stop without hash matches every version.
- Start and step checks read the authoritative records with a 2 s timeout; error → refuse (`Unavailable` at start; the run stops at the step). An undecodable `app.`/`appcancel.` record is treated as a stop of its whole tenant key and counted on `agentruntime.app.refusals{reason="record_undecodable"}`.
- Actions `shred`, `erase_subject`, `disconnect`, `offboard_tenant` → `Unimplemented` in R3 (R5/R7), nothing written.
- **Key hierarchy (§12.7, ruling 4):** tenant KEK (`natsx.WorkspaceKEKID(tk)`) → thread key (DEK, key id `thread/<at>`, wrapped by the KEK, stored once per thread) → run key (DEK, sealed under the thread key with record address `("runkey", tk, at, run)`). Ids use the tenant key and the internal `at_` thread id, never Kin's raw thread id.
- Held state: sealed under the run key; bucket `held-<tk>`, object `<at>/<run>`; claimed once (Task 3); swept after `held_until + 3600`; bucket `MaxAge` 604800 + 7200 as a backstop.
- No raw tenant, thread or person id, approver id, `sub`, stop `reason` text or tool arguments in logs, spans or metric labels; `tracestate` never sent; `causation_id` of an event caused by a Kin command = the command's `jti`.
- **Retention (R2-7):** the `runs` KV (run records), the `approvals` KV (approval state, R2-3) and the mjti index keep entries for `MaxAge` = 604,800 (maximum run life) + 604,800 (maximum hold) + 86,400 (margin) = 1,296,000 s (15 days); a hold refreshes the run record's `until`.
- **No run record (R2-7):** `Approve` refuses with `PermissionDenied` whenever the run record is missing, home or lite. Runs already in flight when R3 is deployed have no record: their pending approval therefore times out (`approval.resolved{reason:"timeout"}`), the tool call is refused, the model is told, and the run finishes with its normal outcome. No production lite app exists yet; the deploy note says so.
- **Optional, movable space (contract erratum E-4, Kin's ruling):** thread settings may carry no `space` (absent or empty); a non-empty space must be well-formed; an update MAY set, change or clear it. Stop matching always uses the thread's CURRENT settings, so after a move the new space's stops apply from the next step and the old space's stop no longer matches. Private assistant threads follow their source conversation's space through Kin's update. A thread without a space has `Space == ""` and `SpaceKnown = true`.
- Every NATS and Restate call has a context timeout. Tests run with `mise exec -- go test … -count=1`, without `-short`, in the foreground; `mise run lint` 0 issues.

## Review Focus

1. Two gateways: a cancel applied on A is refused at start on B even when B's watcher is paused — Task 6 `TestCancelSeenAcrossGateways`.
2. A command for a run of another tenant key (same raw tenant, other issuer) → refused like an absent approval/target — Tasks 4, 5.
3. A continuation whose held state was written by another tenant key → `continuation_expired`, never readable — Task 3.
4. Clock skew: `iat` 61 s ahead or `decided` > now + 60 s → refused; a timed stop never ends before `decided + duration` — Tasks 1, 5.
5. A cancel arriving before its `SendMessage` prevents the run, including at the second gateway (CAN-5) — Task 6.

---

## File Structure

| File | Responsibility |
|---|---|
| `internal/appauth/commands.go`, `actionhash.go` (new) | command types; `VerifyApproval`, `VerifyControl`; target shape rules; action hash v1 |
| `internal/runkeys/` (new) | thread keys and run keys (§12.7) |
| `internal/heldstate/` (new) | sealed held-run store: `Put`, `Claim`, `Release`, `Delete`, sweeper |
| `internal/runrecord/` (new) | durable run record (tenant key, issuer key, issuer key, at, mjti, state) in KV `runs`; mjti index `appmjti.<tk>.<at>.<mjti>` → run id |
| `internal/approvalstate/` (new) | one CAS record per approval in KV `approvals`: state, decision, keyed approver (R2-3, E-3) |
| `internal/appcontrols/` (new) | Kin stop and cancel records: atomic `Apply`, authoritative `Check*`, sweeper, fail-closed decode |
| `internal/agent/approval.go`, `controls.go`, `run.go`, `thread.go`, `hold.go`, `continuation.go`, `lander.go`, `appcancel.go` | run-side behaviour |
| `internal/apigw/server.go` (Approve), `control.go` (ApplyAppControl), `app.go` (continuation), `appcred.go` (issuer cert check) | entry points |
| `internal/appfake/appfake.go` | signing helpers |
| `internal/conformance/list_test.go` | R3 runners |

## Order and parallelism

**R3 starts after the one-protocol migration has merged.** Then: 1 ∥ 1b → (2 → 3) ∥ 4 ∥ 5 ∥ 11a ∥ 11b ∥ 13 → 6 → 7 → 7b → 11 → 8 → 9 → 12 → 10.
- 13 (app `SendMessage` and the `messages` digest) runs after Task 1 and before Task 12, in parallel with Tasks 2–5. **It must merge together with, or before, the `docs/app-send` contract change:** until it lands, `proto.TestContractProtoCopy` and `appauth.TestDriftAgainstProto` disagree with the contract. **Avoid conflicts with 4 and 11a** (`internal/apigw/server.go`): 13 keeps its handler in `internal/apigw/app.go`; whichever merges second rebases. 12 then removes the app use of the v1 `SendMessage`.
- 7b (`end_thread`) needs Task 6 (cancel) and Task 7 (hold); its signal-order test completes once Task 11 lands.
- 12 (remove the legacy run-token path) runs after signed approvals (4), controls (5, 6, 7b), the watch token (11b) and the app `SendMessage` (13) are in, and before the coverage task 10; it also refuses app message tokens on `laenenai.agentruntime.v1.ThreadService/SendMessage` (SND-2, `TestAppSendOnV1PathRefused`).
- 11b (the watch token) touches `internal/appauth` (a new file `watch.go`) and `WatchRun` in `internal/apigw/server.go`. **Avoid conflicts with 1** (`internal/appauth/registry.go` alias table: 11b only adds `app-watch+jwt`/`app-watch+jwt` to it after 1 merges) and **with 11a and 4** (`internal/apigw/server.go`: whichever merges second rebases).
- 11a (the `natsx` retention and `GetRunStatus` parts of Task 11) is independent and may run in parallel with Tasks 2–5; it touches `internal/natsx/natsx.go`, `internal/apigw/runstatus.go` and `runtime.proto` (+ vendored copy). **Avoid conflicts with 4** (`internal/apigw/server.go`: 11a adds `GetRunStatus` in its own file; whichever merges second rebases).
- 11 (the `RunSignals` outbox) follows Task 7, because it adds an enqueue at each event-publishing site that Tasks 4, 6 and 7 create.
- 1b (optional space in `appauth/settings.go`) touches only `internal/appauth/settings.go` and its tests; **avoid conflicts with 1** (`internal/appauth/commands.go`, `registry.go`): 1b merges first if both are ready.
- 2/3 touch only `internal/runkeys`, `internal/heldstate`.
- 4 touches `internal/runrecord`, `internal/approvalstate`, `internal/runsignals` (creates the `RunSignals` object with `Transition`, the single writer of approval records), `internal/apigw/server.go`, `internal/apigw/appcred.go`, `internal/agent/approval.go`, `internal/agent/run.go` (one write at run start), `cmd/runtime/main.go` (binding). **Avoid conflicts with 5:** 4 owns `appcred.go`; 5 imports it after 4 merges, so 5 merges after 4.
- 5 touches `internal/appcontrols`, `internal/apigw/control.go`, `internal/agent/controls.go`, `internal/controls/watcher.go`.
- 6 (cancel) needs 4 (run record) and 5 (records). 7 (hold) needs 3, 4, 6. 8 (continuation) needs 7. 9, 10 last.
- 14a (app label, per-app model key, early metrics, dashboards) runs after 1 and in parallel with 2–5 (it touches `internal/appauth/registry.go`, so it rebases on 1); 14b (stuck-work, signal and control gauges) runs after 7 and 11, before 10. **Avoid conflicts with 11** (`internal/runsignals`): 14b merges after 11.

---

### Task 1: Verify signed approval and control commands

**Files:**
- Create: `internal/appauth/commands.go`, `commands_test.go`, `actionhash.go`, `actionhash_test.go`
- Modify: `internal/appauth/registry.go` (the two typs), `internal/appfake/appfake.go` (`SignControlAs`, `SignApprovalAs`)

**Interfaces:**
- Consumes: `Registry.Verify`, the replay store used by `VerifyMessage`, `jcs.Canonicalize`.
- Produces:
  - `type ApprovalCommand struct { Iss, Tenant, Thread, MJTI, Run, Approval, ActionHash, Approver, Decision, Confirmation, JTI string; IAT, EXP int64 }`
  - `type ControlTarget struct { Kind, ID, Name, Hash, Space, MJTI, Person, ConnectionID string }`
  - `type ControlCommand struct { Iss, Tenant, Action, Reason, JTI string; Target ControlTarget; Seq uint64; Decided, DurationSeconds, IAT, EXP int64 }`
  - `func (r *Registry) VerifyApproval(ctx context.Context, raw string, now time.Time, replay authn.ReplayCache) (ApprovalCommand, error)`
  - `func (r *Registry) VerifyControl(ctx context.Context, raw string, now time.Time, replay authn.ReplayCache) (ControlCommand, error)`
  - `func ActionHash(tool string, args json.RawMessage) (string, error)`
- [ ] **Step 1: Failing tests**
  - `TestActionHashVectors`: every action-hash vector in `fixtures/jcs-vectors.json`; the README `write_file` example → `sha256:101089334341e13f0be543f69d8de49edfd5f0c3ce4bd1e6473529e8ff1c8843`; `1e21` → `unsafe_number` (APR-1).
  - `TestCommandLifetime`: 300 accepted, 301 refused (LIF-3, LIF-4); `TestCommandExpired` (`exp` < now − 60), `TestCommandIatFuture` (`iat` = now + 61), `TestCommandBadSignature`, `TestCommandAlgNone` → refused.
  - `TestCommandWrongDeployment` (DEP-4); `TestCommandReplayAcrossNodes` (REP-2).
  - `TestControlAtApprovalEndpointRefused` (NAM-2: an `app-control+jwt` at the approval endpoint is refused like an unknown typ).
  - `TestControlClaimsValid`: unknown action; `stop` without reason; reason > 200; duration > 2,592,000; `decided` > now + 60 → refused.
  - `TestControlTargetShapes` (finding 12), one row each: `space` without id; `thread`/`run` without id; `skill`/`tool` without name; `tenant` with id/name; `cancel_run` with kind ≠ `thread` or without `mjti`; `stop`/`resume` with `mjti` set; `hash` on a non-skill → refused.
- [ ] **Step 2: Run, expect FAIL** — `mise exec -- go test ./internal/appauth/ -run 'ActionHash|Command|Endpoint|Control' -count=1`.
- [ ] **Step 3: Implement** — strict decoding like `settings.go`; verification through `Registry.Verify` (generation check included).
- [ ] **Step 4: Run, expect PASS**, plus `./internal/appauth/ ./internal/appfake/`.
- [ ] **Step 5: Commit** `feat(appauth): verify signed approval and control commands; action hash v1 (§9, §10, §16)`

### Task 1b: Optional space in thread settings (erratum E-4)

**Files:**
- Modify: `internal/appauth/settings.go`, `internal/appauth/claims_test.go`, `internal/agent/thread.go` (update rule at :311; `ThreadOwner` and its checks at :506, :537, :541, :561), `internal/apigw/app.go` (newer-settings check at :363; `ThreadOwner` claim and owner check at :80, :122), `internal/apigw/app_send_test.go`, `internal/apigw/app_test.go` (R5-1)
- Space is **not** part of ownership identity: `ThreadOwner` keeps `Tenant` and `Thread` only (the `Space` field is removed; the stored-owner comparisons drop it), and the newer-settings check at `app.go:363` no longer compares `Space`. A `CreateThread` retry with the same document stays idempotent; a retry with a later version whose space moved is handled as an update, not `already_exists`.

**Interfaces:**
- Produces: `Settings.Space` may be `""`; no freeze rule: an update may set, change or clear `space`.
- [ ] **Step 1: Failing tests**
  - `TestSettingsSpaceOptional`: `space` absent → accepted, `Space == ""`; `space` empty → accepted; `space` `"bad space"` → refused (SPC-2).
  - `TestUpdateSpaceMayChange`: stored `""` → `"spc_1"` accepted; `"spc_1"` → `"spc_2"` accepted; `"spc_1"` → no space accepted; `"bad space"` refused (R3-3).
  - `TestSendMessageAfterSpaceMove`: a message token names a newer `settings_version` whose space moved; the fetched settings are accepted, stored, and the message runs (R5-1).
  - **Implementation-review note (1):** `CreateThread` with a settings document whose version is later than the stored one applies the full §2.8 update rules: the version must be strictly greater (equal and identical → idempotent; equal and different → refused), tightening applies now and loosening from the next run, and the identity fields (`thread`, `tenant`, `owner`, issuer) must match. It never overwrites the stored settings blindly. Test `TestCreateThreadLaterVersionFollowsUpdateRules`: a later version that loosens `model_calls` does not loosen a running run until its next run; a later version with a different owner is refused; a lower version is refused.
  - `TestCreateThreadRetryAfterSpaceMove`: `CreateThread` with the original document after an update moved the space → idempotent success (no `already_exists`), the stored settings keep the newer space (R5-1).
  - `TestUpdateSpaceClearStopsMatching` (SPC-3, clearing half): an S1 stop stops a run in S1; an update clears the space; from the next step the S1 stop no longer matches, while a tenant-wide stop still does.
  - `TestSpaceMoveAppliesNextStep` (SPC-3, moving half; in `internal/agent`, with Task 5's `CheckRun`): an S2 skill stop is in force; a running run in S1 is not stopped; `UpdateThreadSettings` moves the thread to S2; the run is stopped at its next step; an S1 stop no longer matches it.
- [ ] **Step 2: Run, expect FAIL** — `mise exec -- go test ./internal/appauth/ ./internal/agent/ ./internal/apigw/ -run 'SettingsSpace|UpdateSpace|SpaceMove|SendMessageAfterSpaceMove|CreateThreadRetryAfterSpaceMove' -count=1` (`TestSpaceMoveAppliesNextStep` and `TestUpdateSpaceClearStopsMatching` are written here and run green once Task 5 lands; until then they are skipped with `t.Skip("needs Task 5")`, removed in Task 5).
- [ ] **Step 3: Implement** — in the id loop, `space` is checked only when present and non-empty.
- [ ] **Step 4: Run, expect PASS**, plus `./internal/appauth/ ./internal/apigw/`.
- [ ] **Step 5: Commit** `fix(appauth): space in thread settings is optional (erratum E-4)`

### Task 2: Thread and run keys (§12.7)

**Files:**
- Create: `internal/runkeys/runkeys.go`, `internal/runkeys/runkeys_test.go`

**Interfaces:**
- Consumes: `keyring.KeyManager`, `natsx.WorkspaceKEKID`, `seal.NewRecordWriter/Reader`, `seal.NewRecordAddress`, a JetStream KV `threadkeys-<tk>`.
- Produces:
  - `func runkeys.Open(ctx context.Context, js jetstream.JetStream, km keyring.KeyManager, tk tenancy.Key) (*Keys, error)`
  - `func (k *Keys) ThreadKey(ctx context.Context, at string) (keyring.DEK, error)` — creates once (KV `Create`, conflict → read), key id `runkeys:thread:<at>`
  - `func (k *Keys) NewRunKey(ctx context.Context, at, run string) (keyring.DEK, []byte, error)` — returns the run DEK and its sealed form (sealed under the thread key, address `("runkey", tk, at, run)`)
  - `func (k *Keys) OpenRunKey(ctx context.Context, at, run string, sealed []byte) (keyring.DEK, error)`
  - `func (k *Keys) DestroyThreadKey(ctx context.Context, at string) error` — for R5's `ShredThread`; KV `threadkeys-<tk>` has `History: 1`, and destroy is `kv.Purge`, purge the stream subject (R2-7), then check
- [ ] **Step 1: Failing tests**
  - `TestRunKeyBoundToRun`: a sealed run key for (tk, ktA, runA) does not open as runB, ktB, or another tenant key (same raw tenant, other issuer).
  - `TestThreadKeyCreatedOnce`: a second `ThreadKey` call returns the same key and leaves the record's revision unchanged.
  - `TestThreadKeyConcurrentCreate`: concurrent `ThreadKey` calls return the same key.
  - `TestThreadKeyLosesCreateRace`: when another writer creates the record between the read and the `Create`, `ThreadKey` returns the competing key.
  - `TestWorkspaceWrapRefusedAsRunKey`: a workspace wrapped DEK for thread `thread-<at>` is refused as the runkeys thread key for `<at>`.
  - `TestDestroyThreadKeyKillsRunKeys`: after `DestroyThreadKey`, `OpenRunKey` fails for every run of that thread.
  - `TestDestroyThreadKeyLeavesNoHistory`: after `DestroyThreadKey`, `kv.History(<at>)` holds no value with the wrapped key's bytes and the underlying stream has no message for that subject (R2-7).
- [ ] **Step 2: Run, expect FAIL.** `mise exec -- go test ./internal/runkeys/ -count=1`
- [ ] **Step 3: Implement**; tests use `internal/testenv` NATS and `internal/testenv/keys.go`.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(runkeys): tenant → thread → run key hierarchy (§12.7)`

### Task 3: Sealed held state, claimed once, swept

**Files:**
- Create: `internal/heldstate/heldstate.go`, `heldstate_test.go`, `sweeper.go`, `sweeper_test.go`

**Interfaces:**
- Consumes: Task 2 `Keys`.
- Produces:
  - `type State struct { PrevRunID, MJTI, ApprovalID, Tool, ActionHash string; Arguments json.RawMessage; Label labels.Label; Messages []llm.Message; Approvals int; HeldUntil int64; Skill, SkillHash string }`
  - `func Open(ctx context.Context, js jetstream.JetStream, keys *runkeys.Keys, tk tenancy.Key) (*Store, error)` — object bucket `held-<tk>` (MaxAge 604800 + 7200), claim KV `heldclaim-<tk>`
  - `func (s *Store) Put(ctx context.Context, at, run string, st State) error`
  - `func (s *Store) Claim(ctx context.Context, at, run, claimant string, now time.Time) (State, error)` — `kv.Create(<at>.<run>, claimant)`; if it exists with the **same** claimant, returns the state again (idempotent retry); another claimant, absent or past `HeldUntil` → `ErrExpired`
  - `func (s *Store) Release(ctx context.Context, at, run, claimant string) error` — deletes object and claim after the continuation journaled the state
  - `func (s *Store) Peek(ctx context.Context, at, run string, now time.Time) (State, error)` — read without claiming, for the gateway's synchronous checks (R2-4); `ErrExpired` when absent, past `HeldUntil` or already claimed by another
  - `func (s *Store) Sweep(ctx context.Context, now time.Time) (int, error)` — removes objects past `HeldUntil + 3600` and every `heldclaim-<tk>` entry whose object is gone (R2-4)
- [ ] **Step 1: Failing tests**
  - `TestHeldRoundTrip`: Put, Claim → same State; stored bytes contain no argument or message canary.
  - `TestClaimSameClaimantIdempotent`; `TestConcurrentContinuationsOneWins` (two claimants race: one State, one `ErrExpired`) (finding 9).
  - `TestHeldExpired`: Claim after `HeldUntil` → `ErrExpired`.
  - `TestHeldOtherTenantKey` → `ErrExpired` (Review Focus 3).
  - `TestHeldStateSweptAfterHeldUntil`: unused state is gone after `Sweep(HeldUntil+3601)`, and its sealed bytes too.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement**; the run key's sealed form travels in the object's metadata.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(heldstate): sealed held runs, claimed once, swept (§9a)`

### Task 4: Durable run record and signed approvals

**Files:**
- Create: `internal/runrecord/runrecord.go`, `runrecord_test.go`, `internal/apigw/appcred.go`, `internal/apigw/appcred_test.go`, `internal/apigw/app_approve_test.go`, `internal/approvalstate/approvalstate.go` + test, `internal/runsignals/object.go` (the `RunSignals` virtual object with `Transition` only; Task 11 adds `Enqueue`, `Head`, `Ack`, `Fail`, the `RunSignalDelivery` service and the signals) + `transition_test.go`, binding in `cmd/runtime/main.go`
- Modify: `internal/agent/run.go` (write the record at start, update state at end), `internal/agent/approval.go` (event fields), `internal/apigw/server.go` (`Approve`)
- Avoid conflicts with: Task 5 (`internal/agent/controls.go`, `internal/apigw/control.go`).

**Interfaces:**
- Produces:
  - `type runrecord.Record struct { TenantKey tenancy.Key; IssuerKey tenancy.IssuerKey; AT, MJTI, Space string /* start-time copy, audit only, never used for stop matching (R4-4) */; State string /* running|finished|held|cancelled */; PendingApproval string /* approval id while one is pending or held, else empty (R3-6) */ }`, KV `runs` (MaxAge 1,296,000 s, R2-7), `Put`, `Get` (absent → `ErrNotFound`), `SetState` (CAS); `PutMJTIIndex(tk, at, mjti, run)` and `RunForMJTI(tk, at, mjti) (run string, err error)` (absent → `ErrNotFound`), written by `appSend` before the run starts (R2-2)
  - **`RunSignals` virtual object (keyed `<tk>/<run>`) with the exclusive handler `Transition(TransitionInput{ApprovalKey, From, To, Author string; Decision, Approver string; Signals []Signal}) (TransitionResult{Won bool; Current approvalstate.Record}, error)`, created in this task** with no signals (Task 11 adds them). It is the **only** writer of approval records (W3-2): creation (`none → pending`, author `run:<run id>`), the run's `pending → held|expired` (`run:<run id>`), `Approve`'s `pending → decided` (`approve:<command jti>`), and later the cancel, continuation and sweeper transitions. A call to it from a run is a journaled call outside `restate.Run`.
  - `type approvalstate.Record struct { State string /* pending|decided|held|cancelled|expired */; Decision string; Approver string /* Kin's opaque keyed id, as signed */; Author string; Outcome string; Version int }`, KV `approvals` key `<tk>.<run>.<approval>` (MaxAge 1,296,000 s); `Create` (pending, by the run in the requesting step), `Transition(ctx, key, from, to Record) (won bool, current Record, err error)` — one CAS on the KV revision
  - `func requireIssuerCert(ctx context.Context, iss string, reg *appauth.Registry) error` in `appcred.go`: reads the entry with `Registry.Current` and reuses main's `appClientCertOK` (`internal/apigw/app.go`); do not duplicate the pin check
  - `approvalRequest` gains `ActionHash`, `Label *labels.Label`; `approvalDecision` gains `Approver`, `CommandJTI`
- [ ] **Step 1: Failing tests**
  - `TestApprovalRequestedCarriesActionHash` (label, arguments, phrase on a Kin thread).
  - `TestAppApproveRequiresCommand` (APR-3); `TestAppApproveOwnershipLookupErrorRefuses` (record missing or KV error → `PermissionDenied`, never the role path) (finding 5).
  - `TestAppApproveRequiresServiceCredential`; `TestAppApproveCredentialOfOtherIssuer` (issuer-B cert with an issuer-A command → refused).
  - `TestAppApproveMismatchHash` (APR-2); `TestAppApproveIDsMustMatch`; `TestAppApproveBindings` (command `mjti` or `thread` differs from the run record → refused) (finding 13).
  - `TestAppApproveOtherTenantKey` → `NotFound` (Review Focus 2); `TestAppApproveConfirmation`; `TestAppApproveRecordsApprover` (approver from the signature; `causation_id` = jti; approver never in logs).
  - `TestApproveWithoutAppApprovalUnauthenticated` (every app; RM-2); `TestActionProfileRefusal` (`unsafe_number`).
- [ ] **Step 2: Run, expect FAIL.** `./internal/runrecord/ ./internal/apigw/ -run 'AppApprove|Cred'`, `./internal/agent/ -run 'ApprovalRequestedCarries|ActionProfile'`
- [ ] **Step 3: Implement** — `Approve`: read the run record (fail closed); for every app require `app_approval` + the issuer certificate (a missing `app_approval` → `unauthenticated`, RM-2), verify, bind, confirm. The role-based path is deleted, and its tests move to signed approvals. **Decide (R2-3)** is ONE CAS on the approval record, made by calling `RunSignals/Transition` (author `approve:<command jti>`; W3-2), never by the gateway directly, `pending → decided{decision, approver}`:
  - the gateway wins the CAS → it sends a durable one-way Restate call `ApprovalDelivery/Deliver(approval key)` (idempotency key = the approval key), whose handler resolves the run's awakeable, retrying 10 attempts from 1 s doubling to a 60 s cap (about 5 minutes); then the gateway answers OK. If the one-way send itself fails (ingress down), the gateway answers `Unavailable`; the decision is already recorded, so Kin's re-signed retry takes the E-3 "same decision" path, which re-sends the delivery (R4-3);
  - **delivery backstop (R4-3):** while waiting, the run also wakes on a durable Restate sleep and reads its approval record, first after 60 s, then doubling to a 15-minute cap (60, 120, 240, 480, 900, 900, … s); a `decided` record is acted on at once, so an approved action never waits for `approval_wait_seconds`. Journal bound: for the maximum wait of 86,400 s that is at most 4 + ⌈(86,400 − 900) / 900⌉ = 4 + 95 = 99 polls, about 200 journal entries (a sleep and a read each) per approval. **Trigger (exactly):** delivery is exhausted (`Deliver` gave up after its 10 attempts) **and** the run's approval record is unreadable (3 consecutive failed reads at a poll); only then does the run stop with outcome `stopped`, reason `decision_delivery_failed`, counted on `agentruntime.app.refusals{reason="decision_delivery_failed"}`, and lands with it. **This reaches Kin only through landing, which is R4** (`// R4:` in Task 7); in R3 Kin sees it in the run's events through `WatchRun`;
  - the gateway loses the CAS → it reads the record and applies erratum E-3 (Task 7);
  - the run's timeout path makes the same change from `pending` (`→ held`, `→ expired`) through `RunSignals/Transition` (author `run:<run id>`), as a journaled call from the run's handler (not inside `restate.Run`), and the cancel path through the same handler (Task 6); if the run loses because the record is `decided`, it proceeds with the stored decision.
  "Accepted" is answered only after winning the CAS. The run, not the gateway, publishes `approval.resolved`.
  - Add `TestDecideOrderings` (R3-2), a table with one explicitly ordered hook per row; every row asserts the tool call counter, whether held state exists, the Approve answer and the final approval record state:
    | Row | Order | Tool calls | Held | Approve | Record |
    |---|---|---|---|---|---|
    | timeout wins | run CAS `pending→held` before the gateway's CAS | 0 | yes | `approval_not_pending` | held |
    | gateway wins, then timer | gateway CAS `pending→decided`, then the timer fires; the run's CAS loses and it follows the stored decision | 1 | no (no `Put`, no `Lander`, no held event) | OK | decided |
    | gateway wins, delivery fails | gateway CAS wins, `Deliver` never reaches the run; the run's next poll finds `decided` and acts within that poll interval (at most 15 minutes, 60 s for an early decision; asserted with a fake clock), not at the wait's timer | 1 | no | OK | decided |
    | decision undeliverable | gateway CAS wins, delivery fails, and the run's record reads fail | 0 | no | OK | decided; run ends `stopped` / `decision_delivery_failed` |
    | cancel first | handler CAS `pending→cancelled`, then Decide | 0 | no | `approval_not_pending` | cancelled |
    | decide first | Decide CAS wins, then cancel | 0 (the run's pre-tool cancel check stops it) | no | OK | decided (cancel answers `stale` for the approval; the run ends `cancelled`) |
  - **Implementation-review note (2):** `TestDecideOrderings` also asserts the poll bound with a fake clock: the first poll at 60 s, then 120, 240, 480, and every later interval capped at 900 s.
  - Keep `TestDecideVsTimeoutRandom` as a supplement: 200 iterations, both sides released by a barrier, asserting the same invariants.
- [ ] **Step 4: Run, expect PASS**, plus full `./internal/apigw/ ./internal/agent/`.
- [ ] **Step 5: Commit** `feat(approvals): Kin-signed approvals on home threads, fail closed, issuer-bound credential (§9, §2.2)`

### Task 5: App stop and resume

**Files:**
- Create: `internal/appcontrols/records.go`, `records_test.go`, `check.go`, `check_test.go`
- Modify: `internal/apigw/control.go` (`ApplyAppControl`), `internal/agent/controls.go`, `internal/controls/watcher.go` (Kin keys share the `Ready` gate; undecodable records fail closed)

**Interfaces:**
- Consumes: Task 1 `VerifyControl`; Task 4 `requireIssuerCert`, `runrecord`.
- Produces:
  - `type Record struct { Seq uint64; State string; Decided, DurationSeconds int64; Version int }`
  - `func StopKey(tk tenancy.Key, kind, name, hash, space string) string` — `app.<tk>.<kind>.<name>.<hash|_>.<space|_>`
  - `func (s *Store) ApplyStop(ctx context.Context, tk tenancy.Key, cmd appauth.ControlCommand, now time.Time) (Result, error)` — CAS on the record revision; `Result` = `Applied|Stale`
  - `type RunScope struct { TK tenancy.Key; AT, Run, MJTI, Space string; SpaceKnown bool; Skills []SkillRef /* {Name, Hash} */; Tools []string }` — `Space` comes from the thread's **current** settings (the Thread object's `Settings`), read in the same journaled step as the check, **never** from `runrecord.Record.Space`, which is a start-time copy for audit only (R4-4)
  - `func (s *Store) CheckRun(ctx context.Context, sc RunScope, now time.Time) (Stop, bool, error)` — authoritative KV reads; `SpaceKnown == false` → stopped (fail closed)
- [ ] **Step 1: Failing tests**
  - `TestApplyStale` (CTL-1); `TestApplySameSeqNewJTI` (CTL-2); `TestStopsSurviveRestart` (CTL-3); `TestTimedStopEndsAtDecided` (CTL-4); `TestResumeExactTarget` (CTL-5, CTL-6); `TestAppResumeLeavesOperatorStop`.
  - `TestApplyConcurrentStopResume` (finding 4): a hook between read and write interleaves stop seq 5 and resume seq 6 on two Stores; final state `resumed`, seq 6. `TestOneRecordPerTarget`: after apply, exactly one KV key exists for the target.
  - `TestSpaceAndTenantStopsAreSeparateTargets`, `TestSpaceStopsPerSpace`, `TestSpaceStopNeverMatchesEmptySpace` (a space stop never matches a thread with no space), `TestSpaceUnknownFailsClosed` (finding 3, SPC-1).
  - `TestSpaceStopThreeThreadKinds`: an S1 skill stop stops a space conversation in S1 and a private assistant thread whose source is in S1; it does not stop a direct conversation (no space) or a private thread under a direct conversation; a tenant-wide stop stops all four.
  - `TestPinnedVersionStop` (finding 11): stop `skill X@hashA` stops runs with X@hashA, not X@hashB; stop `skill X` stops both.
  - `TestThreadTargetSpaceMismatchRefused`, `TestTargetMustBelongToTenant`, `TestUnknownSpaceAccepted` (a space id unknown to the runtime is stored within the tenant key; it can match nothing until a thread carries it) (finding 12).
  - `TestUnimplementedActions`.
  - `TestAppRecordUndecodableFailsClosed` (counted, tenant key stopped) and `TestAppViewNotReadyRefusesStart` (finding 8).
  - `TestApplyAppControlRequiresServiceCredential`, `TestApplyAppControlCredentialOfOtherIssuer` (finding 5).
  - `TestStopAppliesNextStep` in `internal/agent` (reason shown only as an untrusted notice, never logged).
- [ ] **Step 2: Run, expect FAIL** — `mise exec -- go test ./internal/appcontrols/ ./internal/apigw/ ./internal/agent/ -run 'Apply|Stops|Timed|Resume|Space|Pinned|Target|Unimplemented|Undecodable|NotReady|StopAppliesNextStep' -count=1` (finding 16).
- Task 5 removes the SPC-3 skips in `internal/agent/thread_settings_integration_test.go` (`TestUpdateSpaceClearStopsMatching`, `TestSpaceMoveAppliesNextStep`) and replaces them with real assertions, so its `-run 'Space'` filter cannot pass silently while they are skipped.
- [ ] **Step 3: Implement** — `checkRunStart`/`checkModelStep`/`checkToolCall` call `CheckRun` (journaled via `restate.Run`) and the operator snapshot; stricter wins.
- [ ] **Step 4: Run, expect PASS**, plus `./internal/controls/`.
- [ ] **Step 5: Commit** `feat(controls): Kin stop and resume, one CAS record per target, space and version targets, fail closed (§10)`

### Task 6: cancel_run, durable

**Kin's Task 3 review:** cancelling a held run removes its held state with `heldstate.Discard` (new in Task 3: the owner-free delete, no claim needed), never `Claim` + `Delete`; `TestCancelHeldRunDiscardsState` proves the held state is gone and a later continuation is refused.

**Files:**
- Create: `internal/appcontrols/cancel.go`, `cancel_test.go`, `internal/agent/appcancel.go` (Restate service `AppControl` with handler `Cancel`), `internal/agent/appcancel_integration_test.go`, `internal/apigw/app_cancel_test.go`
- Modify: `internal/apigw/control.go` (route `cancel_run` to the Restate service as a request-response call, **without an idempotency key**: the CAS record decides applied vs stale, R2-2), `internal/apigw/app.go` (refuse a cancelled mjti, authoritative read), `internal/agent/approval.go` (check cancel after any wait return), `cmd/runtime/main.go` (bind the service)

**Interfaces:**
- Produces:
  - `const CancelWindow = (900 + 604800 + 60) * time.Second`
  - `func CancelKey(tk tenancy.Key, at, mjti string) string` — `appcancel.<tk>.<at>.<mjti>`
  - `func (s *Store) ApplyCancel(ctx context.Context, tk tenancy.Key, at string, cmd appauth.ControlCommand, now time.Time) (Result, error)` — record `{seq, state, decided, until = decided + CancelWindow}`, CAS; separate from stop keys
  - `func (s *Store) Cancelled(ctx context.Context, tk tenancy.Key, at, mjti string, now time.Time) (bool, error)` — authoritative read. **An error is never recorded as cancelled (R2-5):** at `SendMessage` it answers `Unavailable`; in the run the step retries 3 times 500 ms apart and returns the error as a value (so `restate.Run` does not retry forever), then the run stops with outcome `stopped`, reason `controls_unavailable`, and lands normally (R4)
  - `func (s *Store) SweepCancels(ctx context.Context, now time.Time) (int, error)`
  - Restate `AppControl/Cancel(ctx, CancelInput{TK, AT, MJTI, Command})` (R2-2), steps each journaled:
    1. `RunForMJTI` (the index written by `appSend`) and the run record:
       - no index, or index present but no run record → not started: go to step 2 (the early-cancel record); terminal, no retry loop (R3-1 c);
       - run record `finished` → return `stale` (CAN-4);
       - run record `held` (landed `AWAITING_APPROVAL`, contract E-5 §9a.9) → step 2's `ApplyCancel` runs first (a re-signed duplicate → `stale`), then CAS the approval record (`PendingApproval`) **`held → cancelled`**: won → return `applied`, and no continuation can run; lost because it is already `decided` (a continuation won first) → return `stale` (R4-1);
       - run record in another final state (`finished`, `cancelled`) → `stale` (CAN-8);
    2. `ApplyCancel` (CAS on `appcancel.<tk>.<at>.<mjti>`): `stale` → return `stale` (CAN-6: a re-signed duplicate has the same seq);
    3. if the run is running with a `PendingApproval`: change that approval record `pending → cancelled` through `RunSignals/Transition` (R2-3); a record already `cancelled` (whatever the author, e.g. the run got there first, W4-1) counts as done; then resolve the awakeable;
    4. return `applied`.
    **Every approval-record change in this handler (steps 1 and 3) is made by calling `RunSignals/Transition` (WR2-1), with `Author` = `cancel:<tk>.<at>.<mjti>:<seq>`; a replay that finds its own author counts as won. Task 4 creates the `RunSignals` virtual object with this `Transition` handler and no signals; Task 11 adds the enqueues.**
    **Retry policy (R3-6):** bounded by the attempt cap only: initial 200 ms, factor 2, max interval 30 s, max 30 attempts (about 15 minutes). After exhaustion the invocation fails; the cancel record (if step 2 ran) and the run's own authoritative checks at start, after every wait and before every tool remain the fail-closed backstop. An undecodable record is a terminal error (counted), with the stop still in force (Task 5).
  - `ApplyAppControl` waits for the handler result with a 10 s timeout. If Restate is unavailable or times out → `Unavailable`, never `applied`; Kin's re-signed retry then gets `stale` if the first attempt did apply, and the cancel is in force.
- [ ] **Step 1: Failing tests**
  - `TestCancelWindowIsCeiling`: `until` = `decided + 605760` with thread `max_run_seconds` 60 and 604800 (finding 1).
  - `TestCancelSeqSeparateFromThreadStop` (thread stop seq 7, then cancel seq 1 → applied; cancel seq 9 then thread resume seq 8 → applied) and `TestCancelSeqPerMJTI` (finding 2).
  - `TestCancelNextStep` (CAN-1); `TestCancelWhileAwaitingApproval` (CAN-3); `TestCancelAfterFinish` → `stale` (CAN-4); `TestCancelBeforeStart` (CAN-5); `TestCancelDuplicate` → `stale` (CAN-6).
  - `TestCancelSeenAcrossGateways`: gateway A applies; gateway B with its watcher paused refuses `SendMessage` (finding 8, Review Focus 1).
  - `TestCancelThenTimeoutDoesNotHold`, `TestCancelBeforeApprovalResolvedToolNeverRuns`, `TestCancelResolveCrashRecovers` (the `AppControl/Cancel` invocation is killed after `ApplyCancel`; Restate's retry resolves the awakeable; the run ends `cancelled`, never holds or lands) (finding 7).
  - `TestCancelRefusalCountedNoIds`: each refusal increments `agentruntime.app.refusals{reason="cancelled"}` with no id labels.
  - `TestCancelHandlerCompletesWithoutRun` (no index entry → handler completes `applied`, `SendMessage` with that mjti is then refused) and `TestCancelHandlerFinishedRunStale` (R2-2 a, d).
  - R3-1, one test per case: `TestCancelBetweenCheckAndStart` (a hook applies the cancel after `appSend`'s check and before the run's first step; the run ends `cancelled` before any model call, no landing) (a); `TestIndexWriteFailureNoRun` (the index write fails → `SendMessage` answers `Unavailable`, no run starts) (b); `TestCancelIndexWithoutRunTerminal` (index present, no run record → early-cancel record written, `applied`, the handler completes in one attempt) (c); `TestCancelHeldRun` (held run → its approval record becomes `cancelled`, the cancel answers `applied`) and `TestCancelHeldRunDecidedStale` (record already `decided` → `stale`) (d).
  - R4-1, through the real gateway path (CAN-7, CAN-8): `TestCancelHeldRunThenContinuationRefused` (cancel acknowledged `applied`, then a continuation → `continuation_expired`, the held action's tool counter stays 0); `TestContinuationThenCancelStale` (continuation wins `held → decided`, then the cancel → `stale`, the held action runs exactly once); `TestCancelFinalRunStale` (a run landed in a final state → `stale`).
  - `TestCancelRestateDownNotApplied`: Restate ingress unreachable → `ApplyAppControl` answers `Unavailable` (R2-2 b).
  - `TestCancelResignedDuplicateStale`: same seq, new jti → `stale` from the handler, not a cached `applied` (R2-2 c).
  - `TestCancelCheckErrorNotRecordedAsCancel`: KV error during a step check → run ends `stopped` / `controls_unavailable`, not `cancelled` (R2-5).
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement**; `appSend` writes the mjti index **before** starting the run, and an index write error → `Unavailable`, the run never starts (R3-1 b). The run checks `Cancelled` from the authoritative KV (journaled) **at run start, before any model call** (`checkRunStart`, R3-1 a), at each step, after every approval wait returns, before executing an approved tool and before holding. A cancelled start ends `cancelled` with no landing.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(controls): durable Kin cancel_run with its own seq and the platform-ceiling window (§10a)`

### Task 7: Hold awaiting approval

**Kin's Task 3 review: the held-state size limit.** `heldstate` seals at most **1 MiB** per held run. Task 7 sets the held-state limit deliberately (a named constant, at or below that ceiling, with the reason in its comment) and checks the size **before** sealing. Oversize state is never truncated: the hold is refused with the clear reason `hold_state_too_large` (audited, no content), and the run ends awaiting approval as **refused** (the action is not performed; `approval_resolved{expired}` is not faked). Test: `TestHoldStateTooLargeRefused` — a run whose held state would exceed the limit ends refused with that reason, no held record is written, and the sealed store holds nothing for the run.

**Files:**
- Create: `internal/agent/hold.go`, `internal/agent/lander.go`, `internal/agent/hold_integration_test.go`
- Modify: `internal/agent/approval.go`, `internal/apigw/server.go` (`Approve` refuses held/finished)

**Interfaces:**
- Consumes: Task 3 `heldstate`; Task 4 `runrecord`, `Run/Decide`; Task 6 `Cancelled`.
- Produces:
  - `type Pending struct { ApprovalID, Tool, ActionHash string; Label labels.Label; HeldUntil int64 }`
  - `type Lander interface { LandAwaitingApproval(ctx context.Context, run string, p Pending) error }` — R3 `noopLander` (`// R4: LandRun`)
  - event `approval.resolved{reason: "held", held_until}` published in the **same journaled step** that decides the timeout; run record state → `held`; `RUN_FINISHED` outcome `awaiting_approval`
  - `Approve` on a non-pending approval follows contract erratum E-3 (§9, agreed by Kin):
    - the SAME (run, approval, decision, approver) re-signed by Kin's outbox after success → the original success, and the action ran once (test `TestApproveResignedSameDecisionIdempotent`, APNP-1); its `jti` is still checked and recorded, so a byte-identical replay stays `unauthenticated`. This includes an `Approve` arriving after a continuation already moved the record `held → decided` with the same (decision, approver): it gets the original success, and the action still runs once through the continuation (`TestApproveAfterContinuationSameDecision`, APNP-1; R5-3);
    - a different decision or approver on a decided approval → `FailedPrecondition` `approval_not_pending` (`TestApproveDifferentDecisionRefused`, APNP-2);
    - a held, expired or unknown approval → `FailedPrecondition` `approval_not_pending` (`TestApproveAfterHoldRefused`, APNP-3);
    - the approver is stored and compared **exactly as Kin sends it** in the signed command: `ApprovalCommand.Approver` is Kin's opaque, per-tenant keyed id. No runtime key is involved (R3-5). It lives only in the approval record (`approvalstate.Record.Approver`) and the access-controlled audit stream; it is never logged, put in telemetry or used as a metric label
- [ ] **Step 1: Failing tests**
  - `TestHoldOnTimeout`; `TestNoHoldWhenZero`; `TestHoldUsesTightenedHold` (hold tightened to 0 mid-wait → expires, nothing stored) (finding 14).
  - `TestApproveAfterHoldRefused` and `TestApproveRacingTimeout` (exactly one of {tool ran, held}; the Approve answer agrees) (finding 6).
  - `TestCancelledRunNeverHeld` (a cancelled mjti found after the wait → `cancelled`, no `Put`, no `Lander`) (findings 7, 16).
  - E-3 (R2-1): `TestApproveResignedSameDecisionIdempotent` (APNP-1: original success, no second resolve, the tool's call counter is 1); `TestApproveDifferentDecisionRefused` (APNP-2: other decision or other approver); `TestApproveAfterHoldRefused` extended to held, expired and unknown approvals (APNP-3); `TestApproveSameJTIReplayRefused` (byte-identical replay → `unauthenticated`, before the comparison); `TestApproverNotLogged` (an approver canary appears in no log, span or metric label).
- [ ] **Step 2: Run, expect FAIL.** `./internal/agent/ -run 'Hold|ApproveAfterHold|ApproveRacing|CancelledRunNeverHeld'`, `./internal/apigw/ -run ApproveAfterHold`
- **Capabilities (design §9a, §12.1, §12.3):** `hold_unavailable`, `approval_unavailable` and "treat the hold as 0 after a capability loss" (`appauth.EffectiveHoldSeconds`, read per step) are already on main; do not reimplement them. This task adds `ExpireOnCapabilityRemoval(ctx, issuer)`, driven by `Registry.Subscribe()`: when a change removes `signals` or `landing` from an entry (not a suspension: an endpoint or audience change only pauses), every held approval of that issuer moves `held → expired` at once through `RunSignals/Transition` (author `capability_off`). An entry removal stops the issuer's live runs (reason `policy`). Tests `TestCapabilityRemovalExpiresHeld` (a later continuation gets `continuation_expired`, `GetRunStatus` answers `ended`; CAP-9), `TestCapabilitySuspensionKeepsHeld` (SIG-25: an endpoint or audience change leaves held approvals held until `held_until`).
- [ ] **Step 3: Implement** — the hold: journaled `Cancelled` check, run key, `Put`, held event, then the record change `pending → held` as a journaled call to `RunSignals/Transition` (author `run:<run id>`; W3-2), `Lander`, finish. **Implementation-review note (3):** `decision_delivery_failed` is used only when delivery is exhausted **and** the approval record is unreadable (Task 4); a timeout, a hold or a failed delivery alone never produces it.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(agent): hold a run awaiting approval, sealed, with a terminal held event (§9a)`

### Task 7b: `end_thread` (design §12.6)

**Kin's Task 3 review:** ending a thread removes each held run's state with `heldstate.Discard` (the owner-free delete from Task 3), not `Claim` + `Delete`; `TestEndThreadDiscardsHeldState`.

**Files:**
- Create: `internal/appcontrols/endthread.go`, `endthread_test.go`, `internal/apigw/end_thread_test.go`
- Modify: `internal/appauth/commands.go` (action `end_thread`, target thread), `internal/apigw/control.go`, `internal/apigw/app.go` (`CreateThread`, `UpdateThreadSettings`, `SendMessage` refuse an ended thread), `internal/agent/controls.go` (run start checks the tombstone atomically), `internal/agent/appcancel.go`

**Interfaces:**
- Produces: tombstone KV key `appended.<issuer key>.<at>` (KV `threadends`, history 1) → `{ended_at}` (no tenant data; never expired; survives `shred` and `offboard_tenant`); `func (s *Store) Ended(ctx, issuer tenancy.IssuerKey, at string) (bool, error)`.
- Behaviour: `end_thread` writes the permanent tombstone **first**, so new messages and run starts are refused from then on; it then cancels every running and held run of the thread in W-1 order (`approval_resolved{cancelled}` then `run_stopped{thread_ended}`), lists **again** after the cancels and cancels any run that started in between (anything that passed its start check before the tombstone), and answers `applied` only after that second pass (a re-signed or repeated copy: `stale` per seq). A retry after a partial failure redoes the two cancel passes and stays idempotent. Afterwards `CreateThread` (a replay included), `UpdateThreadSettings` and `SendMessage` answer `failed_precondition thread_ended`; run start reads the tombstone authoritatively, so a message accepted just before `end_thread` never starts. A later `resume`, whatever its seq, never revives the thread. It does not shred.
- [ ] **Step 1: Failing tests:** `TestEndThreadCancelsRunningAndHeld` (END-1; the signal order is asserted once Task 11 lands); `TestEndThreadTombstoneRefuses` (END-2: `CreateThread` replay, `UpdateThreadSettings`, `SendMessage`); `TestEndThreadResumeNeverRevives` (END-3); `TestEndThreadOtherTenant` (END-4: refused, like an absent thread); `TestEndThreadResigned` (END-5: `stale` per seq); `TestEndThreadRaceWithSendMessage` (a message accepted just before never starts its run); `TestEndThreadRaceStartBetweenListAndTombstone` (a run started between the first listing and the tombstone in the old order is cancelled by the second listing in the new order).
- [ ] **Step 2: Run, expect FAIL** — `mise exec -- go test ./internal/appcontrols/ ./internal/apigw/ ./internal/agent/ -run 'EndThread' -count=1`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(controls): end_thread with a permanent tombstone (one-protocol §12.6)`

### Task 8: Continuation

**Kin's Task 3 review:** the claimant passed to `heldstate.Claim` is the **verified** continuation's `mjti` (the new message token's `jti`, after its signature and replay checks), never a value from the request body; and the continuation compares the held state's `ApprovalID` with the approval command's `approval`. A mismatch is refused (`failed_precondition` `approval_mismatch`) and the held state stays unclaimed. Tests: `TestContinuationClaimsWithVerifiedMJTI` (a second continuation with another `mjti` cannot claim the same held state) and `TestContinuationApprovalIDMismatchRefused`.

**Files:**
- Create: `internal/agent/continuation.go`, `internal/agent/continuation_integration_test.go`
- Modify: `internal/apigw/app.go` (accept `continuation`), `internal/agent/thread.go`, `internal/agent/run.go`, `internal/apigw/server.go` (lite path still refuses `continuation`)

**Interfaces:**
- Produces:
  - `type ResumeChecker interface { CheckResume(ctx context.Context, st heldstate.State, sc appcontrols.RunScope) error }` — R3: Kin/operator stops for the tool and `(Skill, SkillHash)` (`// R4: GetRunContext resume mode; R2: GetStatus`)
  - errors (`FailedPrecondition`, fixed messages): `continuation_expired`, `approval_mismatch`, `label_above_ceiling`, `tool_not_allowed`
- [ ] **Step 1: Failing tests**
  - `TestContinuationExpired` (CON-1) and `TestContinuationMismatch` (CON-2) and `TestContinuationLabelAboveCeiling` assert the **`SendMessage` RPC error and its code**, not a run outcome (R2-4); `TestContinuationRunsHeldActionFirst` (CON-3); `TestContinuationReject`; `TestApprovalsCountAcrossChain` (CON-4); `TestSecondContinuationRefused` (CON-5).
  - `TestContinuationLabelAboveCeiling`; `TestContinuationToolStopped`; `TestLiteContinuationRefused`.
  - `TestContinuationDevFilesRefused` (Kin's Task 13 review): a continuation that carries `dev_files` is refused (`invalid_argument`), exactly as one carrying `input_files` is.
  - `TestContinuationOtherThreadRefused`: command `run` ≠ `prev_run_id`, command `mjti` ≠ held `MJTI`, or thread ≠ the message token's thread → refused (finding 13).
  - `TestContinuationCancelledBeforeClaim`: the continuation's own mjti is cancelled → refused **before** `Claim`; the held state is still claimable later (finding 16).
  - `TestContinuationStopAfterPeekBeforeAction`: a Kin tool stop (and, separately, a ceiling tightening and a cancel) lands after `SendMessage`'s checks and before the held action → the action does not run; the run ends `stopped`/`cancelled` (R3-4).
  - `TestContinuationStartFailureKeepsHeldState`: Restate fails after `Claim` → a retry with the same continuation run id resumes; the approved action runs once (finding 9).
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement (R2-4)** — **synchronous, in the gateway, before `SendMessage` returns:** verify token and command → cancel check of the new mjti → bindings → `Peek` (absent, past `held_until` or claimed by another → `continuation_expired`) → action hash (`approval_mismatch`) → label vs ceiling (`label_above_ceiling`) → `ResumeChecker` (`tool_not_allowed`; in R4 also `context_revoked` from `GetRunContext` resume mode) → **last, the approval record CAS `held → decided{decision, approver}` (contract E-5 §9a.9, R4-1), made by calling `RunSignals/Transition` with `Author` = `continuation:<continuation run id>` (WR2-1), never by the gateway directly**: lost to `cancelled` (or `expired`) → `continuation_expired`; already `decided` with the same (decision, approver) and the held state not yet released → proceed (an idempotent retry of the same continuation after a failed start); otherwise `continuation_expired`. Each failure is the RPC's `FailedPrecondition` with its code. **Then, asynchronously in the run:** `Claim` (claimant = the continuation run id) in the first journaled step → **re-check immediately before the action (R3-4):** stops (`CheckRun` for the tool and `(Skill, SkillHash)`), the ceiling against the current settings, and `Cancelled` for the new mjti; any failure → delete the claim, end `stopped` (or `cancelled`), and the action does not run → execute the held action (journaled) → `Release` → continue with the held messages; starting label = held label. The only async failure is losing the claim to a racing continuation: the run ends `failed` with reason `continuation_expired` and releases nothing. If a check fails after `Claim` (none do in R3), the run deletes its claim; `Sweep` removes orphaned claim entries.
- [ ] **Step 4: Run, expect PASS**, plus `./internal/apigw/`.
- [ ] **Step 5: Commit** `feat(agent): continue a held run with a Kin approval, claimed once (§9a; resume mode is R4)`

### Task 9: Fake app, end to end, telemetry

**Files:**
- Modify: `internal/appfake/appfake.go` (`Control`, `Approval` helpers with auto `seq`)
- Create: `internal/apigw/app_r3_e2e_integration_test.go`
- [ ] **Step 1: Failing test** `TestAppR3EndToEnd`: approve → tool runs; wait passes → held → continuation → held action runs; a thread stop stops a running run; a cancel before start prevents a run on a second gateway. Canary check (finding 15) over spans, logs and metric labels: no raw tenant, Kin thread id, approver, `sub`, stop reason text or tool arguments; `correlation_id` = mjti; no outbound request carries `tracestate`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the helpers; fix gaps with their own unit tests and commits.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `test(kin): R3 end to end against the fake Kin`

### Task 12: Remove the legacy run-token path (one-protocol R3 delta 7)

Not covered by the migration plan (it defers this to R3), so it is done here, once.

**Files:**
- Modify: `internal/apigw/server.go`, `internal/apigw/auth.go`, `internal/authn/` (remove `RunClaims` and the run-token verifier), `cmd/apigw/main.go`, `cmd/artctl` and `internal/cli/` (use the dev issuer's signed objects), `cmd/devissuer` (no run tokens), tests that used run tokens
**Kin's Task 13 review:** a v1 `OutputGrant` sent by an app (`laenenai.agentruntime.v1.SendMessageRequest.output_grant`) is **refused** (`invalid_argument`), never silently dropped (`TestAppV1OutputGrantRefused`).
**Behaviour:** the unsigned `CancelRun`, `EndThread` and `GetArtifact` are no longer served (replaced by `cancel_run`, `end_thread` and app-signed access); `Approve` without `app_approval` → `unauthenticated` for every app; every legacy run token is refused.
- [ ] **Step 1: Failing tests:** `TestUnsignedRPCsNotServed` (RM-1); `TestApproveWithoutAppApprovalUnauthenticated` (RM-2, from Task 4); `TestLegacyRunTokenRefused` (RM-3).
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** — delete the code paths; `mise run check` must stay green with `artctl chat` on the signed path.
- [ ] **Step 4: Run, expect PASS**, plus `mise run check`.
- [ ] **Step 5: Commit** `feat(gateway): remove the legacy run-token path and authn.RunClaims (one-protocol R3 delta 7)`

### Task 13: App `SendMessage` and the `messages` digest (contract change M-1, §2.4)

Contract change approved by the owner on 2026-12-18 (`docs/app-send`): every app signs the messages it sends, and apps start runs with their own call.

**Files:**
- Modify: `proto/laenenai/agentruntime/threads/v1/threads.proto` — copy the contract file byte for byte (adds `SendMessage`, `SendMessageRequest`, `SendMessageResponse`); `mise run generate`
- Modify: `internal/outputgrant/grant.go` — `checkURL` refuses plain `http` unless `AllowPrivate` (today it accepts `http` always; inputs already refuse it, `inputfetch` scheme check), and `Check` refuses `max_bytes` > 5368709120. **Reuse, do not re-implement, the destination policy:** the uploader already dials through `netguard.ClientWithPolicy(timeout, netguard.NotLocal)` (the same function and policy as `inputfetch.New`), which resolves, checks every address and dials the checked address. **`ClientWithPolicy` on its own follows up to 5 redirects**; the no-redirect behaviour comes only from the uploader setting `client.CheckRedirect` to return `http.ErrUseLastResponse` (as `inputfetch.New` does for inputs). Keep both, and keep the `OUTPUT_URL_HOSTS` allowlist.
- Modify: `internal/appauth/message.go` — `messageWire.History`/`MessageToken.History` → `Messages` (json `messages`, required); add `Outputs` (json `outputs`, optional) and `appauth.OutputsDigest`; rename `HistoryDigest`/`HistoryMessage` → `MessagesDigest`/`DigestMessage`; a token with a `history` member is refused by the existing unknown-member check
- Modify: `internal/apigw/app.go` — a `threads.v1` `SendMessage` handler that verifies `app-message+jwt` and checks **one** digest for every app: `token.Messages == MessagesDigest(req.messages)`; with `context`, `len(messages) ≤ 1` (0 only with `continuation`); no `dev_files`, no model (from settings), no sandbox timeout; it checks `outputs` against `output_grant` (present together or not at all, digest per §2.4, whole-second `expires`) and **passes the grant through** to the run (converted to `outputgrant.Grant`, checked by `outputGrants.Check` as the v1 path does today; a continuation's grant applies to the continued run). It refuses (`invalid_argument`) an `output_grant` from an app **with** `files`, a `max_bytes` above 5368709120, and a present-but-empty `inputs` or `outputs` member (today `VerifyMessage` treats `"inputs":""` as absent: change it to refuse); it calls the same run start as today
- Modify: `internal/appfake/appfake.go` (`claims["messages"]`, always; `claims["outputs"]` with a grant), `cmd/devissuer/main.go` (request field `messages`, required; optional `outputs`), `internal/cli/chat/` (sign the digest of the messages it sends and, when it sends the dev output grant, the `outputs` digest; call the `threads.v1` path)
- Modify: all fixtures and tests that set `history` (`internal/apigw/app_history_test.go`, `app_send_test.go`, `two_apps_integration_test.go`, `internal/appauth/history_test.go`, `internal/cli/chat/chat_test.go`, `cmd/devissuer/main_test.go`), `internal/conformance/migration_test.go` (HIS-8, HIS-9 and HIS-10 from pending to covered; OGR-1 mapped in Task 10)

**Interfaces:**
- Consumes: `Registry.VerifyMessage`, the capability snapshot (Task 1 of the migration), the run start used by v1 `SendMessage`.
- Produces: `appauth.MessagesDigest(msgs []DigestMessage) (string, error)`; `MessageToken.Messages string`; `ThreadServiceHandler.SendMessage`.

- [ ] **Step 1: Failing tests:**
  - `TestAppSendMessageStartsRun` — a valid token and one message start a run; the response names it.
  - `TestMessagesClaimRequired` (HIS-1) — a token without `messages` → `unauthenticated`, for an app with and an app without `context`.
  - `TestMessagesDigestSingleNewMessage` (HIS-2) — with `context`, the digest over the one message is accepted (vector `single-new-message`); two messages → `invalid_argument`.
  - `TestMessagesDigestFullHistory` — without `context`, the digest over the full history is accepted.
  - `TestMessagesDigestMismatch` (HIS-3) — one changed byte in any field (content, label, tool call) → `unauthenticated`.
  - `TestContinuationSignsEmptyList` (HIS-5) — a continuation with the `empty-continuation` digest is accepted; with any other digest refused.
  - `TestHistoryClaimRefusedAsUnknown` (HIS-8) — a token carrying `history` (with or without `messages`) → `unauthenticated`, reason unknown member.
  - `TestAppSendMessageNoModelNoDevFiles` — the request type has no such fields (compile-time); the run uses the settings' model.
  - `TestMessagesVectors` (HIS-4) — every vector in `messages-vectors.json` (6), built in the exact §2.4 form (snake_case, every field present), not protojson.
  - `TestGrantedExportLands` (HIS-10) — a request with `output_grant` and the matching `outputs` claim: the run's export is uploaded through the grant (fake S3) and reported; the grant appears in no event, log or audit record.
  - `TestOutputGrantWithoutClaimRefused` (HIS-10) — `output_grant` without `outputs` → `unauthenticated`.
  - `TestOutputsClaimWithoutGrantRefused` (HIS-10) — `outputs` without `output_grant` → `unauthenticated`; a mismatched digest (one changed field value) → `unauthenticated`.
  - `TestOutputsVector` (HIS-10) — `output_grant_vectors` in `messages-vectors.json` reproduce.
  - `TestContinuationWithOutputGrant` (HIS-9) — a continuation carrying a bound `output_grant` is accepted and its export lands.
  - `TestOutputGrantRefusedWithFiles` (HIS-10) — an app with `files` that sends `output_grant` → `invalid_argument`.
  - `TestEmptyDigestMemberRefused` (HIS-10) — `"inputs":""` or `"outputs":""` → `unauthenticated`.
  - `TestOutputGrantDestinationPolicy` (OGR-1) — a host not on `OUTPUT_URL_HOSTS`; an allowlisted name resolving to `127.0.0.1`, `169.254.169.254`, `::ffff:127.0.0.1`, `fe80::1` (refused, never dialled); a 302 answer with a `Location` to a second test server: the upload fails and the second server receives **no** request (not followed); `http://` without `AllowPrivate`; userinfo; `max_bytes` 5368709121 — each refused.
  - `TestSendMessageRequestShape` (HIS-9) — for an app with and an app without `context`: no messages and no `continuation` → `invalid_argument`; a `continuation` with a message → `invalid_argument`; a `continuation` with `input_files` → `invalid_argument`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the rename, the handler and the signers; delete the separate "required without context / refused with context" branches (one check now).
- [ ] **Step 4: Mutations** — each must turn a test red, then revert: (a) skip the digest comparison → `TestMessagesDigestMismatch`; (b) accept a missing `messages` → `TestMessagesClaimRequired`; (c) allow two messages with `context` → `TestMessagesDigestSingleNewMessage`; (d) leave `label` out of the digest input → `TestMessagesDigestMismatch`; (e) accept `history` as an alias → `TestHistoryClaimRefusedAsUnknown`; (f) digest a continuation over anything but `[]` → `TestContinuationSignsEmptyList`; (g) accept a continuation carrying `input_files` → `TestSendMessageRequestShape`; (h) accept an empty request → `TestSendMessageRequestShape`; (i) skip the `outputs` check → `TestOutputGrantWithoutClaimRefused`; (j) drop the grant instead of passing it through → `TestGrantedExportLands`; (k) leave `fields` order out of the digest (sort them) → `TestOutputsVector`; (l) use `netguard.Client` without the policy, or follow redirects → `TestOutputGrantDestinationPolicy`; (m) accept `http` without `AllowPrivate` → `TestOutputGrantDestinationPolicy`.
- [ ] **Step 5: Run, expect PASS**, plus `proto.TestContractProtoCopy`, `appauth.TestDriftAgainstProto`, `mise exec -- go test ./internal/conformance/ -count=1` and `mise run check`.
- [ ] **Step 6: Commit** `feat(gateway): app SendMessage on threads.v1 and the required messages digest (contract M-1)`

### Task 10: R3 conformance coverage

**Files:**
- Modify: `internal/conformance/list_test.go`, `docs/contracts/app-runtime-v1/conformance/tests.yaml` (+ `mise run conformance-json`)
- [ ] **Step 1: Failing test** `TestR3RuntimeCovered`.
- [ ] **Step 2: Run, expect FAIL** listing the uncovered IDs.
- [ ] **Step 3: Map** DEP-4, REP-2, LIF-3, LIF-4, APR-1..3, APNP-1..3 (Task 7; APNP-1 also `TestApproveAfterContinuationSameDecision`), SPC-2 and SPC-3 (Task 1b: `TestSpaceMoveAppliesNextStep`, `TestUpdateSpaceClearStopsMatching`), CTL-1..6, CAN-1, CAN-3..6, CAN-7 (cancel first: `TestCancelHeldRunThenContinuationRefused`), CAN-8 (`TestCancelFinalRunStale`), CAN-9 (continuation first: `TestContinuationThenCancelStale`), SIG-1 (`TestApprovalRequestedSignalShape`, `TestSignalDeliveredOnce`), SIG-2 (`TestSignalAppDownThenUp`, `TestSignalOrderPerRun`, `TestSignalStaleEndsDelivery`), SIG-3 (`TestSignalCrashBetweenEventAndEnqueue`), SIG-4 (`TestSignalExpiredDroppedWithAudit`), SIG-5 (`TestGetRunStatus`, `TestGetRunStatusRequiresIssuerCert`, `TestGetRunStatusForeignIdenticalToAbsent`), SIG-6 (`TestSignalHeldResolvedDeliveredLate`), SIG-7 (`TestHeldTransitionsEmitResolved`), SIG-8 (`TestSignalOneInFlight`), SIG-10 (`TestSignalBeforeSendMessageResponse`), SIG-11 (`TestSignalActionHashOverSentTool`), SIG-12 (`TestSignalArgumentsCanary`), WAT-1 (`TestRunEventsRetention8Days`), WAT-2 (`TestWatchRunEventsExpired`), all Task 11; SIG-9 is Kin-side (`TestSignalStaleAudited` covers the runtime's audit of a STALE); SIG-14 (`TestCancelledRunEmitsRunStopped`), SIG-15 (`TestHeldTransitionCrashAfterCAS`), SIG-17 (`TestRunningRunCancelledWhileWaiting`), SIG-18 (`TestTransitionNotBlockedByDelivery`), SIG-19 (`TestHoldSignalNeverAfterCancel`), SIG-20 (`TestRunSeesCancelBeforeHandlerTransition`), SIG-22 (`TestOneDeliverChain`, `TestStaleAckIgnored`, `TestCutoffReReadEachAttempt`), SIG-23 (`TestNoSignalsWithoutCapability`: an app without `signals` gets no call; `GetRunStatus` answers `awaiting_approval`), SIG-24 (`TestEndThreadCancelsRunningAndHeld`, Task 7b: `approval_resolved{cancelled}` then `run_stopped{thread_ended}`), SIG-25 (`TestSignalsSuspendedPauseThenResume`, `TestCapabilitySuspensionKeepsHeld`), AUD-5 (`TestScopeActTable`), and SIG-21 is Kin-side (a re-send of an applied signal answers DUPLICATE, never STALE), WAT-10 (`TestWatchStreamClosesAtRunEnd`), all Task 11; SIG-16 is Kin-side (the §10a.3 exception for `run.signal`); WAT-6 (`TestWatchNoTokenRefused`), WAT-7 (`TestWatchOtherTenantRun`), WAT-8 (`TestWatchJTIReuseRefused`), WAT-9 (`TestWatchExpiredAtOpenRefused`, `TestWatchStreamOutlivesExp`), all Task 11b; SIG-13 (`TestSignalsDroppedOnShred`) and WAT-5 (`TestShredMakesEventsUnreadable`) are R5 stubs, CON-1..5, SPC-1, NAM-2 (NAM-1 removed: no aliases since the one-protocol migration), END-1..5 (Task 7b), RM-1..3 (Task 12), SND-2 (Task 12: `TestAppSendOnV1PathRefused`), HIS-1..10 and OGR-1 (Task 13 test names above), CAP-9 (Task 7; CAP-11 completes in R5) to the tests above; OBS-1..4 to the observability tests on main; SEP-1 to `TestTenantIsolationEndToEnd`. Kin-side IDs (RUN-1..3, CAN-2) have no runtime runner.
- [ ] **Step 4: Run** `mise exec -- go test ./internal/conformance/ -count=1`, then `mise run check`.
- [ ] **Step 5: Commit** `test(conformance): R3 runtime coverage`

### Task 11: Run signals and run status (contract addendum W-1, redesigned, §17)

Contract addendum W-1, redrafted and revised after its review (W1-1..W1-8): `docs/contract-w1` (W-1 APPROVED by review; final condition included) (including Kin's decisions on the watch token and cancelled runs, and W-1 round 2), README §2.2, §2.7, §2.9, §12.7, §17. It has no keepalive frame and only a minimal status call. This task merges only after the owner approves W-1. Conformance: SIG-1..8, SIG-10..12, WAT-1, WAT-2 (R3); SIG-9 is Kin-side; SIG-13 and WAT-5 are R5 (stubs until Shred); all mapped in Task 10. **This task raises `RUN_EVENTS` retention from today's 24 h to 8 days.**

**Design (from the redesign):**
- **Signals are pushed, durably, only to apps with the `signals` capability** (design §9.4; others get none and reconcile with `GetRunStatus`). A Restate virtual object `RunSignals` delivers run signals to the app's `app.agents.v1.RunSignals.ReportRunSignal` (Kin's audience values are Kin's configuration) (audience `kin-agents`, `act = runtime`, scope `run.signal`, a call token minted fresh for each attempt).
- **Capability check on every attempt (design §12.2, §12.3):** `RunSignalDelivery` reads the issuer with `Registry.Current` (authoritative generation) before each attempt, next to the cutoff. `signals` not in the thread's effective capabilities because it was **suspended** (endpoint or audience changed) → no call, the attempt is rescheduled; **removed** → the exclusive handler drops the head and everything behind it (counted, audited, no ids); registry unreachable → no call, rescheduled. Tests `TestNoSignalsWithoutCapability` (SIG-23, CAP-4), `TestSignalsSuspendedPauseThenResume` (SIG-25: no call, nothing dropped, delivered in seq order once effective again), `TestSignalsRemovedDropped`.
- **Scope `run.signal`:** add `"run.signal": {"runtime": true}` to `scopeActKinds` in `internal/appauth/calltoken.go` (main's scope-keyed §2.6 table lacks it). Test `TestScopeActTable` (AUD-5, runtime side): every row of the contract's table, `run.signal` included, and a non-runtime act refused for `run.signal`; the shared-audience load refusal is already on main (`registry.go`), asserted again here.
- **Signal shape** (a oneof):
  - `approval_requested {run_id, approval_id, tool (qualified name), arguments, action_hash, label, confirmation (destructive tools only), expires_at}`;
  - `approval_resolved {run_id, approval_id, outcome: decided|held|cancelled|expired}`;
  - `run_stopped {run_id, outcome, reason}`, with reasons including `decision_delivery_failed` and `controls_unavailable`.
- Every `ReportRunSignal` body also carries the run's `mjti` and the signal `seq` (§17). `signal_id` is deterministic (§17, WR2-1): `"sg_"` + the first 32 hex of `sha256(run_id ‖ 0x00 ‖ transition)`, with `transition` = `approval_requested/<approval_id>`, `approval_resolved/<approval_id>/<outcome>` or `run_stopped`; the outbox object ignores a second enqueue of the same `signal_id`, so retries, replays and re-enqueues are safe. The call token is accepted by Kin until `max(max life, held_until) + 24 h` (§2.9, W1-1).
- **Seq and emitters (W1-2, WR2-1):** `RunSignals` is a Restate virtual object keyed by `<tk>/<run>`; its state holds the run's queue, a set of seen `signal_id`s and a per-run counter. **The object assigns seq**: each new `signal_id` takes the next counter value (gaps are normal). Signals caused in a run step are enqueued in that journaled step.
- **Every approval-record change (WR2-1, W3-2)**, the run's own included, goes through one short exclusive handler of that object, `RunSignals/Transition(TransitionInput{ApprovalKey, From, To, Author, Signals})`: in one handler it (1) CASes the approval record (`approvalstate.Transition`) with the `Author` stored in the record (`cancel:<tk>.<at>.<mjti>:<seq>`, `continuation:<continuation run id>`, `sweeper:<held_until>`), treating "already in `To` with my `Author`" as won, then (2) enqueues the listed signals in order. A crash anywhere replays the handler, so each signal is enqueued exactly once, and because the object is the single writer that assigns seq, **seq order always matches state order**. Nobody changes the record directly:
  - creation `none → pending` by the run (author `run:<run id>`); signals: `approval_requested`;
  - `pending → decided` by `Approve` (Task 4, author `approve:<command jti>`); signals: `approval_resolved{decided}`;
  - `pending → held` / `pending → expired` by the run's timeout path (author `run:<run id>`); signals: `approval_resolved{held}` / `{expired}`;
  - `held → decided`: the continuation's gateway path calls `Transition` (request-response, 10 s timeout) instead of doing the CAS (Task 8); signals: `approval_resolved{decided}`;
  - `held → cancelled`: `AppControl/Cancel` calls `Transition` (Task 6); signals: `approval_resolved{cancelled}` then `run_stopped{stopped_by_app}`;
  - `held → expired`: the hold sweeper (Task 3) invokes `Transition` per held run at `held_until`; signals: `approval_resolved{expired}`;
  - `pending → cancelled` for a **running** run's approval: both `AppControl/Cancel` (step 3) and the run itself call `Transition` with signals `[approval_resolved{cancelled}]`: **the run's final step calls it before enqueueing `run_stopped`** (W4-1), whichever of the two comes second finds the record already `cancelled` and treats it as done (whatever the author), and the deterministic `signal_id` makes the second enqueue a no-op. So exactly one `approval_resolved{cancelled}` goes out, always before `run_stopped`. The same rule applies to any final outcome of a run with a pending approval (resolve it first, with the matching outcome).
- **One in flight (W1-3):** the object sends only the head of the queue and sends the next only after an acknowledgement or a drop, so an earlier signal is never overtaken. A `STALE` answer is counted (`agentruntime.app.signals{outcome="stale"}`) and audited as an anomaly.
- **Drop horizon (W1-1):** `max(max life, held_until) + 24 h`; the dropped head and every signal behind it are counted and audited.
- **Tool string (W1-5):** `action_hash` is computed over exactly the `tool` string and `arguments` the signal carries, using the same function as the `approval.requested` event (Task 1 `ActionHash`). That string is the runtime's tool name until R2 maps qualified names, then the qualified name (§12c); the contract states this interim (§17).
- **Sealing (W1-6):** pending signal bodies are sealed under the run key (Task 2) and opened only to send; shredding drops them (`// R5:`).
- **`run_stopped` reasons:** the contract's closed list (`stopped_by_app`, `stopped_by_operator`, `limit_steps`, `limit_time`, `policy`, `controls_unavailable`, `decision_delivery_failed`, `failed`). **A cancelled run emits `run_stopped`** (Kin's decision): reason `stopped_by_app` for a Kin `cancel_run`, `stopped_by_operator` for an operator kill, with the next per-run seq. The emitter is the cancel path: a running run that was waiting on an approval resolves it itself through `Transition` (or finds the cancel handler already did) before enqueueing `run_stopped`, so exactly one `approval_resolved{cancelled}` comes first (WR2-3, W3-2, W4-1); for a held run, the `Transition` handler above emits both in the same order. A cancel before the run starts emits nothing (there is no run). Kin treats it as idempotent with its own cancel record. Kin answers `ACCEPTED | DUPLICATE | STALE` (`STALE` = a seq not greater than one already applied for that run); all three end delivery.
- **Retry:** 1 s doubling to 5 min, until acknowledged or the drop horizon above; then counted on `agentruntime.app.signals{outcome="expired"}` and dropped with an audit record.
- **Ordering per run** by signal seq (assigned by the object). A signal that is not an approval transition (e.g. `run_stopped`) is enqueued by the run as a **journaled call to `RunSignals/Enqueue` right after** the `restate.Run` step that publishes its event (a Restate call cannot be made inside `restate.Run`); a replay re-sends it and the deterministic `signal_id` makes that idempotent: the event, then its signal, at least once, deduplicated (W3-3).
- **`WatchRun` is live view only;** nothing safety-relevant depends on it. The runtime closes an open stream after the run's final event, at the run's maximum end (or `held_until` for a held run) at the latest, and at once on shred (`// R5:`) (WR2-5).
- **Retention:** `RUN_EVENTS` keeps 604,800 + 86,400 s (8 days); `events_expired` as before.
- **`GetRunStatus(run_id) → {state: running|awaiting_approval|held|ended|unknown, held_until}`**: no seq, no content. Authentication per §2.2: Kin's service credential, mTLS with Kin's client certificate pinned in the issuer's entry, the same as `WatchRun` (Task 4's `requireIssuerCert`); the run must be owned by that issuer; another issuer's or tenant's run → `NotFound`, **byte-identical** to an absent run. It is Kin's single safety-net call when its per-run deadline passes with no landing.
- `// R4: LandRun`: landing held and final runs is still R4's `LandRun`; signals carry no transcript.

**Files:**
- Create: `internal/runsignals/` (`outbox.go`: `Enqueue`, `Head` (shared), `Ack`, `Fail` on the `RunSignals` object from Task 4; `delivery.go`: the plain Restate service `RunSignalDelivery/Attempt`; `client.go`: the `ReportRunSignal` client; tests), `internal/apigw/runstatus.go`, `internal/apigw/runstatus_test.go`, `internal/apigw/watch_expired_test.go`
- Modify: `internal/agent/approval.go`, `internal/agent/hold.go`, `internal/agent/run.go` (enqueue in the publishing step), `internal/natsx/natsx.go` (`runEventsMaxAge`), `internal/apigw/server.go` (`WatchRun` `events_expired`), `proto/laenenai/agentruntime/v1/runtime.proto` (`GetRunStatus`) with the vendored copy and `VENDORED.md` sha, `internal/appauth/calltoken.go` (scope `run.signal` in the §2.6 table), `internal/heldstate/sweeper.go` (expiry pass invoking `RunSignals/Transition`), `internal/agent/appcancel.go` and `internal/apigw/app.go` (call `RunSignals/Transition` instead of changing the record), `internal/approvalstate` (`Author` field; "already mine" counts as won), `cmd/runtime/main.go` (bind `RunSignals`)
- **Avoid conflicts with:** Tasks 4, 6, 7 (they edit `approval.go`/`run.go`): Task 11 adds one enqueue call per publishing site and merges **after Task 7**. The order becomes … → 7 → 11 → 8 → 9 → 10; the `natsx` retention and `GetRunStatus` parts may land earlier as Task 11a in parallel with Tasks 2–5.

**Interfaces:**
- Consumes: the generated client for `app.agents.v1.RunSignals` from the redrafted contract; `appauth.MintCall`; Task 4 `runrecord`; Task 4/7 approval records; `events.Event.EventID`.
- Produces:
  - `func runsignals.Enqueue(ctx restate.Context, tk tenancy.Key, run string, sig Signal) error` (no seq parameter: the object assigns it), called as a journaled call from the handler right after the `restate.Run` step that publishes the event (never inside `restate.Run`)
  - `func runsignals.SignalID(run, transition string) string`
  - `type Signal struct { ID string /* SignalID(run, transition) */; MJTI string; Kind string; Payload proto.Message }`
  - Restate handler `RunSignals/Transition(TransitionInput{ApprovalKey string; From, To string; Author string; Signals []Signal}) (TransitionResult{Won bool; Current approvalstate.Record}, error)`
  - `runEventsMaxAge = (604800 + 86400) * time.Second` (8 days), updated in place by `CreateOrUpdateStream`
  - `rpc GetRunStatus(GetRunStatusRequest{run_id}) returns (GetRunStatusResponse{state, held_until})` on `RunService`, `NO_SIDE_EFFECTS`, POST only
- [ ] **Step 1: Failing tests**
  - Outbox: `TestSignalDeliveredOnce` (Kin answers ACCEPTED, one call); `TestSignalAppDownThenUp` (Kin unreachable, then up: delivered once; a redelivery after a lost acknowledgement answers DUPLICATE and ends delivery); `TestSignalStaleEndsDelivery` (Kin answers STALE for an older seq; delivery ends); `TestSignalOrderPerRun` (signals of one run reach Kin in event-seq order, even when an earlier one retries); `TestSignalCrashBetweenEventAndEnqueue` (a crash inside the publishing step yields neither or both, never an event without its signal); `TestSignalExpiredDroppedWithAudit` (Kin down past max life + 24 h: dropped, counted, one audit record); `TestSignalCallTokenFreshPerAttempt` (each attempt's token has a new `jti`, scope `run.signal`, `act = runtime`, audience `kin-agents`); `TestSignalCarriesMJTIAndSeq` (every body carries the run's `mjti` and the signal `seq`; `signal_id` is unchanged across a replay of the step).
  - W-1 review: `TestSignalHeldResolvedDeliveredLate` (an `approval_resolved` for a held run is delivered 6 days after landing; the token's window allows it) (SIG-6); `TestHeldTransitionsEmitResolved` (held → cancelled, held → decided, held → expired each emit exactly one `approval_resolved` with the next per-run seq) (SIG-7); `TestSignalOneInFlight` (a second signal is never sent while the first is unacknowledged; a retried earlier signal never gets STALE) (SIG-8); `TestSignalStaleAudited` (an injected STALE is counted and audited) (supports SIG-9); `TestSignalBeforeSendMessageResponse` (the fake Kin receives `approval_requested` before `SendMessage` returns; the body's `mjti` equals the token's) (SIG-10); `TestSignalActionHashOverSentTool` (the fake Kin recomputes `ActionHash(sig.tool, sig.arguments)` and it equals `action_hash`) (SIG-11); `TestSignalArgumentsCanary` (an argument canary through enqueue, retries and drop appears in no log, span or metric label) (SIG-12); `TestSignalsDroppedOnShred` skipped until R5 (SIG-13); `TestSignalSealedAtRest` (the outbox state holds no plaintext argument); `TestCancelledRunEmitsRunStopped` (Kin cancel → `run_stopped{stopped_by_app}`, operator kill → `run_stopped{stopped_by_operator}`, a held run's cancel → `approval_resolved{cancelled}` then `run_stopped{stopped_by_app}`, each with the next per-run seq) (SIG-14); `TestRunningRunCancelledWhileWaiting` (`approval_resolved{cancelled}` from the cancel's `Transition`, then `run_stopped` from the run, in that seq order) (SIG-17); `TestTransitionNotBlockedByDelivery` (Kin's signal endpoint **refusing** and, separately, **hanging**: `Approve`, a held-run cancel and a continuation each complete within 10 s; delivery resumes in seq order when the endpoint returns) (SIG-18); `TestApproveTimeoutAfterTransitionWon` (`Approve`'s call times out after its `Transition` won; Kin's re-signed copy takes the E-3 same-decision path and gets the original success; the tool runs once) (W4-2); `TestRunSeesCancelBeforeHandlerTransition` (a hook pauses the cancel handler between `ApplyCancel` and its `Transition`; the run sees the cancel, resolves the approval itself, then enqueues `run_stopped`; exactly one `approval_resolved{cancelled}`, before `run_stopped`; and the reverse order too) (SIG-20); `TestOneDeliverChain` (an `Enqueue` racing an `Attempt` that just popped the last item starts at most one chain; a stale chain's `Attempt`/`Ack`/`Fail` is ignored), `TestStaleAckIgnored` (in the same chain and signal, a late `Ack` and a late `Fail` for an earlier attempt, and an `Ack` with a mismatched `signal_id`, are each ignored and counted; the head and the chain are unchanged) and `TestCutoffReReadEachAttempt` (a signal queued while running is not dropped at max life + 24 h once the run is held; it is dropped at `held_until` + 24 h) (SIG-22); `TestHoldSignalNeverAfterCancel` (a cancel injected between the run's hold step and its record change: the object serializes them, so Kin's final state is cancelled and seq order matches state order) (SIG-19); `TestHeldTransitionCrashAfterCAS`, one row per emitter (cancel, continuation, expiry): the handler is killed after the record change and before the enqueue; the replay finds its own author, counts as won, enqueues once, and the signal is delivered exactly once; the cancel still answers `applied` (SIG-15); `TestSignalIDDeterministic` (the same run and transition give the same id; a re-enqueue is ignored and keeps its seq); `TestWatchStreamClosesAtRunEnd` (an open stream closes after the final event, and at the maximum end or `held_until` at the latest, with a fake clock) (WAT-10); `TestGetRunStatusRequiresIssuerCert`; `TestGetRunStatusForeignIdenticalToAbsent`.
  - Content: `TestApprovalRequestedSignalShape` (qualified tool name, arguments, action hash, label, confirmation only for destructive tools, `expires_at`); `TestRunStoppedSignalReasons` (`decision_delivery_failed`, `controls_unavailable`); no signal carries a transcript.
  - Telemetry: signal payloads (arguments, labels) never appear in logs, spans or metric labels.
  - Retention: `TestRunEventsRetention8Days` (`MaxAge` 691,200 s; an existing 24 h stream is updated in place).
  - `TestWatchRunEventsExpired` → `OutOfRange` `events_expired`, never an empty stream.
  - `TestGetRunStatus`: each state (`running`, `awaiting_approval`, `held` with `held_until`, `ended`, `unknown` for a missing run record of an owned run); another tenant key's run → `NotFound` identical to absent; the response has no seq, no content and no field beyond state, held_until and the run id (SIG-5).
  - `TestShredMakesEventsUnreadable`: skipped with `t.Skip("R5: ShredRun/ShredThread")`.
- [ ] **Step 2: Run, expect FAIL** — `mise exec -- go test ./internal/runsignals/ ./internal/natsx/ ./internal/apigw/ ./internal/agent/ -run 'Signal|RunEventsRetention|WatchRunEventsExpired|GetRunStatus|Shred' -count=1`.
- [ ] **Step 3: Implement (W3-1, W4-2, W4-3)** — `RunSignals` is a Restate virtual object keyed by `<tk>/<run>`; its exclusive handlers `Transition`, `Enqueue`, `Ack(chainID, signalID, answer)` and `Fail(chainID, signalID)` are short and make **no network calls**; its **shared** handler `Head() (Head{ChainID, Signal, Attempt}, bool)` is read-only. Delivery is a separate plain Restate **service** `RunSignalDelivery` with handler `Attempt(tk, run, chainID)`: it reads `Head` (shared, so it never waits for or blocks the lock), re-reads the run record and computes the cutoff `max(max life, held_until) + 24 h` **on every attempt**, sends `ReportRunSignal` once with a **3 s** HTTP timeout (rule: attempt timeout ≤ a third of any caller's budget; `Approve`, `ApplyAppControl` and the continuation's `Transition` call have 10 s), then calls `Ack` (ACCEPTED, DUPLICATE or STALE; STALE also counted and audited) or `Fail`. `Ack` pops and, if the queue is not empty, sends `Attempt` again at once; `Fail` increments the attempt and sends `Attempt` as a delayed one-way message (1 s doubling to 5 min). **One chain per run:** `Head` carries a chain id stored in the object; `Enqueue`/`Transition` start a chain (new id) only when nothing is in flight; an `Attempt`, `Ack` or `Fail` whose chain id is not current returns at once. **Final W-1 condition:** `Ack`, `Fail` and the cutoff drop apply **only when the chain id, the `signal_id` and the attempt number all match the current head**; otherwise they are ignored and counted on `agentruntime.app.signals{outcome="ignored_answer"}` (no ids), so a late `Ack` never pops a signal that was not sent and a late `Fail` never starts a second chain. **End conditions:** acknowledged; the cutoff has passed (drop the head and every signal behind it, counted and audited, and end the chain); the run is shredded (`// R5:` drop all). Load bound: at the 5-minute cap, about 4,300 attempts per run over the 15-day maximum window. Regenerate the code; copy `runtime.proto` to the contract directory.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(runs): durable run signals to Kin, 8-day run events, events_expired and GetRunStatus (addendum W-1, §17)`

### Task 11b: The watch token for `WatchRun` (W-1, §2.2)

**Files:**
- Create: `internal/appauth/watch.go`, `internal/appauth/watch_test.go`, `internal/apigw/watch_token_test.go`
- Modify: `internal/appauth/registry.go` (typ `app-watch+jwt`), `internal/apigw/server.go` (`WatchRun`), `internal/appfake/appfake.go` (`SignWatch`)

**Interfaces:**
- Consumes: `Registry.Verify` and the replay store; Task 4's `requireIssuerCert` and run record.
- Produces:
  - `type WatchToken struct { Iss, Tenant, Run, JTI string; IAT, EXP int64 }`
  - `func (r *Registry) VerifyWatch(ctx context.Context, raw string, now time.Time, replay authn.ReplayCache) (WatchToken, error)`: ES256, `aud` = the deployment id, `exp − iat` ≤ 60 s, §2.7 rules, `jti` recorded once
  - `WatchRun` for **every** app (design §9.5): requires mTLS with the issuer's pinned certificate **and** a watch token in `Authorization: Bearer` when the stream **opens**; the run's tenant key must equal `KeyFor(token.Iss, token.Tenant)` and `token.Run` must equal the requested run, otherwise `NotFound`, identical to absent. The open stream is not cut at `exp`. There is no run-token exception. `GetRunStatus` stays mTLS-only.
- [ ] **Step 1: Failing tests**
  - `TestWatchNoTokenRefused`: certificate, no token → `Unauthenticated` (WAT-6).
  - `TestWatchOtherTenantRun`: a valid token whose run belongs to another tenant key → `NotFound`, identical bytes to an absent run (WAT-7).
  - `TestWatchJTIReuseRefused` (WAT-8).
  - `TestWatchExpiredAtOpenRefused` and `TestWatchStreamOutlivesExp` (a stream opened in time keeps receiving events after `exp`, with a fake clock) (WAT-9).
  - `TestWatchTokenLifetime`: `exp − iat` = 60 accepted, 61 refused; `TestWatchFormerTypRefused` (CUT-1: a `kin-watch+jwt` is refused like an unknown typ).
- [ ] **Step 2: Run, expect FAIL** — `mise exec -- go test ./internal/appauth/ ./internal/apigw/ -run 'Watch' -count=1`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(watch): Kin-signed watch token for WatchRun on Kin threads (W-1, §2.2)`

---

### Task 14a: App label, per-app model key, early metrics and dashboards (owner, 2026-12-18)

Owner-approved 2026-12-18. Contract change **T-1** (README §2.2 and TEL-1): the issuer entry gains a required `name` and an optional `litellm_key_ref`, and the registry `name` is the `app` label in telemetry. Order: after Task 1 (it touches `internal/appauth/registry.go`), in parallel with Tasks 2–5. The parts that need holds (7), controls (5) or signals (11) are Task 14b.

**Files:**
- Modify: `internal/appauth/registry.go`, `registrykv.go`, `apply.go` — `Issuer.Name` (required, `^[a-z][a-z0-9-]{1,30}$`, unique across entries, and `telemetry.LooksLikeID(name)` false), `Issuer.LiteLLMKeyRef` (optional; if set it must equal exactly `model-keys/` + the entry's own `name`: one segment under the fixed prefix, so `model-keys/other-app`, `model-keys/<name>/x`, `conn/…`, `kin-conn/…` and any other path are refused); refused at file load and at KV apply; `DiffRegistries` shows both (a `name` change needs `--confirm`: it breaks the label's continuity on dashboards). The key's **value** never appears in YAML, KV, the diff or any error.
- Modify: `deploy/dev/issuers.yaml` (`name: dev`), `cmd/artctl` (diff output), the docs of the issuer file.
- Modify: `internal/telemetry/metrics.go` — extend `idPatterns` (today `con_`, `at_`, `run_`, a ULID, 32+ hex) with the prefixes `tn_`, `ap_`, `pw_`, `th_` and the versioned `tm[0-9]*_` (`(^|[^a-z0-9])(tn|ap|pw|th|tm[0-9]*)_`), so `LooksLikeID` (and the name check above) refuses them; `TestLooksLikeIDPrefixes` covers each.
- Modify: `internal/telemetry/metrics.go`, `allowlist.go`, `metrics_test.go` — a typed `AppName` label (constructed only from a loaded registry entry, so a raw `iss` cannot become one); `app` on every instrument (`agentruntime.runs`, `run.duration`, `model.calls`, `model.duration`, `model.tokens`, `tool.calls`, `sandbox.start.duration`, `approvals`, `app.refusals`, `input.fetch.bytes`); the boolean `app` label on `agentruntime.runs` is removed (every run is an app run after Task 12; the dev issuer is `app="dev"`); span attribute `agentruntime.app` and log key `app` on the allow-lists. `TestNoAppNameInMetricLabels` becomes `TestAppLabelIsRegistryNameOnly` (TEL-1): every `app` value equals a loaded entry's `name`; no label key or value contains `://`, an `iss`, or passes `LooksLikeID`. Update `internal/conformance/migration_test.go` (TEL-1 → the new test).
- Modify: the call sites that record metrics (`internal/agent`, `internal/apigw`, `internal/inputfetch`, `internal/sandbox`) — the run carries its `AppName` from run start (looked up once from the verified issuer), never re-derived from a token.
- Create: `internal/modelkeys/modelkeys.go`, `modelkeys_test.go` — reads the secret at `model-keys/<name>` from OpenBao (KV v2 mount `model-keys`, path `<name>`, field `key`) with the runtime's own OpenBao identity; caches it, refreshes every 5 minutes, and uses a value for at most 15 minutes after its last successful read. **Fails closed:** an entry with `litellm_key_ref` whose key cannot be read (never read, or older than 15 minutes) refuses the model call with stop reason `model_key_unavailable`; it never falls back to the deployment key. An entry without `litellm_key_ref` uses `LITELLM_API_KEY`.
- Modify: `internal/llm/client.go`, `types.go` — the key is per call (`Request.APIKey`, never logged or put in an error); every request body carries LiteLLM `metadata: {"app": <name>, "tenancy": <tm_…>}` and nothing else (no raw tenant, person, thread or run id, and **never the `tn_` tenancy key**). Create `internal/modelkeys/tenancytag.go`: `TenancyTag(app AppName, tk tenancy.Key) (string, error)` = `tm<v>_` + first 32 hex of HMAC-SHA256(secret, u32-length-prefixed `"tenancy-metadata"`, name, `tk.String()`), where `<v>` is the KV v2 version of the secret read. The secret is at `runtime/telemetry/tenancy-tag` (KV v2 mount `runtime`, field `key`; generated by `artctl` at first setup; rotation writes a new version), readable only by the runtime's own OpenBao identity (no app policy names it). Same cache and fail-closed rule as the model keys: unreadable → the model call is refused (`model_key_unavailable`), never sent without metadata or with a fallback tag. `tm_` is never used as a key, subject or address anywhere. Check the field name against the LiteLLM version in the dev stack and record it in the code comment.
- Modify: `cmd/runtime/main.go` (wiring), `internal/agent/run.go` (pick the key by the run's issuer).
- Create: new instruments (all labels typed, bounded, on the metric allow-list, never tenant, person, thread or run ids):
  - safety: `agentruntime.app.refusals` gains `app` and a **closed** `reason` set (`RefusalReasons()`): `signature`, `replay`, `registry_stale`, `registry_unavailable`, `unknown_typ`, `unknown_member`, `audience`, `expired`, `digest_mismatch`, `label_above_ceiling`, `hold_unavailable`, `capability_off`, `rate_limited`, `other`;
  - dependencies: `agentruntime.model.errors` {app, model_class, kind: `timeout` | `rate_limited` | `upstream_5xx` | `refused` | `key_unavailable`}; `agentruntime.model.catalog.age` (gauge, s); `agentruntime.registry.age` (gauge, s since the last registry update or generation check) and `agentruntime.registry.invalid_records` (gauge); `agentruntime.dependency.errors` {kind: `nats` | `restate` | `openbao` | `litellm`};
  - capacity: `agentruntime.sandboxes` (gauge {state: `warm` | `busy` | `failed`, backend}); start-time percentiles come from the existing `agentruntime.sandbox.start.duration` histogram;
  - cost: `agentruntime.model.tokens` with `app` and `model_class` (exists, gains `app`).
- **Our own observability, separate from Kin's (owner, 2026-12-18).** Locally, agent-runtime has its own OpenObserve; Kin's (15080) is only an opt-in second destination.
  - Modify: `deploy/dev/compose.yaml` — an `openobserve` service for agent-runtime on **`127.0.0.1:15180`** (host side; checked free, and not in Kin's list 5432, 8080, 8090–8093, 8190, 8191, 8290, 8490, 8498, 8499, 15080, 18192, 18292, 18392), overridable with `AR_OPENOBSERVE_PORT`, with its own named data volume (`agent-runtime-openobserve-data`). Pin the image by version.
  - Modify: `scripts/dev.sh` — on first start, generate dev-only root credentials (random password) into `deploy/dev/openobserve/.credentials` (mode 0600, **git-ignored**, never printed or logged), reuse them after; start the container; wait for `/healthz`. The telemetry block now exports to **our** instance by default (Go processes through `OTEL_EXPORTER_OTLP_*`, agentgateway through its own pair), no longer to Kin's.
  - **Forwarding to Kin's, opt-in:** `OBSERVE_FORWARD_KIN=1` starts an **OpenTelemetry Collector** (`otel/opentelemetry-collector-contrib`, pinned; compose profile `forward-kin`, OTLP/HTTP on `127.0.0.1:14318`) and points every exporter at it; the collector's one pipeline per signal fans out to both OpenObserve instances (`otlphttp/ours`, `otlphttp/kin`, each with its own Basic header from the environment). **Collector, not two exporters:** agentgateway takes exactly one OTLP endpoint, and the Go SDK's env configuration takes one, so a fan-out in one place keeps every component unchanged. If Kin's instance does not answer, the collector's Kin exporter retries and drops; our copy is unaffected. Today's behaviour (export only to Kin's) is gone.
  - Modify: `scripts/dev-reset.sh` — stops and removes our OpenObserve container, its volume and `deploy/dev/openobserve/.credentials` (each named as it is removed); never touches Kin's containers or volumes.
  - Modify: `.gitignore` — `deploy/dev/openobserve/.credentials`.
  - **Port-clash check:** `scripts/dev.sh` refuses to start (with the port and the variable that sets it) if any port it binds is in Kin's list above or already in use by another process; the list lives in one place (`scripts/ports.sh`, sourced by both scripts). Test: `scripts/dev_ports_test.sh` (run by `mise run check`) asserts every default port in `dev.sh` and `compose.yaml` is outside Kin's list and unique.
  - Modify: `scripts/observe-verify.sh` and the `observe:verify` task — verify **our** instance (port 15180, credentials from the git-ignored file) by default; also check Kin's instance only when `OBSERVE_FORWARD_KIN=1` (then the same trace id must be in both, so cross-boundary trace links can still be checked). Still read-only against Kin's.
- Create: `deploy/observe/dashboards/overview.json`, `safety.json`, `cost.json`, `capacity.json` (OpenObserve dashboard JSON); `signals.json` follows in 14b. **Neutral:** they filter only on service `agent-runtime*` (the `service.name` prefix the dev launcher sets) and the runtime's own labels, never on a Kin stream, org or host, so they load into any OpenObserve.
- Create: `scripts/observe-dashboards.sh` and mise tasks:
  - `observe:dashboards:check` (offline, part of `mise run check`): parses every dashboard and runs the reference test below, and fails if a dashboard names anything but the runtime's service and labels;
  - `observe:dashboards:load`: imports the dashboards through OpenObserve's dashboards API into the folder **`agent-runtime`** (created if missing). The target defaults to **our local instance** (`http://127.0.0.1:${AR_OPENOBSERVE_PORT:-15180}`, org `default`, the generated credentials) and is a setting for other deployments (`OBSERVE_DASHBOARDS_URL`, `OBSERVE_DASHBOARDS_ORG`, `OBSERVE_DASHBOARDS_FOLDER`, credentials from the environment). It prints the target first. **It never writes to Kin's instance:** it refuses a target whose port is 15080 or that equals Kin's configured address, whatever else is set. Re-running it updates the same dashboards (matched by title in the folder) rather than duplicating them.
- **Production:** export goes wherever the deployment's configuration says (`OTEL_EXPORTER_OTLP_*`); the runtime ships no default destination. Document in `docs/operations/observability.md` (new): the variables, the dashboard loader's settings, and the **collector fan-out** for a deployment that also wants a shared copy (one collector, one pipeline per signal, two `otlphttp` exporters, each with its own credentials from the deployment's secret store).
- Create: `internal/telemetry/dashboards_test.go` — `TestDashboardMetricsExist`: every metric name referenced by a query in `deploy/observe/dashboards/*.json` is in `telemetry.MetricNames()` (a new exported list built from the instrument table), and every label a query filters or groups by is on the metric allow-list.

- [ ] **Step 1: Failing tests:**
  - `TestIssuerNameRequiredAndUnique` — missing, malformed (`Kin`, `a`, 32 characters, `app_01J9…`-shaped), duplicate names refused at file load and at KV apply; the diff shows a name change and requires `--confirm`.
  - `TestLiteLLMKeyRefConfined` — at file load **and** at KV apply, each refused: `model-keys/other-app` (another name), `model-keys/<name>/x` (two segments), `model-keys/` (empty), `conn/ap_…/x`, `kin-conn/x`, `../model-keys/<name>`, an absolute path; only `model-keys/<name>` is accepted. A key value placed in YAML (any `key:`/`api_key:` member) is refused as an unknown member.
  - `TestLooksLikeIDPrefixes` — `tn_…`, `ap_…`, `pw_…`, `th_…`, a hex-shaped `tm_<32 hex>`, `tm1_<32 hex>` and `tm12_<32 hex>` are id-shaped; `kin`, `console`, `dev`, `team` are not.
  - `TestTenancyTagSecretFailsClosed` (MET-6) — the secret never readable, and last read 16 minutes ago: the model call is refused (`model_key_unavailable`) and the fake LiteLLM receives no request.
  - `TestTenancyTagRotation` (MET-7) — write version 2 of the secret: new calls carry `tm2_…`, the earlier call carried `tm1_…`, and the values differ for the same app and tenancy.
  - `TestTenancyTagSecretNotInAppPolicies` (MET-7) — the policies `artctl issuers apply` creates for apps (`conn/<ak>/…`) and `model-keys/` grant nothing on `runtime/telemetry/`; checked against the dev OpenBao: an app identity's read is denied.
  - `TestAppLabelIsRegistryNameOnly` (TEL-1) — after recording every instrument, every `app` label equals a loaded `name`; nothing carries `://` or an id.
  - `TestEveryInstrumentHasAppLabel` — each instrument in `MetricNames()` except the global gauges (`model.catalog.age`, `registry.age`, `registry.invalid_records`, `dependency.errors`, `sandboxes`) records `app`.
  - `TestModelCallUsesAppKey` — an app with `litellm_key_ref` calls the (fake) LiteLLM with its key; an app without uses the deployment key.
  - `TestModelKeyFailsClosed` — OpenBao unreachable at first use, and a cached key older than 15 minutes: the model call is refused (`model_key_unavailable`) and the fake LiteLLM receives **no** request with the deployment key.
  - `TestModelKeyCanary` — a canary key value appears in no log line, span, event, audit record or error string (reuse the telemetry canary harness).
  - `TestLiteLLMMetadata` — every request body carries `metadata` with exactly `app` and `tenancy`, where `tenancy` matches `^tm[1-9][0-9]*_[0-9a-f]{32}$`, equals `TenancyTag` for the run's app and tenancy, differs between two apps for the same tenant, and never equals or contains the `tn_` key.
  - `scripts/litellm_callbacks_check.sh` — read-only: asks the configured LiteLLM for its callback configuration (the admin endpoint of the pinned LiteLLM version, with the deployment key from the environment, never printed) and fails if any `success_callback` or `failure_callback` is set that sends data outside LiteLLM's own database. Run by `mise run check` when the dev stack is up (skipped with a message otherwise); `docs/operations/observability.md` states the same as a production requirement.
  - `TestRefusalReasonsClosed` — recording a reason outside `RefusalReasons()` records `other`.
  - `TestDashboardMetricsExist`.
  - Conformance: MET-1 → `TestIssuerNameRequiredAndUnique`, `TestLooksLikeIDPrefixes`; MET-2 → the `--confirm` part of `TestIssuerNameRequiredAndUnique`; MET-3 → `TestModelKeyFailsClosed`; MET-4 → `TestLiteLLMMetadata`; MET-5 → `TestLiteLLMKeyRefConfined`; MET-6 → `TestTenancyTagSecretFailsClosed`; MET-7 → `TestTenancyTagRotation`, `TestTenancyTagSecretNotInAppPolicies`. Task 10 maps them.
  - `TestDashboardsNeutral` — no dashboard names a stream, org, host or service outside `agent-runtime*`.
  - `scripts/dev_ports_test.sh` — every default dev port is unique and outside Kin's list; `dev.sh` refuses a port in the list (run with `AR_OPENOBSERVE_PORT=15080`: refused, nothing started).
  - `scripts/observe_dashboards_test.sh` — the loader refuses a target on port 15080 (no request made; checked with a stub server on another port standing in as "Kin's configured address").
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Mutations** — each must turn a test red, then revert: (a) fall back to the deployment key when the app key is unreadable → `TestModelKeyFailsClosed`; (b) label with `iss` instead of `name` → `TestAppLabelIsRegistryNameOnly`; (c) include the key in the fetch error → `TestModelKeyCanary`; (d) send the `tn_` key (or the raw tenant) as the LiteLLM `tenancy` → `TestLiteLLMMetadata`; (d2) accept `model-keys/<another name>` → `TestLiteLLMKeyRefConfined`; (d3) send the call with an empty `tenancy` when the secret is unreadable → `TestTenancyTagSecretFailsClosed`; (d4) drop the version from the tag → `TestTenancyTagRotation`; (e) reference a misspelt metric in a dashboard → `TestDashboardMetricsExist`; (f) drop the port-15080 refusal in the loader → `observe_dashboards_test.sh`; (g) add 15080 as a default port → `dev_ports_test.sh`.
- [ ] **Step 5: Run, expect PASS**, plus `mise run check`; with the dev stack up, `mise run observe:dashboards:load` and `mise run observe:verify` against our instance; once with `OBSERVE_FORWARD_KIN=1` and Kin's OpenObserve up, `mise run observe:verify` finds the same trace in both (read-only against Kin's).
- [ ] **Step 6: Commit** `feat(telemetry): app label from the registry name, per-app LiteLLM key, operational metrics, our own dev OpenObserve and dashboards (contract T-1)`

### Task 14b: Stuck work, signals and controls metrics (after Task 11)

Order: after Task 11 (signals) and Task 7 (holds); before Task 10.

**Files:**
- Modify: `internal/telemetry/metrics.go` — new instruments, labels typed and bounded:
  - stuck work: `agentruntime.runs.in_progress`, `agentruntime.approvals.pending`, `agentruntime.runs.held` (observable gauges {app, age: `lt_1m` | `1m_10m` | `10m_1h` | `gt_1h`}), computed by a scan every 30 s of the run-record and approval-record keys (metadata only, never content);
  - signals (W-1): `agentruntime.signals.attempts` {app, kind: `approval_requested` | `approval_resolved` | `run_stopped`, outcome: `applied` | `duplicate` | `stale` | `failed`}; `agentruntime.signals.backlog` (gauge {app}); `agentruntime.signals.oldest_age` (gauge, s {app});
  - controls: `agentruntime.controls.active` (gauge {kind: the control target kinds of §10});
- Modify: `internal/runsignals` (attempt and backlog accounting at the outbox object), `internal/controls/watcher.go` (active count), the scanner in `internal/agent` or a new `internal/opsgauges`.
- Create: `deploy/observe/dashboards/signals.json`; extend `overview.json` with the stuck-work panels.

- [ ] **Step 1: Failing tests:** `TestStuckWorkGaugesByAgeBucket` (a run started 15 minutes ago counts in `10m_1h` for its app); `TestHeldRunsGauge`; `TestSignalAttemptsAndBacklog` (app down: attempts grow with `failed`, backlog 1, oldest age grows; app up: backlog 0); `TestControlsActiveByKind`; `TestOpsGaugeLabelsBounded` (no label value passes `LooksLikeID`); `TestDashboardMetricsExist` covers `signals.json`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Mutations:** (a) label the gauge with the run id → `TestOpsGaugeLabelsBounded`; (b) never decrement the backlog on success → `TestSignalAttemptsAndBacklog`.
- [ ] **Step 5: Run, expect PASS**, plus `mise run check`.
- [ ] **Step 6: Commit** `feat(telemetry): stuck-work, signal and control gauges and the signals dashboard`

## Review response

Answers to `r3-plan-review.md` (independent review of 2df2367) and Kin's rulings.

1. **Cancel window — accepted.** Constant `CancelWindow = 900 + 604800 + 60` from `decided`, no settings lookup (Global Constraints; Task 6 `TestCancelWindowIsCeiling` with thread settings 60 and 604800).
2. **Cancel seq scope — accepted.** Own record `appcancel.<tk>.<at>.<mjti>` chosen by `action == cancel_run`, seq per (issuer, tenant, thread, mjti); tests `TestCancelSeqSeparateFromThreadStop` (both orders) and `TestCancelSeqPerMJTI` (Task 6).
3. **Space-scoped stops — accepted.** Key gains `<space|_>` (and `<hash|_>`); space-scoped and tenant-wide stops are separate targets; a run with space `""` is never matched; an undeterminable space fails closed. Tests in Task 5.
4. **Seq and state in two keys — accepted.** One record per target `{seq, state, decided, duration}` updated by CAS on the record revision; resume writes `resumed`. Tests `TestApplyConcurrentStopResume`, `TestOneRecordPerTarget`. Cancel records follow the same rule.
5. **Kin-ness fails open; credential unspecified — accepted.** New durable run record (Task 4) decides home vs lite; any lookup or decode failure → `PermissionDenied`. `Approve` with `app_approval` and `ApplyAppControl` require the pinned certificate of the command's issuer (`appcred.go`); the tenant key is `KeyFor(cmd.Iss, cmd.Tenant)` and must match the owner. Tests in Tasks 4 and 5.
6. **Approve vs the hold timer — accepted.** The hold publishes `approval.resolved{reason:"held"}` in the step that decides the timeout; the decision reaches the run through `Run/Decide` and `Approve` answers OK only if the run accepted it; a held or finished approval → `FailedPrecondition` `approval_not_pending`. **Contract:** erratum E-3 (agreed by Kin 2026-12-17) names `approval_not_pending` and makes re-signed same decisions idempotent (APNP-1..3). Tests `TestApproveAfterHoldRefused`, `TestApproveRacingTimeout`.
7. **Cancel during an approval wait — accepted.** Cancel goes through the Restate service `AppControl/Cancel` (journaled apply, then resolve the awakeable; retried by Restate); the run checks `Cancelled` after every wait return, before an approved tool, before holding; `Approve` refuses a cancelled run; a cancelled run never holds or lands. Tests `TestCancelThenTimeoutDoesNotHold`, `TestCancelBeforeApprovalResolvedToolNeverRuns`, `TestCancelResolveCrashRecovers`.
8. **Watcher snapshot fails open — accepted.** Start and step checks read the authoritative KV records (2 s timeout, error → refuse); the Kin keys share the watcher's `Ready` gate; an undecodable record stops its whole tenant key and is counted. Tests `TestCancelSeenAcrossGateways`, `TestAppViewNotReadyRefusesStart`, `TestAppRecordUndecodableFailsClosed`.
9. **Held state not crash-safe; never removed — accepted.** `Claim` with a KV `Create` marker keyed by the continuation run id inside the new run's first journaled step; same-claimant retry is idempotent; `Release` only after the held state is journaled; `Sweep` after `held_until + 3600`; bucket `MaxAge` 604800 + 7200 as a backstop. Tests `TestContinuationStartFailureKeepsHeldState`, `TestHeldStateSweptAfterHeldUntil`, `TestConcurrentContinuationsOneWins`.
10. **Missing thread key level — accepted.** Task 2 now builds tenant KEK → thread key → run key (run keys sealed under the thread key), with `DestroyThreadKey` for R5. Ids use the tenant key and `at_` (ruling 4).
11. **Pinned version stops — accepted.** `RunScope.Skills` carries `{Name, Hash}`; `TestPinnedVersionStop`.
12. **Target shapes and space equality — accepted.** `TestControlTargetShapes` (Task 1), `TestThreadTargetSpaceMismatchRefused`; an unknown space id is accepted and stored under the tenant key (it matches nothing until a thread carries it), so Kin's outbox does not retry an `InvalidArgument` forever.
13. **Bindings and forged/expired commands — accepted.** `TestAppApproveBindings`, `TestContinuationOtherThreadRefused`, and `TestCommandExpired`, `TestCommandIatFuture`, `TestCommandBadSignature`, `TestCommandAlgNone` in Task 1.
14. **Hold length tightening — accepted.** The hold uses the stricter of the start and current `approval_hold_seconds`; `TestHoldUsesTightenedHold`.
15. **Telemetry narrower than ruling 4 — accepted.** Task 9's canary covers approver, `sub`, stop reason text and held tool arguments, and asserts no `tracestate` on any outbound call; Global Constraints state that `reason` is never logged.
16. **Plan mechanics — accepted.** (a) `Lander` now lives in Task 7, and the no-landing check for cancelled runs is `TestCancelledRunNeverHeld` there. (b) Task 5's Step 2 runs `./internal/agent/` too. (c) No bucket `MaxAge` on `controls`: cancel expiry is an `until` field checked on read plus `SweepCancels`. (d) The continuation checks its own mjti for a cancel before `Claim` (`TestContinuationCancelledBeforeClaim`).

**Kin rulings:** 1 → finding 1; 2 → finding 2; 3 → finding 3 (plus the three Kin thread kinds in Global Constraints); 4 → `tenancy.Key` and `at_` in every key (finding 10) and the telemetry canary (finding 15).

## Review response, rounds 2 to 5

### Round 2

Answers to "## Round 2" of `r3-plan-review.md` (review of 9354ff5).

- **R2-1 (E-3) — done.** The coordinator's commit 4673093 put erratum E-3 into Task 7 with the final ids **APNP-1..3** (the list's id format does not allow `APR-NP`). This revision adds the tests (`TestApproveResignedSameDecisionIdempotent`, `TestApproveDifferentDecisionRefused`, `TestApproveAfterHoldRefused` covering held/expired/unknown, `TestApproveSameJTIReplayRefused`, `TestApproverNotLogged`), stores `{decision, approver}` in the approval record (R2-3; the approver as signed, see R3-5), and maps APNP-1..3 in Task 10.
- **R2-2 (`AppControl/Cancel`) — accepted.** (a) A bounded retry policy (200 ms initial, ×2, 30 s max interval, 30 attempts; bounded by the attempt cap only, see R3-6); "no run yet" and "run finished" are terminal; a held run is cancelled `held → cancelled` (see R4-1). (b) `ApplyAppControl` waits up to 10 s for the handler; Restate down or timeout → `Unavailable`, never `applied`. (c) No idempotency key: the CAS record decides, so a re-signed duplicate is `stale` (CAN-6). (d) The mjti index `appmjti.<tk>.<at>.<mjti>` → run id is written by `appSend` before the run starts; absent = the early-cancel path. Tests in Task 6.
- **R2-3 (Decide vs timeout) — accepted.** One CAS on the approval record (`internal/approvalstate`, KV `approvals`): `pending → decided` by the gateway, `pending → held|cancelled|expired` by the run, inside journaled steps. Only the CAS winner's path happens; the record also stores E-3's decision and the approver as Kin signs it (no runtime MAC, R3-5). "Accepted" only after winning. Tests: `TestDecideOrderings` (explicit rows, R3-2, R4-3) plus the 200-iteration barrier supplement.
- **R2-4 (synchronous continuation errors) — accepted.** `Peek`-based checks run in the gateway before `SendMessage` returns, so `continuation_expired`, `approval_mismatch`, `label_above_ceiling` and `tool_not_allowed` (and `context_revoked` in R4) reach Kin as the RPC error. Only the claim race stays asynchronous (run ends `failed`, reason `continuation_expired`). Tests assert the RPC code. Orphaned claim entries are removed by `Sweep`.
- **R2-5 (read error ≠ cancel) — accepted.** A KV error is never recorded as cancelled: refuse with `Unavailable` at `SendMessage`; in the run, three retries then `stopped` with reason `controls_unavailable`, returned as a value from the journaled step, so the result still lands. Test `TestCancelCheckErrorNotRecordedAsCancel`.
- **R2-6 (optional space) — accepted.** Contract erratum E-4 on branch `docs/contract-e4` (§2.3 wording, proto `IGNORE_IF_ZERO_VALUE`, SPC-2, Appendix A, `tests.json`). The runtime's `appauth/settings.go` currently requires `space`, so new Task 1b makes it optional; per Kin's ruling (R3-3) an update may set, change or clear it.
- **R2-7 (retention and shredding) — accepted.** Retention 604,800 + 604,800 + 86,400 = 1,296,000 s for run records, approval records and the mjti index. Runs in flight at deploy have no record and fail closed for `Approve`: the approval times out (`approval.resolved{reason:"timeout"}`), the tool call is refused and the run finishes normally. Thread keys: KV `History: 1` and `kv.Purge` on destroy; `TestDestroyThreadKeyLeavesNoHistory` checks no revision or stream message keeps the wrapped key.

### Round 3

Answers to "## Round 3" of `r3-plan-review.md` (review of 7e9e211) and the coordinator's instructions.

- **R3-1 (mjti index and run start) — accepted.** (a) `checkRunStart` reads `Cancelled` from the authoritative KV in a journaled step before any model call (`TestCancelBetweenCheckAndStart`). (b) An index write failure in `appSend` → `Unavailable`, no run (`TestIndexWriteFailureNoRun`). (c) Index present but no run record = not started: the early-cancel record is written and the handler answers `applied` in one attempt (`TestCancelIndexWithoutRunTerminal`). (d) A held run: the cancel CASes its approval record `held → cancelled` (corrected in round 4, R4-1) and answers `applied`; if already `decided` (a continuation won) → `stale` (`TestCancelHeldRun`, `TestCancelHeldRunDecidedStale`).
- **R3-2 (race test) — accepted.** `TestDecideOrderings`: one explicitly ordered row each for timeout wins, gateway wins then timer, gateway wins and resolve fails, cancel first, decide first; every row asserts tool calls, held state, the Approve answer and the record state. The 200-iteration barrier run stays as a supplement.
- **R3-3 (space changes) — per Kin's ruling.** `space` may be set, changed or cleared by an update (non-empty must be well-formed); stop matching always uses the current settings, so a move makes the new space's stops apply from the next step. Task 1b drops the freeze rule (`TestUpdateSpaceMayChange`) and adds `TestSpaceMoveAppliesNextStep`. Private threads follow their source's space through Kin's update. The contract side is the coordinator's E-4 update.
- **R3-4 (re-check before the held action) — accepted.** Immediately before the held action the run re-checks stops, the ceiling and cancel; a failure releases the claim and ends the run without running the action (`TestContinuationStopAfterPeekBeforeAction`).
- **R3-5 (approver key) — accepted, simplified.** No runtime MAC key: the approver is stored and compared exactly as signed (Kin's opaque, per-tenant keyed id), only in the approval record and the audit stream, never in logs, telemetry or metric labels. The HMAC is removed from Task 7.
- **R3-6 (minor) — accepted.** `runrecord.Record.PendingApproval` names the pending or held approval; the handler's retry is bounded by the attempt cap (30, ~15 min) with no window deadline, and the run's own authoritative checks are the backstop after exhaustion.

### Round 4

Answers to "## Round 4" of `r3-plan-review.md` (review of eca0fe5), aligned with contract erratum E-5 (§9a.9, branch `docs/contract-e4` at 27a6415).

- **R4-1 (cancelling a held run) — accepted.** The cancel handler CASes the held approval `held → cancelled` (after `ApplyCancel` for seq ordering) and answers `applied`; losing to `decided` → `stale`; a run landed in a final state → `stale` (CAN-8). The continuation CASes `held → decided` in the gateway as its last synchronous check, before the asynchronous `Claim`; losing to `cancelled` → `continuation_expired`, and the held action never runs. Tests through the real gateway: `TestCancelHeldRunThenContinuationRefused`, `TestContinuationThenCancelStale`, `TestCancelFinalRunStale` (CAN-7, CAN-8 mapped in Task 10).
- **R4-2 (contract dependencies) — recorded.** Cancel of a held run is `applied` per E-5 (§9a.9, CAN-7/8); movable space is the coordinator's E-4 update (the plan already follows Kin's ruling); the approver is Kin's opaque per-tenant keyed id, which E-3 must state, and the coordinator is carrying that to Kin.
- **R4-3 (failed resolve) — accepted.** Delivery is a durable one-way Restate call retried 10 times over about 5 minutes (1 s doubling to 60 s), and the waiting run polls its approval record from 60 s doubling to a 900 s cap, so an approved action starts within one poll interval even if delivery is lost. Only when delivery is exhausted **and** the approval record is unreadable does the run stop with reason `decision_delivery_failed` and land with it. `TestDecideOrderings` rows "gateway wins, delivery fails" and "decision undeliverable".
- **R4-4 (space source) — accepted.** `RunScope.Space` comes from the thread's current settings, read in the journaled step; `runrecord.Record.Space` is a start-time copy for audit only. `TestSpaceMoveAppliesNextStep` stays.
- **R4-5 (stale text) — done.** The round-2 answers now name `TestDecideOrderings`, the approver as signed (no MAC), APNP-1..3, the movable space, the attempt-cap-only retry bound and `held → cancelled`.

### Round 5

Answers to "## Round 5" of `r3-plan-review.md` (review of 455ec49) and the coordinator's instructions.

- **R5-1 (existing space-freeze code) — accepted.** Task 1b now also changes `internal/apigw/app.go` (the newer-settings check at :363 and the `ThreadOwner` claim and check at :80, :122) and `internal/agent/thread.go` (:311, :506, :537, :541, :561). Space is removed from ownership identity, and a `CreateThread` retry stays idempotent after a move. Tests `TestSendMessageAfterSpaceMove`, `TestCreateThreadRetryAfterSpaceMove`, `TestUpdateSpaceClearStopsMatching`; SPC-3 is mapped in Task 10.
- **R5-2 (CAN-7 wording) — handled by the coordinator in the contract.** Task 10 maps CAN-7 (cancel first → `applied`, never runs: `TestCancelHeldRunThenContinuationRefused`) and CAN-9 (continuation first → `stale`, runs once: `TestContinuationThenCancelStale`).
- **R5-3 (minor) — accepted.** (a) The approval poll backs off from 60 s doubling to a 15-minute cap: at most 99 polls (about 200 journal entries) for the maximum 86,400 s wait. (b) `decision_delivery_failed` is counted and reaches Kin only through landing in R4 (`// R4:`); in R3 it is visible in the run's events. (c) An `Approve` after a continuation already decided with the same (decision, approver) takes E-3's original-success path; it is part of APNP-1 (`TestApproveAfterContinuationSameDecision`), and APNP-3's test does not assert `approval_not_pending` for it.

### W-1 round 3

- **W3-1 (delivery holds the object's lock) — accepted.** `Transition` and `Enqueue` are short exclusive handlers; delivery is `Deliver`, one send attempt per invocation (10 s HTTP timeout; **superseded in round 4** by the lock-free `RunSignalDelivery` service with a 3 s timeout), with the next attempt a delayed one-way self-send; the in-flight pointer and attempt count are object state. Test `TestTransitionNotBlockedByDelivery` (SIG-18).
- **W3-2 (run's own transitions bypass the single writer) — accepted.** Every approval-record change goes through `RunSignals/Transition`: creation and `pending → held|expired` by the run (`run:<run id>`), `Approve` (`approve:<command jti>`, Task 4), cancel, continuation and sweeper. The object, as the single writer, assigns seq, so seq order equals state order. `RunSignals/Transition` now exists from Task 4. Test `TestHoldSignalNeverAfterCancel` (SIG-19).
- **W3-3 (calls inside `restate.Run`) — accepted.** Every enqueue or `Transition` call from a run is a journaled call from the handler, outside `restate.Run`, right after the step that publishes the event; replay re-sends, and the deterministic `signal_id` deduplicates (SIG-3 reworded in the contract).

### W-1 round 4

- **W4-1 (`run_stopped` before `approval_resolved`) — accepted.** The run's final step resolves its pending approval itself through `RunSignals/Transition` before enqueueing `run_stopped`; the cancel handler's step 3 treats an already `cancelled` record as done; the deterministic `signal_id` makes it one signal. Test `TestRunSeesCancelBeforeHandlerTransition` in both orders (SIG-20).
- **W4-2 (callers waiting behind delivery) — accepted, lock-free.** The HTTP call runs in a separate Restate service (`RunSignalDelivery/Attempt`) that reads the head through a shared handler and then calls a short exclusive `Ack`/`Fail`; attempt timeout 3 s against callers' 10 s (≤ a third). Tests with the endpoint hanging, plus `TestApproveTimeoutAfterTransitionWon` (E-3 path) (SIG-18).
- **W4-3 (chain end conditions) — accepted.** The cutoff is re-read on every attempt; one chain per run via a chain id carried by every attempt, `Ack` and `Fail`; end conditions acknowledged, cutoff passed (drop all behind, counted and audited) and shred (R5); about 4,300 attempts per run at most. Tests `TestOneDeliverChain`, `TestCutoffReReadEachAttempt` (SIG-22).
- **W4-4 (DUPLICATE before STALE) — done in the contract.** §17 and §13: Kin checks `signal_id` before seq and keeps `signal_id`s for the §2.9 window; Kin-side case SIG-21.

## One-protocol delta

Applied from the owner-approved one-protocol design (`docs/specs/2026-12-17-one-protocol-design.md` §9, §9a, §12):
1. **Names:** `app-approval+jwt`, `app-control+jwt`, `app-watch+jwt`; `AppControl`, `RunSignals` (and `RunSignalDelivery`), `appcontrols`, `appcred`, `appauth`, `appfake`, `appclient`; KV prefixes `app.`, `appcancel.`, `appmjti.`; `app_approval`, `ApplyAppControl`, `stopped_by_app`, `{by: app}`; thread key `at_`. No aliases.
2. **Every thread:** signed approvals and controls apply to all apps; the run record no longer stores a Kin/lite flag.
3. **Role path removed:** `Approve` without `app_approval` → `unauthenticated` (RM-2); the role-path tests move to signed approvals.
4. **Capabilities:** signals only with `signals` (Task 11); landing only with `landing` (R4). Holds need both: `hold_unavailable` is the migration's (CAP-5); R3 treats a hold as 0 after a capability loss, and on removal expires held approvals through `Transition` (author `capability_off`) and drops pending signals through the outbox (CAP-9).
5. **Watch token for every app** (Task 11b); no run-token exception.
6. **`end_thread`** (new Task 7b, END-1..5) with a permanent tombstone; the unsigned `CancelRun` is removed in favour of `cancel_run`.
7. **Last R3 task:** new Task 12 removes the legacy run-token path, `authn.RunClaims` and the unsigned `CancelRun`/`EndThread`/`GetArtifact` (RM-1..3). The migration plan explicitly defers this to R3, so it happens once, here.
8. **Conformance:** NAM-1 removed; END-1..5, RM-1..3 and CAP-9 added to Task 10; SIG-23 and SIG-24 (contract W-1 after its one-protocol rebase) added to Task 11. `run_stopped` gains the reason `thread_ended`.
9. **Dependency:** R3 starts only after the one-protocol migration has merged.

## Migrated-main update (2026-12-18)

The one-protocol migration has merged. Changes: contract path `docs/contracts/app-runtime-v1/` (conformance side `app`; the journal group is JRN, which R3 does not own); no aliases, so Task 1 drops the alias table and NAM-1 (NAM-2 stays as "one object type per endpoint") and Task 11b tests CUT-1 for `kin-watch+jwt`; every verifier goes through `Registry.Verify`, which already checks the KV generation; `requireIssuerCert` reuses main's `appClientCertOK`; the hold-as-0 rule, `hold_unavailable` and `approval_unavailable` are already on main, so Task 7 only adds the removal expiry (driven by `Registry.Subscribe`); `RunSignalDelivery` checks the capability with `Registry.Current` on each attempt (suspended → pause, removed → drop). Task 1b (optional space) is still needed: `appauth/settings.go` still requires `space`. An "Owner summary" is at the top.

## Kin lead's review of the contract at 15a7583 (2026-12-18)

The contract gained SIG-25 (suspension pauses delivery, drops nothing, holds wait until `held_until`) and AUD-5 (the scope-keyed `act` table, side both). In the plan: Task 11 maps SIG-25 (`TestSignalsSuspendedPauseThenResume`) and adds `run.signal` to main's `scopeActKinds` with `TestScopeActTable` (AUD-5); Task 7 maps SIG-25's hold half (`TestCapabilitySuspensionKeepsHeld`). The §17 text on `WatchRun`'s role per capability changes no task (approvals without `signals` were already in-run only and refused when missed, on main).

