# Kin R3: controls, approvals and continuation — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Kin can stop, resume and cancel runs and approve actions with signed
commands, a run can wait for an approval longer than it may live and continue
later, and the state it holds while waiting is sealed under a per-run key.

**Architecture:** Kin-signed approval and control commands are verified by the
existing `internal/kinauth` registry (new typ handlers) and applied through
the gateway. Kin's stops live in the `controls` KV under their own key space
(`kin.…`), beside the operator's, and the run's existing step checks consult
both (the stricter wins). A held run's working state is written to a sealed
object store under a per-run DEK wrapped by the tenant KEK. Landing (`LandRun`)
and the live re-check (`GetRunContext` resume mode) are R4: R3 defines them as
interfaces with R3 implementations and marks the R4 hooks.

**Tech Stack:** Go, Restate Go SDK, NATS JetStream (KV, object store),
go-jose v4, `internal/keyring` + `internal/seal`, `internal/jcs`,
`internal/tenancy`, Connect.

**Spec:** `docs/contracts/kin-skills-v1/README.md` §2.2, §2.7, §9, §9.1, §9a,
§10, §10a, §12.7, §16; roadmap `docs/superpowers/plans/2026-12-16-kin-runtime-roadmap.md` (R3);
`docs/specs/2026-12-17-multi-app-design.md` (lite apps keep the role path);
`docs/specs/2026-12-17-observability-design.md` (causation, no ids).

## Global Constraints

- Approval and control commands: `typ` `kin-approval+jwt` / `kin-control+jwt` (or the issuer's §16 neutral name `app-approval+jwt` / `app-control+jwt`), `alg` ES256, `exp − iat` ≤ 300 s, `aud` = this deployment id, replay-checked in the shared store (`kin:<iss>:<jti>` as already hashed by `kinauth`).
- An alias is accepted only from the issuer entry that lists it; an alias of another type is refused with the same error as an unknown typ (§16).
- Action hash v1: `"sha256:" + hex(sha256(JCS({"v":1,"tool":…,"arguments":…})))` with `internal/jcs` (§9.1); a profile refusal refuses the approval request itself.
- On a Kin thread, `Approve` without `kin_approval` → `PermissionDenied`, whatever role the caller has. Lite (non-Kin) threads keep the role path unchanged.
- Control `seq` is per `(tenant key, target)`; a command is applied only if `seq` > last applied `seq` for that exact target, else answered `stale` (same seq, new jti included).
- Timed stops end at `decided + duration_seconds` (NumericDate seconds), whatever the delivery delay.
- Kin's stops are a separate key space from operator stops; a Kin resume never lifts an operator stop and vice versa; a resume lifts exactly its target.
- `cancel_run` target `{thread, mjti}`; a cancelled `mjti` is kept until that message token's maximum life could have passed. The runtime may not have seen the token yet, so it keeps the entry for `decided + 900 + 604800 + 60` s: 900 s is the message token's maximum lifetime and 604,800 s the contract's platform ceiling for `max_run_seconds` (§2.3), never the thread's current setting, because settings can change after the cancel is decided (Kin lead, 2026-12-17). That mjti is refused for the whole window, and each refusal is counted on a metric outcome with no ids.
- `cancel_run` seq is strictly increasing per (issuer, tenant, thread, mjti), i.e. per run, using the tenant key (which includes the issuer), and is separate from stop/resume seq per target.
- **Space-scoped stops (Kin lead, 2026-12-17):** a space-scoped stop matches only threads whose settings carry that `space`. **A thread with no space is never matched by a space-scoped stop**; org-wide (tenant) and thread stops still apply. Kin threads come in three kinds: space conversations (space always set), direct conversations between named people (no space), and private assistant threads under a message in a shared conversation (space = the source conversation's space; none under a direct conversation). Tests cover all three.
- Actions `shred`, `erase_subject`, `disconnect`, `offboard_tenant` → `ApplyKinControl` answers `Unimplemented` in R3 (R5/R7).
- Held state: sealed under a per-run DEK (key id `run/<thread>/<run>`, KEK = the tenant's workspace KEK); deleted on use or at `held_until`; a held run continues at most once.
- Every key and subject uses `tenancy.Key` (issuer + tenant); no raw tenant, thread or person id in telemetry; `causation_id` of an event caused by a Kin command = the command's `jti`.
- Tests run with `mise exec -- go test … -count=1`, without `-short`, in the foreground; `mise run lint` 0 issues.

## Review Focus

1. A control for target `space` with a `space` that does not match the thread settings' space must not stop other spaces' runs (SPC-1) — Task 4.
2. An approval command whose `run`/`approval` names a run of another tenant key (same raw tenant, other issuer) must be refused like an absent approval — Task 3.
3. A continuation whose held state was written by a different tenant key must be `continuation_expired`, never readable — Task 6.
4. A clock skewed command (`iat` 61 s in the future, `decided` in the future) is refused, and a timed stop never ends before `decided + duration` — Task 4.
5. A cancel for an `mjti` arriving before the matching `SendMessage` (reordered delivery) prevents the run (CAN-5) — Task 5.

---

## File Structure

| File | Responsibility |
|---|---|
| `internal/kinauth/commands.go` (new) | `ApprovalCommand`, `ControlCommand` types; `VerifyApproval`, `VerifyControl` (typ, aliases, lifetime, replay, claims) |
| `internal/kinauth/actionhash.go` (new) | `ActionHash(tool string, args json.RawMessage) (string, error)` |
| `internal/kincontrols/` (new) | Kin key space in the `controls` KV: `Apply`, `Snapshot` view, seq records, cancelled mjti |
| `internal/runkeys/` (new) | per-run DEK: `RunKey`, wrapped-key encoding |
| `internal/heldstate/` (new) | sealed held-run store: `Put`, `Take`, `Delete`, expiry |
| `internal/agent/approval.go`, `controls.go`, `run.go`, `thread.go` | event fields, Kin stop checks, landing awaiting approval, continuation start |
| `internal/apigw/server.go` (Approve), `control.go` (ApplyKinControl), `kin.go` (continuation) | entry points |
| `internal/kinfake/kinfake.go` | sign neutral/alias names, commands with defaults |
| `internal/conformance/list_test.go` | R3 runners |

## Order and parallelism

1 → (2 ∥ 3) → 4 → 5 → 6 → 7 → 8. Task 2 (key hierarchy) and Task 3 (approvals) touch disjoint files. 4 and 5 share `internal/kincontrols`, so sequential. 6 needs 2, 3, 5. 8 is last.

---

### Task 1: Verify Kin approval and control commands

**Files:**
- Create: `internal/kinauth/commands.go`, `internal/kinauth/commands_test.go`, `internal/kinauth/actionhash.go`, `internal/kinauth/actionhash_test.go`
- Modify: `internal/kinauth/registry.go` (alias table per issuer), `internal/kinfake/kinfake.go` (sign with a chosen typ)

**Interfaces:**
- Consumes: `Registry.Verify(ctx, raw, typ, maxLife, now)`, the replay store from `VerifyMessage`, `internal/jcs.Canonicalize`.
- Produces:
  - `type ApprovalCommand struct { Iss, Tenant, Thread, MJTI, Run, Approval, ActionHash, Approver, Decision, Confirmation, JTI string; IAT, EXP int64 }` (`Decision` ∈ `approve`|`reject`)
  - `type ControlTarget struct { Kind, ID, Name, Hash, Space, MJTI, Person, ConnectionID string }`
  - `type ControlCommand struct { Iss, Tenant, Action, Reason, JTI string; Target ControlTarget; Seq uint64; Decided, DurationSeconds, IAT, EXP int64 }`
  - `func (r *Registry) VerifyApproval(ctx context.Context, raw string, now time.Time, replay authn.ReplayCache) (ApprovalCommand, error)`
  - `func (r *Registry) VerifyControl(ctx context.Context, raw string, now time.Time, replay authn.ReplayCache) (ControlCommand, error)`
  - `func ActionHash(tool string, args json.RawMessage) (string, error)`
  - kinfake: `SignControlAs(typ string, claims map[string]any) string`, `SignApprovalAs(typ string, claims map[string]any) string`

- [ ] **Step 1: Write the failing tests**
  - `TestActionHashVectors`: every action-hash vector in `docs/contracts/kin-skills-v1/fixtures/jcs-vectors.json` reproduces; the README example `write_file` `{"path":"report.md","overwrite":true,"lines":3}` → `sha256:101089334341e13f0be543f69d8de49edfd5f0c3ce4bd1e6473529e8ff1c8843`; `1e21` in arguments → error `unsafe_number` (APR-1).
  - `TestCommandLifetime`: approval and control with `exp−iat` = 300 accepted, 301 refused (LIF-3, LIF-4).
  - `TestCommandWrongDeployment`: `aud` = another deployment → refused (DEP-4).
  - `TestCommandReplayAcrossNodes`: same `jti` on a second replay store client → refused (REP-2).
  - `TestAliasOnlyFromOwningIssuer`: `kin-control+jwt` signed by a non-Kin issuer entry → refused as unauthenticated (NAM-1); `app-control+jwt` from an issuer listing it → accepted.
  - `TestAliasOfOtherType`: a `kin-control+jwt` given to `VerifyApproval` → same error value as an unknown typ (NAM-2).
  - `TestControlClaimsValid`: unknown `action` → refused; `stop` without `reason` → refused; `reason` > 200 chars → refused; `duration_seconds` > 2,592,000 → refused; `decided` > now + 60 s → refused; unknown member → refused.
- [ ] **Step 2: Run, expect FAIL** — `mise exec -- go test ./internal/kinauth/ -run 'ActionHash|Command|Alias|ControlClaims' -count=1` → undefined symbols.
- [ ] **Step 3: Implement** — `ActionHash` builds the object with `encoding/json` then `jcs.Canonicalize`; the alias table is a per-issuer map `neutral typ → issuer's typ` loaded from the issuer entry's `typs`, defaulting Kin's entry to the `kin-…` names; strict decoding like `settings.go`.
- [ ] **Step 4: Run, expect PASS**, plus `go test ./internal/kinauth/ ./internal/kinfake/ -count=1`.
- [ ] **Step 5: Commit** `feat(kinauth): verify Kin approval and control commands; action hash v1; per-issuer aliases (§9, §10, §16)`

### Task 2: Per-run keys and the sealed held-state store

**Files:**
- Create: `internal/runkeys/runkeys.go`, `internal/runkeys/runkeys_test.go`, `internal/heldstate/heldstate.go`, `internal/heldstate/heldstate_test.go`
- Avoid conflicts with: Task 3 (no shared files).

**Interfaces:**
- Consumes: `keyring.KeyManager` (`GenerateDEK`, `UnwrapDEK`), `natsx.WorkspaceKEKID(tenancy.Key)`, `seal.NewRecordWriter/NewRecordReader`, `seal.NewRecordAddress`.
- Produces:
  - `func runkeys.New(ctx context.Context, km keyring.KeyManager, k tenancy.Key, thread, run string) (keyring.DEK, keyring.WrappedDEK, error)` — key id `run/<thread>/<run>`
  - `func runkeys.Open(ctx context.Context, km keyring.KeyManager, k tenancy.Key, thread, run string, w keyring.WrappedDEK) (keyring.DEK, error)` — refuses a wrapped key whose KEK or key id does not match
  - `type heldstate.State struct { PrevRunID, MJTI, ApprovalID, Tool, ActionHash string; Arguments json.RawMessage; Label labels.Label; Messages []llm.Message; Approvals int; HeldUntil int64; Skill string }`
  - `func heldstate.Open(ctx context.Context, js jetstream.JetStream, km keyring.KeyManager, k tenancy.Key) (*Store, error)` — bucket `held-<tenantkey>`
  - `func (s *Store) Put(ctx context.Context, thread, run string, st State) error`
  - `func (s *Store) Take(ctx context.Context, thread, run string, now time.Time) (State, error)` — reads, deletes, returns `ErrExpired` when absent or past `HeldUntil`
  - `func (s *Store) Delete(ctx context.Context, thread, run string) error`

- [ ] **Step 1: Failing tests**
  - `TestRunKeyBoundToRun`: a wrapped key for (k, thread, runA) cannot be opened as runB, other thread, or another tenant key (same raw tenant, other issuer).
  - `TestHeldRoundTrip`: Put then Take returns the same State; the stored object bytes do not contain the arguments or a message text (canary).
  - `TestHeldTakeOnce`: a second Take → `ErrExpired` (CON-5 storage half).
  - `TestHeldExpired`: Take at `HeldUntil+1` → `ErrExpired`, and the object is gone.
  - `TestHeldOtherTenantKey`: a Store for another tenant key cannot read it → `ErrExpired` (Review Focus 3).
- [ ] **Step 2: Run, expect FAIL** — `mise exec -- go test ./internal/runkeys/ ./internal/heldstate/ -count=1`.
- [ ] **Step 3: Implement** — wrapped DEK stored in the object's metadata header as base64 JSON; record address `seal.NewRecordAddress("held", k.String(), thread, run)`; object name `<thread>/<run>`; use the in-process NATS from `internal/testenv` and the local key manager from `internal/testenv/keys.go` in tests.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(runkeys,heldstate): per-run keys under the tenant KEK; sealed single-use held state (§9a, §12.7)`

### Task 3: Kin approvals on Kin threads

**Files:**
- Modify: `internal/agent/approval.go` (event fields; waiting on Kin decisions), `internal/apigw/server.go` (`Approve`), `internal/apigw/approval_auth_test.go`
- Create: `internal/apigw/kin_approve_test.go`
- Avoid conflicts with: Task 2.

**Interfaces:**
- Consumes: Task 1 `VerifyApproval`, `ActionHash`.
- Produces: `approvalRequest` gains `ActionHash string \`json:"action_hash"\`` and `Label *labels.Label \`json:"label,omitempty"\`` (Kin threads: the run's current label); `approvalDecision` gains `Approver string`, `CommandJTI string`.

- [ ] **Step 1: Failing tests**
  - `TestApprovalRequestedCarriesActionHash`: on a Kin thread the `approval.requested` event has `action_hash` = `ActionHash(tool, arguments)`, the label, the arguments and (double approval) the phrase.
  - `TestKinApproveRequiresCommand`: Kin thread, caller with approver role, no `kin_approval` → `PermissionDenied` (APR-3).
  - `TestKinApproveMismatchHash`: command `action_hash` ≠ pending → `FailedPrecondition` and the approval stays pending (APR-2).
  - `TestKinApproveIDsMustMatch`: `run_id`/`approval_id`/`approved` in the request differ from the command → `InvalidArgument`.
  - `TestKinApproveOtherTenantKey`: command for a run owned by another tenant key → `NotFound`, identical to an absent approval (Review Focus 2).
  - `TestKinApproveConfirmation`: destructive tool, `approve` without the phrase → refused.
  - `TestKinApproveRecordsApprover`: the `approval.resolved` event and audit record carry `approver` from the signature and `causation_id` = command `jti`.
  - `TestLiteApproveUnchanged`: a non-Kin thread still approves with the role path.
  - `TestActionProfileRefusal`: arguments with `1e21` on a Kin thread → the approval request is refused and the tool call ends with reason `unsafe_number`.
- [ ] **Step 2: Run, expect FAIL** — `mise exec -- go test ./internal/apigw/ -run 'KinApprove|LiteApprove' -count=1` and `./internal/agent/ -run 'ApprovalRequestedCarries|ActionProfile'`.
- [ ] **Step 3: Implement** — `Approve`: if the thread is a Kin thread (run's events carry the `kt_` key / run input `KinThread`), require `kin_approval`, verify (Task 1), check claims against the pending approval (`PendingApproval`), confirmation via `Approval.CheckConfirmation`, then resolve the awakeable with `approvalDecision{Approver, CommandJTI}`; remove the Unimplemented guard.
- [ ] **Step 4: Run, expect PASS**, plus the full `./internal/apigw/ ./internal/agent/` packages.
- [ ] **Step 5: Commit** `feat(approvals): Kin-signed approvals with the action hash on Kin threads (§9)`

### Task 4: ApplyKinControl stop and resume

**Files:**
- Create: `internal/kincontrols/kincontrols.go`, `internal/kincontrols/kincontrols_test.go`
- Modify: `internal/apigw/control.go` (`ApplyKinControl`), `internal/agent/controls.go` (consult Kin stops), `internal/controls/watcher.go` (deliver `kin.` keys to a second snapshot)

**Interfaces:**
- Consumes: Task 1 `VerifyControl`; `controls` KV; `tenancy.Key`.
- Produces:
  - KV keys: `kin.<tenantkey>.<kind>.<escaped id or name>[.<hash>]` for the stop record and `kinseq.<tenantkey>.<kind>.<escaped>` for the last applied seq; kinds `thread|run|skill|tool|space|tenant`.
  - `type kincontrols.Result int` (`Applied`, `Stale`)
  - `func (s *Store) Apply(ctx context.Context, k tenancy.Key, cmd kinauth.ControlCommand, now time.Time) (Result, error)` — compare-and-set on the seq key
  - `func (v View) Stopped(k tenancy.Key, target Target, now time.Time) (Stop, bool)` and `func (v View) RunStopped(k tenancy.Key, thread, run, space string, skills, tools []string, now time.Time) (Stop, bool)`
- [ ] **Step 1: Failing tests**
  - `TestApplyStale`: stop seq 5 applied; resume seq 6 applied; stop seq 5 again → `Stale`, still resumed (CTL-1).
  - `TestApplySameSeqNewJTI`: re-signed applied command (same seq, new jti) → `Stale` (CTL-2).
  - `TestStopsSurviveRestart`: a new Store/watcher over the same KV sees the stop (CTL-3).
  - `TestTimedStopEndsAtDecided`: `decided` = t0, duration 60, applied at t0+50 → stopped at t0+59, not at t0+61; applied at t0+70 → already ended but seq recorded (CTL-4).
  - `TestResumeExactTarget`: tenant stop + skill stop; resume skill → tenant stop still in force (CTL-5); resume tenant → skill stop still in force (CTL-6).
  - `TestKinResumeLeavesOperatorStop`: operator stop on a tool + Kin stop; Kin resume → operator stop still in force.
  - `TestSpaceScopedStop`: skill stop with `space` S1 stops a run whose settings' space is S1, not one in S2 (SPC-1, Review Focus 1).
  - `TestTargetMustBelongToTenant`: thread/run/space target of another tenant key → refused (`InvalidArgument`, nothing written).
  - `TestUnimplementedActions`: `shred`, `erase_subject`, `disconnect`, `offboard_tenant` → `Unimplemented`, nothing written.
  - `TestStopAppliesNextStep`: a running run hits the Kin thread stop at its next model step and ends `stopped` with the reason shown as untrusted notice; `causation_id` = command jti.
- [ ] **Step 2: Run, expect FAIL** — `mise exec -- go test ./internal/kincontrols/ ./internal/apigw/ -run 'Apply|Stops|Timed|Resume|Space|Target|Unimplemented' -count=1`.
- [ ] **Step 3: Implement** — `ApplyKinControl` verifies (Task 1), requires Kin's service credential as `CreateThread` does, derives `tenancy.KeyFor(cmd.Iss, cmd.Tenant)`, applies, answers `RESULT_APPLIED|RESULT_STALE`; `checkRunStart`/`checkModelStep`/`checkToolCall` consult the operator snapshot and the Kin view (stricter wins).
- [ ] **Step 4: Run, expect PASS**, plus `./internal/controls/ ./internal/agent/`.
- [ ] **Step 5: Commit** `feat(controls): Kin-signed stop and resume with seq ordering, timed and space-scoped stops (§10)`

### Task 5: cancel_run

**Files:**
- Modify: `internal/kincontrols/kincontrols.go` (cancelled mjti), `internal/apigw/control.go`, `internal/apigw/kin.go` (refuse a cancelled mjti in `kinSend`), `internal/agent/controls.go` (check at each step), `internal/agent/approval.go` (end a waiting approval)
- Create: `internal/kincontrols/cancel_test.go`, `internal/apigw/kin_cancel_test.go`

**Interfaces:**
- Consumes: Task 4 `Store.Apply`.
- Produces: KV key `kincancel.<tenantkey>.<kt>.<mjti>` with TTL from `decided` = 900 + 604800 (the platform max_run_seconds ceiling) + 60 s (see Global Constraints); `func (v View) Cancelled(k tenancy.Key, thread, mjti string) bool`.
- [ ] **Step 1: Failing tests**
  - `TestCancelNextStep`: cancel during a model step → run ends `cancelled {by: kin}` before the next step (CAN-1).
  - `TestCancelWhileAwaitingApproval`: run waiting on approval → ends `cancelled`, the awakeable resolved as withdrawn, `approval.resolved` reason `cancelled` (CAN-3).
  - `TestCancelAfterFinish`: cancel for a finished run → `Stale` (CAN-4).
  - `TestCancelBeforeStart`: cancel for an mjti, then `SendMessage` with that token → refused `FailedPrecondition` and no run starts (CAN-5, Review Focus 5).
  - `TestCancelDuplicate`: the same cancel re-signed → `Stale` (CAN-6).
  - `TestCancelNoPartialLanding`: a cancelled run calls no `Lander` (Task 6 interface; use a recording fake).
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** — `cancel_run` uses `seq` per `(tenantkey, run:<mjti>)`; finished runs are detected from the run's events (`RUN_FINISHED`).
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(controls): Kin cancel_run, including a cancel before the run starts (§10a)`

### Task 6: Landing awaiting approval and the continuation

**Files:**
- Create: `internal/agent/continuation.go`, `internal/agent/continuation_integration_test.go`, `internal/agent/lander.go`
- Modify: `internal/agent/approval.go` (hold instead of expire), `internal/agent/run.go` (start from held state), `internal/agent/thread.go` (continuation input), `internal/apigw/kin.go` (accept `continuation`, remove the Unimplemented guard), `internal/apigw/server.go` (lite path keeps refusing `continuation`)

**Interfaces:**
- Consumes: Task 2 `heldstate`, `runkeys`; Task 3 decisions; Task 1 `VerifyApproval`.
- Produces:
  - `type Lander interface { LandAwaitingApproval(ctx context.Context, run string, pending Pending) error }` with `type Pending struct { ApprovalID, Tool, ActionHash string; Label labels.Label; HeldUntil int64 }` — R3 implementation `noopLander` (R4 replaces it with `LandRun`)
  - `type ResumeChecker interface { CheckResume(ctx context.Context, st heldstate.State) (allowedTools []string, err error) }` — R3 implementation checks only Kin/operator stops for the tool and skill; R4 replaces it with `GetRunContext` resume mode + `GetStatus` (comment `// R4:`)
  - run outcome `awaiting_approval` in `RUN_FINISHED`
  - errors: `continuation_expired`, `approval_mismatch`, `label_above_ceiling`, `tool_not_allowed` as `FailedPrecondition` with these fixed messages
- [ ] **Step 1: Failing tests**
  - `TestHoldOnTimeout`: `approval_hold_seconds` 3600, no decision within `approval_wait_seconds` → `RUN_FINISHED` outcome `awaiting_approval`, held state stored, `Lander` called once with `HeldUntil` = landing + 3600.
  - `TestNoHoldWhenZero`: `approval_hold_seconds` 0 → expires as before, nothing stored.
  - `TestContinuationExpired`: continuation after `held_until` → `continuation_expired` (CON-1).
  - `TestContinuationMismatch`: command with another `action_hash` → `approval_mismatch` (CON-2).
  - `TestContinuationRunsHeldActionFirst`: approve → the held tool runs with the stored arguments before any model call; then the model continues (CON-3).
  - `TestContinuationReject`: reject → the model is told it was rejected and continues; no tool call.
  - `TestApprovalsCountAcrossChain`: `max_approvals_per_run` 1; the continuation's next approval request ends the run (CON-4).
  - `TestSecondContinuationRefused`: second continuation → `continuation_expired` (CON-5).
  - `TestContinuationLabelAboveCeiling`: ceiling lowered below the held label → `label_above_ceiling`.
  - `TestContinuationToolStopped`: the held tool is stopped by Kin → `tool_not_allowed`.
  - `TestLiteContinuationRefused`: a non-Kin thread's `SendMessage` with `continuation` → `Unimplemented` (unchanged).
- [ ] **Step 2: Run, expect FAIL** — `mise exec -- go test ./internal/agent/ -run 'Hold|Continuation|ApprovalsCountAcrossChain' -count=1`.
- [ ] **Step 3: Implement** — on wait timeout with hold > 0: build `heldstate.State` from the run's journaled history, `Put`, call `Lander`, finish `awaiting_approval`. Continuation: `kinSend` verifies token and command, `Take`s the held state (single use), runs the checks in the order of §9a step 4, then `ResumeChecker`, then starts a new run whose first step executes the held action (journaled) and whose history is the held messages; starting label = held label.
- [ ] **Step 4: Run, expect PASS**, plus `./internal/apigw/`.
- [ ] **Step 5: Commit** `feat(agent): hold awaiting approval and continue with a Kin approval (§9a; LandRun and resume mode are R4)`

### Task 7: fake Kin and end-to-end

**Files:**
- Modify: `internal/kinfake/kinfake.go` (defaults for commands: `aud`, `iat`, `exp`, `jti`, monotonically increasing `seq`)
- Create: `internal/apigw/kin_r3_e2e_integration_test.go`

**Interfaces:**
- Consumes: everything above.
- Produces: `func (k *Kin) Control(action string, target map[string]any) string` (seq auto-incremented per target), `func (k *Kin) Approval(run, approval, actionHash, decision string) string`.
- [ ] **Step 1: Failing test** `TestKinR3EndToEnd` on the real gateway + Restate + fake Kin: a run asks approval → Kin approves → tool runs; a run asks approval → wait passes → `awaiting_approval` → continuation approves → held action runs; a Kin thread stop stops a running run; a cancel before start prevents a run; telemetry of all four carries `correlation_id` = mjti and no raw tenant/thread id.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the fake helpers; fix integration gaps found (each fix with its own unit test and commit).
- [ ] **Step 4: Run, expect PASS** — `mise exec -- go test ./internal/apigw/ -run TestKinR3EndToEnd -count=1`.
- [ ] **Step 5: Commit** `test(kin): R3 end to end against the fake Kin`

### Task 8: R3 conformance coverage

**Files:**
- Modify: `internal/conformance/list_test.go`, `docs/contracts/kin-skills-v1/conformance/tests.yaml` (status `specified` for runtime R3 IDs with runners; regenerate `tests.json` with `mise run conformance-json`)

- [ ] **Step 1: Failing test** `TestR3RuntimeCovered`: every R3 entry with side `runtime` or `both` has at least one runner in the `covered` map that exists as a test function (same check as R1).
- [ ] **Step 2: Run, expect FAIL** listing the uncovered IDs.
- [ ] **Step 3: Map** DEP-4, REP-2, LIF-3, LIF-4, APR-1..3, CTL-1..6, CAN-1, CAN-3..6, CON-1..5, SPC-1, NAM-1, NAM-2 to the tests named in Tasks 1–7; OBS-1..4 to the observability tests already on main (`internal/apigw/telemetry_test.go`, `internal/apigw/telemetry_canary_integration_test.go`); SEP-1 to `TestTenantIsolationEndToEnd`. Kin-side IDs (RUN-1..3, CAN-2) are not runtime runners.
- [ ] **Step 4: Run** `mise exec -- go test ./internal/conformance/ -count=1` → PASS, then `mise run check`.
- [ ] **Step 5: Commit** `test(conformance): R3 runtime coverage`
