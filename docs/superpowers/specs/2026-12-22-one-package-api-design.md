# One-package public API: remove legacy, restructure the contract (design)

- **Date:** 2026-12-22
- **Owner:** agent-runtime lead (commissioned by the product owner, 2026-12-22)
- **Status:** approved by the product owner, 2026-12-22. The owner signs erratum
  E-6 personally (owner decision, 2026-12-22: no separate Kin lead round).
  All decisions D1–D10 are settled; the implementation plan follows
- **Supersedes:** the sequencing of R3 Task 12 in
  `docs/superpowers/plans/2026-12-17-kin-r3-controls-approvals.md` (its scope is
  pulled forward and extended here; the R3 plan's other tasks are unaffected in
  substance and re-based onto the new shape)

## Intent and why

The public API is two protocols today: the app protocol
(`laenenai.agentruntime.threads.v1`, contract-owned) and a legacy dev protocol
(`laenenai.agentruntime.v1.ThreadService`, run tokens, dev files) that R3 Task 12
was scheduled to remove at the end of R3. Nobody outside the repository uses
the legacy path — its only consumers are devissuer's `/token`, `artctl chat`'s
`/get`, and the apigw test suite. Meanwhile the Go and Python SDKs are
generated from the current protos and already ship the legacy client, and the
remaining R3 tasks would be written against the two-headed API.

The owner decided (2026-12-22): remove legacy **now**, and restructure the
contract into one clean, developer-friendly surface while nothing is deployed
and the renames are free.

Success looks like: an app developer reads one package, one protocol, eleven
plainly-named RPCs; the generated client surface equals the permission
surface; the SDKs, the `/docs` reference and every remaining R3 task are built
on that one shape.

## The end state

```
laenenai.agentruntime.v1            the app API: one package, one import
  ThreadService  CreateThread · UpdateThreadSettings · SendMessage ·
                 ListModels · EndThread · ShredThread
  RunService     WatchRun · GetRunStatus · Approve · CancelRun · ShredRun
  ControlService Apply        (generic carrier: stop, resume, erase_subject,
                               disconnect, offboard_tenant, future actions)

laenenai.agentruntime.ops.v1        operators only; runtime-owned, not in the
  SwitchService Stop · Resume · List   contract, not in the app SDK
```

The whole API in plain words: **the app keeps the conversation; the runtime
executes.** The app registers a thread (its settings, sandbox and keys live
with the runtime), sends messages that each start a run, watches the run's
event stream, answers approvals, cancels if needed, and ends or shreds the
thread when done. Files never travel through the API: in by presigned URL,
out through the app's own bucket via an output grant.

There is no console concept in the API. `ops.v1` is the operator surface
(`artctl kill`/`resume`/`controls`, and later the operator console UI);
§10 of the contract already declares the operator switches "runtime-local and
independent", so they leave the app contract entirely.

## Goals

1. **Delete the legacy protocol completely**: the v1 `ThreadService` RPCs
   (`SendMessage`, `ListModels`, `EndThread`, `GetArtifact`), the run-token
   auth path (`internal/authn` `RunClaims`, devissuer `/token`), and the
   legacy-only messages (`DevFile`, the map-shaped `OutputGrant`, the legacy
   `Continuation`, `SendMessageRequest.model`, `sandbox_idle_timeout_sec`).
2. **One app package** `laenenai.agentruntime.v1`: merge the threads.v1
   service in; two files, one package, mirrored byte-for-byte from the
   contract as today.
3. **Typed lifecycle verbs**: `EndThread`, `CancelRun`, `ShredThread`,
   `ShredRun` are their own RPCs on the service that owns the object, each
   carrying its signed command; `ControlService.Apply` (renamed from
   `ApplyAppControl`) remains as the generic carrier for switches and rare
   admin actions only.
4. **`Approve`** takes the signed approval (`app-approval+jwt`) only; the
   role-based direct-field path dies.
5. **`artctl chat` `/get`** (the last legacy call) is replaced: devissuer
   presigns an output grant, chat fetches the export from the dev SeaweedFS.
   The runtime never serves file downloads.
6. **Guardrails**: `buf breaking` in the CI gate; the contract-copy drift
   test extended to every mirrored file; `proto/README.md` mapping the
   folder; OpenAPI security schemes that tell the truth; the "Legacy"
   group gone from `/docs`.
7. **SDKs regenerated** on the new shape (Go and Python mechanically; the
   Rust client's hand-written paths edited; TypeScript not yet cut).

## Non-goals

- No new features; no behaviour changes beyond the removals above.
- No changes to any signed object: the settings document, message token,
  watch token, approval command and control command keep their members,
  claims and action names (`thread` stays `thread`, `cancel_run` stays
  `cancel_run`, …). Kin's signer code is untouched.
- No changes to the digest profiles or vectors (`messages`, `outputs`):
  they hash field names, not packages, and the field names do not move.
- The tools protos (`laenenai.tools.v1`, MCP) are untouched.
- `jobs.v1` and `connections.v1` contract protos (future runtime surfaces)
  are untouched; they already follow one-package-per-domain.

## Anti-goals

- **No compatibility shims, no aliases, no deprecation window.** Nothing is
  deployed; a second path would rebuild the two-headed API this design
  exists to remove. The erratum removes paths outright.
- **No vocabulary rename.** `thread`/`run` stay (decision D5 below). A
  rename would touch every signed claim and signer for a cosmetic gain, and
  would diverge from AG-UI, whose event types the runs already emit.

## Constraints

- **Contract mechanism:** an in-place erratum (E-6) to `app-runtime-v1`, not
  an `app-runtime-v2`. The versioning rule exists to protect deployed
  integrations; the contract itself says its rules "apply from the first
  deployment", and E-1 set the post-acceptance-change precedent. Cutting v2
  would fork the conformance suite, fixtures and § references for no reader.
  The product owner signs E-6 personally (owner decision, 2026-12-22: no
  separate Kin lead round); the erratum text records the owner as signatory.
- **R3 re-base:** the R3 plan's unchecked tasks that reference
  `threads.v1` paths and the legacy client get updated task descriptions from
  the lead; no R3 semantics change. R3 Task 12's scope is fully absorbed
  here.
- **Order:** contract first (master files), then the proto mirror and copy
  tests, then apigw/devissuer/artctl/tests, then SDKs, then docs and CI
  guardrails. The copy tests keep the mirror honest at every step.
- Repo conventions (`CONVENTIONS.md`, AGENTS.md) apply to the implementation
  plan: tests first, one commit per task, `natsx.ValidID` on every external
  id, no secrets in logs or errors, `mise` for every command.

## Approaches considered

**A — as planned.** Let R3 Task 12 land last, as the R3 plan orders it.
Rejected: the rest of R3, the SDKs and the `/docs` reference would all be
built on the two-headed API for weeks, baking legacy into generated code the
whole time.

**B — pull Task 12 forward, keep the contract's package shape.** Legacy gone
now, `threads.v1` and `v1` both survive, name collisions gone with the
legacy service. Rejected as the final choice: it leaves the operator
switches inside the app package and `ApplyAppControl`'s mixed delivery
(typed shreds, generic cancel/end) — the inconsistencies the owner
explicitly wants removed.

**C — chosen: B plus the contract restructure.** One app package, typed
lifecycle verbs, operator surface split into `ops.v1`. Costs an erratum and
touching every in-repo consumer; buys an API whose generated surface *is*
the permission surface. Nothing external exists to pay the cost, and the
TypeScript SDK has not been cut yet — this is the last cheap moment.

**Vocabulary (within C):** `conversation`/`execution` rejected — the
runtime's object is the execution handle, not the conversation (the app owns
the history; the runtime keeps no transcript), and AG-UI's event payloads
would still say thread/run, giving every integration two vocabularies.
`thread`/`run` kept (D5).

**Typed vs generic control delivery:** unifying fully on typed RPCs was
considered for stop/resume too; rejected — those target six kinds (thread,
run, space, skill, tool, tenant) and would balloon the surface. The rule
settled in D4 keeps four per-object lifecycle verbs typed and everything
else on `Apply`.

## Decisions

- **D1 — Legacy removal (absorbs R3 Task 12 / RM-1..3).** Delete the
  run-token verifier (`internal/authn.RunClaims`) and devissuer's `/token`;
  the legacy v1 `ThreadService` and every legacy-only message; and the
  unsigned `CancelRun`. `Approve` without a signed approval →
  `unauthenticated`. Every remaining consumer moves to the app protocol.
  The `internal/authn` package itself survives: its `ReplayCache` backs the
  app path's `jti` checks, and `SkillRef` and its claims struct are still
  consumed by `internal/tools` and `internal/toolauth`; only the run-token
  verifier and `RunClaims` go.
- **D2 — One app package.** `laenenai.agentruntime.threads.v1` is merged
  into `laenenai.agentruntime.v1`. Two files, one package, in the contract
  and mirrored byte-identically into `proto/` as today (`threads.proto`
  keeps no `go_package`; the generator's M flag supplies it). Shared types
  (`Message`, `ToolCall`, `InputFile`, `RunEvent`) live in `v1`.
- **D3 — Operator surface.** `Stop`/`Resume`/`List` (kill switches) move to
  `laenenai.agentruntime.ops.v1.SwitchService`, owned by the runtime in
  `proto/` directly — no contract mirror, since §10 keeps the operator
  switches runtime-local. Consumers: `artctl kill/resume/controls`; the
  operator console later. `gatewayctl` reads the controls store directly and
  is unaffected.
- **D4 — Typed lifecycle verbs; `Apply` for the rest.** `EndThread`,
  `CancelRun`, `ShredThread`, `ShredRun` become RPCs on the service owning
  the object, each taking its `app-control+jwt` command and checking the
  action matches the endpoint. `ApplyAppControl` → `ControlService.Apply`,
  generic carrier for `stop`, `resume`, `erase_subject`, `disconnect`,
  `offboard_tenant` and future actions. The signed command's claims are
  unchanged.
- **D5 — Keep `thread`/`run`.** Rationale in Approaches. Also kept: `shred`
  (term of art: key destruction; "erase" already names person-data removal
  in §12d), the AG-UI event type strings, `mjti` (internal correlation).
- **D6 — Contract erratum E-6, in place.** Rewrites: the package merge
  (§2.2, §2.4, §2.11 call paths), the legacy-removal notes (legacy calls
  described as refused-for-apps become removed), §10's delivery section
  (typed RPCs + `Apply`), the operator sentence pointing at `ops.v1`, and
  §17's Change P-5 sentence with conformance SIG-35: the tenant's unsigned
  direct cancel dies with the run-token path, so the typed `CancelRun`
  carries only the signed `cancel_run` command and ends `stopped_by_app`
  (§10a). SIG-35's row and its Go tests
  (`TestCancelRunRPCEmitsStoppedByOperator` and the cancel-promise tests
  that ride the RPC) are rewritten to the signed path, and SIG-14's reading
  is re-checked. Signed objects, digests and fixtures are untouched;
  conformance ids are untouched except SIG-35's row, which names the removed
  RPC and is rewritten in place.
- **D7 — `GetArtifact` is not replaced in the API.** Exports leave through
  output grants, one way, to the app's storage; the runtime never serves
  file downloads. Dev: devissuer presigns the output grant on the dev
  SeaweedFS and `artctl chat` fetches from there.
- **D8 — Guardrails.** `buf breaking` against `main` wired into
  `mise run check` (proto module and the contract module); the contract-copy
  test covers every mirrored file; `proto/README.md` maps the folder's five
  kinds of file; the OpenAPI base gets one honest security scheme for the
  app protocol (mTLS + the app-signed bearer) and the legacy `runToken`
  scheme is deleted with legacy; `/docs` loses its "Legacy" group.
- **D9 — SDKs.** `sdk/go` and `sdk/python` regenerate from the amended
  contract, and their hand-written wrappers move off `threads.v1` names
  (`sdk/go/client/client.go`, `sdk/python`'s `client.py`); `sdk/rust`'s
  hand-written surface (`client.rs`, `server.rs`, `verify.rs`) is edited to
  the new RPC paths; the TypeScript SDK is cut after this lands.
- **D10 — Operator authentication for `ops.v1` (decided with the owner,
  2026-12-22).** Today `Stop`/`Resume`/`List` ride the roles inside a dev
  run token (`platform_admin`/`admin`, `internal/apigw/control.go`); D1
  deletes that token path. Operator identity is a **person**, and the
  primary credential is an **identity-provider token (OIDC)**:
  - The gateway trusts a configured IdP (issuer, pinned JWKS URL,
    audience) and maps token groups/claims to operator scope
    (`platform_admin`, or `admin` confined to named tenants), reusing the
    JWKS-verification machinery `internal/appauth` already has. No
    contract surface (§10 keeps operators runtime-local).
  - Dev runs **Dex** as the IdP in the dev compose stack (the owner's
    suggestion); production points at the organisation's IdP, or Dex
    federating it.
  - `artctl login` does the OIDC **device-code flow** (RFC 8628): print
    URL + code, open the browser, cache the short-lived access token
    locally; `artctl` sends it as the bearer on `ops.v1` calls. No refresh
    tokens — an expired token means re-login. No token ever reaches a log
    line (the repo's secrets rule).
  - **Break-glass stays certificate-based:** a pinned operator client
    certificate (config-scoped, no IdP dependency) remains as the
    emergency path — the kill switch must work when the IdP is down — and
    as machine identity. Loopback without a certificate is accepted only
    on a non-production deployment (the `ListModels` dev rule), so dev
    `artctl` needs zero setup.
  - **Staged:** the `ops.v1` task ships the interceptor accepting both
    (certificate + loopback rule) so legacy removal is not blocked; the
    OIDC person path (Dex in dev, `artctl login`, claim-to-scope mapping)
    lands as follow-on tasks in the same plan, before the operator
    console, which then inherits it. devissuer stops minting operator
    tokens entirely.

## What is left to the builder (the implementation plan decides)

- The task split and commit order: contract erratum → protos + mirror
  tests → apigw (routes, auth, tests) → devissuer/artctl (`/token`, `/get`)
  → SDKs → docs/CI. Roughly one task per bullet, tests first in each.
- How the ~9 apigw test files using the legacy client are migrated (mostly
  mechanical: the app protocol's fakes and clients already exist).
- Where `Approve`'s typed confirmation phrase lives once the direct fields
  die (inside the approval command's claims, per §9 — plan verifies the
  exact member against the contract text).
- The exact OpenAPI scheme descriptions and `/docs` grouping.
- `proto/README.md` content (the map from the design conversation).

## Risks

- **E-6 sign-off.** The product owner signs (decision, 2026-12-22: no separate
  Kin lead round). The contract is still the source the mirror and the copy
  tests enforce: the contract edit merges first, before any code.
- **E-6 re-opens Change P-5** (accepted 2026-12-21): the tenant's unsigned
  direct cancel and its `stopped_by_operator` reason die with the run-token
  path; §17 and SIG-35 are amended in the same erratum, and the owner signs
  that amendment too.
- **R3 plan text goes stale** the moment paths change; the lead re-issues
  the affected unchecked tasks against the new shape — tracked here so it
  is not forgotten.
- **`buf breaking` against `main`** needs a baseline handling for the merge
  commit itself (the restructure is intentionally breaking); the plan waves
  it for that one commit, as the alpha1 plan did, and states so in the
  commit message.
