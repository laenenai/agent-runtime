# app-runtime-v1 runtime roadmap

**Contract:** `docs/contracts/app-runtime-v1/README.md` on main (the
renamed `kin-skills-v1`, ACCEPTED by both leads, with its errata and the
2026-12-18 changes W-1, M-1 and T-1). Kin's side is
`rust-actor` `docs/plans/agent-platform-roadmap.md` at `9ca0eeb4` (P1–P12,
M1–M7, SF1–SF6). Kin's ADR 0021 pinned the contract at `6b5bb4f`, before the rename.

**Multi-app work (owner, 2026-12-17).** After the observability plan
(`2026-12-17-observability.md`), **tenant separation**
(`2026-12-17-tenant-separation.md`) runs **before R3**. It changes every
tenant-derived address, and every later phase builds on it. The **lite
profile** plan (`2026-12-17-lite-profile.md`) is **superseded** by the one
protocol (`docs/specs/2026-12-17-one-protocol-design.md`): every app uses
the same protocol with optional capabilities, and the one-protocol
migration runs before R3. The full order: observability → tenant
separation → one-protocol migration → R3 → R4 → R6 → R2 → R5 → R7 → R8; the
SDK and the Operator console (OC) follow R3 and run alongside R4.

**Order.** Kin asked for R3 before R2: Kin's first provable slice is M1
(threads, runs, cancel, approvals), and nothing on Kin's side exercises
skills before SF4. So the order is **R1 → R3 → R4 → R6 → R2 → R5 → R7 →
R8**. Cheap parts of R2 (the qualified-name aliases, the `%2F` bundle path)
may land early inside other phases; R2 is proven only against SF4.

Each phase gets its own detailed plan when it starts. Only R1's is written
(`2026-12-16-kin-r1-foundations.md`).

## Kin's needs, in order (Kin's message, 2026-12-16)

| Kin need | What | Runtime phase |
|---|---|---|
| (a) early | the runtime JWKS, the dev issuer config, and a reference for Kin's fake runtime (P5) | R1, task 12; sent before R1 ends |
| (b) | thread settings, message token, call-token minter, then `ApplyKinControl` and approvals, before M1 is proven end to end | R1, then R3 |
| (c) | `GetRunContext` and `LandRun` when M2 lands | R4 |
| (d) | `RunJob` before SF2 | R6 |
| (e) | skills from Kin when SF4 lands | R2 |
| (f) | credentials alongside SF3 and connections; restore at the end | R7, R8 |

## Phases

### R1 Foundations
- **Delivers:**
  - the issuer registry, Kin-signed object verification (§2.2–§2.7), and the 2 KiB token cap;
  - context-only message tokens with `agent`, `grant` and `ctx` (§2.4, §12e bounds);
  - the input manifest digest and the starting label (§11.1);
  - `CreateThread`, `UpdateThreadSettings` and the stricter-of rule (§2.3, §2.8);
  - `GetThreadSettings` against Kin;
  - the EdDSA call-token minter on the runtime JWKS (§2.5);
  - the shared replay store for Kin objects;
  - skill hash v1 replacing `CanonicalHash` (§4);
  - JCS (RFC 8785, the contract profile);
  - the dev issuer in Kin's shape;
  - the fake Kin;
  - the language-neutral conformance list.
- **Unblocks:** (a); the token half of (b); Kin's P5 confirms its fake
  runtime against R1's shapes.
- **Depends on:** nothing new.
- **Proof (§14):** skill hash, deployment binding, `typ` confusion,
  algorithms, replay, lifetimes, settings, inputs, token size; plus an
  end-to-end run against the fake Kin.

### R3 Controls and approvals (before R2, at Kin's request)
- **Delivers:**
  - `ApplyKinControl` (§10): `seq` per target, `stale`, durable stops in the
    `controls` KV under Kin's own key space, timed stops from `decided`, and
    precedence against operator stops;
  - `cancel_run` (§10a), including a cancel before the run starts;
  - the optional `space` on targets;
  - Kin approvals (§9): `ApproveRequest.kin_approval`, the action hash v1 on
    JCS, approval waits of `approval_wait_seconds` replacing the fixed
    10 minutes, and `approval.requested` carrying the label, arguments,
    action hash and confirmation phrase;
  - on a Kin thread, an `Approve` without a Kin command is refused;
  - approval continuation (§9a): landing as `AWAITING_APPROVAL`, the held
    state for `approval_hold_seconds`, `Continuation`, resume mode, and
    `continuation_expired`, `approval_mismatch` and `tool_not_allowed`.
- **Key hierarchy pulled forward from R5:** the held state must be sealed
  under the run key (§9a, §12.7). So R3 creates the tenant, thread and run
  key hierarchy (keyring with OpenBao transit) and seals the held state with
  it. R5 extends sealing to everything else.
- **Unblocks:** the rest of (b), so M1 can be proven end to end.
- **Depends on:** R1.
- **Proof (§14):** approvals, control ordering, durability, precedence, run
  cancel, continuation, and space-scoped stops.

### OC Operator console (after R3; owner, 2026-12-18)

- **When:** after R3, once the Go SDK (see "SDK") covers the calls it needs;
  it may run in parallel with R4. It needs R3's controls, holds, signals and
  Task 14's metrics.
- **What:** a small web UI served by `apigw` on a **separate operator
  listener** (its own port, never the app or public listener), behind
  operator login, with **every action audited** (operator, action, target
  ids, outcome). It shows pseudonymous ids only (tenancy keys, run and thread
  ids) and **never content** (no messages, arguments, files or tokens).
- **It shows and acts on:**
  - the app registry: apps by `name`, their capabilities, active or
    suspended, and the registry generation;
  - active controls, with stop and resume (operator controls, §10);
  - held runs, and stuck signal deliveries with a retry action;
  - the model catalog;
  - component health (NATS, Restate, OpenBao, LiteLLM, sandboxes).
- **Not a metrics UI:** metrics and dashboards stay in OpenObserve (R3 Task
  14); the console is for actions and live state, and links to the
  dashboards.
- **Built on the Go SDK where possible**, so the console exercises the same
  client app teams use; operator-only calls get their own small service.
- **Test chat and file upload, as a normal app on the one protocol** (owner,
  2026-12-18). Not a side door:
  - **Its own issuer entry** (`name: console`), with its own signing key in
    OpenBao and its own client certificate, and minimal capabilities: none,
    or `files` to exercise that path. Tenant separation is per issuer, so the
    console can never see another app's threads.
  - **The real calls:** `CreateThread` with a signed settings document, the
    app `SendMessage` with the `messages` digest, and `WatchRun` with a
    watch token.
  - **Files:** uploads go to the console's own test bucket and travel as
    signed input links; results come back through a signed output grant.
    This replaces the legacy `dev_files` path.
  - **"Show me what was signed":** a view of the decoded claims and digests
    of each signed object, never a key.
  - **Guardrails:**
    - chat is **off by default in production**; when on, it is limited to
      the test tenants listed in the YAML;
    - small limits on file size, model calls and retention;
    - its own YAML section: `enabled`, `models`, `test_tenants`, `limits`;
    - operator login, and every message or upload audited (who, when, test
      thread), never the content.
  - **Starting point:** the dev chat CLI (`internal/cli/chat`); built on the
    Go SDK.
- **UI: an embedded React SPA** (owner, 2026-12-18):
  - TypeScript and Vite, built into static assets that are `go:embed`ded in
    the binary and served on the operator listener, the same way `/docs`
    serves Scalar: on-premises, no CDN.
  - **Strict CSP:** `default-src 'self'`, no inline scripts, no `eval`.
  - **Backend-for-frontend:** the browser never holds a signing key or an
    app token. The SPA calls a small Connect **operator API** on the console
    backend (typed TypeScript client generated with buf); the backend signs
    as the console app through the Go SDK.
  - **Session:** an `HttpOnly`, `Secure`, `SameSite=Strict` cookie after
    operator login, plus a CSRF token on every mutating call.
  - **Streaming chat** over Connect server-streaming.
  - **Supply chain:** few dependencies, a pinned lockfile, the Node
    toolchain through mise, a dependency audit in the gate, and built assets
    reproducible from the lockfile.
  - **Tests:** component tests, plus one end-to-end Playwright test against
    a local runtime: log in, start a chat, upload a file, see the answer.
- **Proof:** login required on every route; every action leaves an audit
  record; a content canary never appears in any page or response; the
  operator listener refuses app credentials and the app listener refuses
  operator sessions; the console's issuer cannot read another issuer's
  thread (`not_found`, identical to absent); production starts with chat off
  and refuses a chat request for a tenant not in `test_tenants`; the CSP
  header is present on every response and the built bundle contains no
  inline script; the browser receives no key or token (checked in the
  Playwright run); the SPA build from the lockfile is byte-identical twice.

### R4 Conversation and memory
- **Delivers:**
  - `GetRunContext` at run start (§12.2), in both normal and resume mode;
  - `allowed_tools` and the always-on mechanics;
  - the label join, with items above the ceiling dropped (§11.2);
  - history on a Kin thread refused (§12.6);
  - the memory and data tools (§12.4), with the read set left to Kin;
  - `LandRun` with artifacts, the final label, the transcript JSON v1
    (≤ 25 MiB, no links or tokens), `GetTranscriptGrant`, retries until
    `completed`, and the 24 h landing window (§12.5).
- **Unblocks:** (c), Kin's M2.
- **Depends on:** R1, R3 (continuation uses resume mode).
- **Proof (§14):** run context, `SendMessage`, landing, resume.

### R6 Files and jobs
- **Delivers:**
  - `GetFileLink` fetched by the runtime's fetcher, never the sandbox, with
    the size, sha256 and label checks first (§12a);
  - output and transcript grants with `max_objects` and no overwrite;
  - `RunJob` with `ListJobTools` and a separate job pool (§12b), the job
    tools `scan.malware`, `convert.document` and `embed.chunks`, and
    embed-class clearance;
  - the job call token and the `ReportJobResult` outbox;
  - deletion of job sandboxes and staged inputs at job end;
  - **malware scanning (`scan.malware`), decided by the owner 2026-12-17:**
    - a `scan` image variant (`images/scan/`) with ClamAV (clamd, signatures
      baked in, `ConcurrentDatabaseReload no`) and optional YARA rules; scan
      VMs never have network;
    - a signature-update job (freshclam), the only component allowed to reach
      the ClamAV mirror (an egress allow-list of that host), which publishes
      a new signature set and rebuilds the `scan` image or its read-only
      database drive; the signature version is recorded on every verdict;
    - a **single-use warm pool** in sandboxd: N ready scan VMs (Kata pods or
      Firecracker VMs) are booted ahead with clamd's database loaded; a job
      takes one, scans its files, reports, and the VM is destroyed, never
      reused across jobs or tenants; the pool refills in the background,
      grows with the job queue, is replaced when new signatures are
      published, and recycles an unused ready VM after a maximum age (default
      1 h); pool size and VM memory (about 2 GB) are per deployment;
    - files reach the VM through the runtime's fetcher into the workspace
      (§12a rules), never over the network from inside the VM;
    - verdicts map to Kin's: clean → `clean`; found → `infected` (signature
      name kept out of telemetry); error, timeout or an unknown result →
      quarantine (`could not be checked` after Kin's retries), never clean;
    - later, optional: Firecracker snapshot/restore and the same warm pool
      for conversions, embeddings and chat sandboxes (backlog).
- **Unblocks:** (d), Kin's SF2.
- **Depends on:** R1; R4 for output grants on runs.
- **Proof (§14):** files, jobs, embed clearance, grants (runtime part).

### R2 Skills from Kin
- **Delivers:**
  - `GetSuggestedSkills` in the system prompt, and `search_skills` when
    `total_available` exceeds the suggestions (§5);
  - `GetStatus`, with the 30 s cache and the 5-minute last-known rule (§8.2);
  - the bundle GET with the qualified name as one segment (`%2F`), the
    20 MiB cap and the hash recheck (§3.2, §4.6);
  - qualified names with model-safe aliases (§12c);
  - skill activation narrowed to `allowed_tools` ∩ `policy.tools` ∩
    `allowed-tools`;
  - `act.kind = skill` call tokens.
- **Then:** the run-token path is **kept** as the supported **lite profile**
  (owner decision 2026-12-17; `docs/specs/2026-12-17-multi-app-design.md`).
  It is formalised in `2026-12-17-lite-profile.md`. The dev issuer serves
  `SkillDelivery` from `SKILLS_DIR` for the home path; lite apps keep their
  per-app skill directories.
- **Unblocks:** (e), Kin's SF4.
- **Depends on:** R1, R4 (`allowed_tools`).
- **Proof (§14):** skill hash (bundle side), fail behaviour, qualified names.

### R5 Encryption and shred
- **Delivers:**
  - sealing under the run key (thread-level state under the thread key) for
    everything else the runtime holds about a Kin thread: Restate state,
    journal payloads (`RUN_EVENTS`, tool results, model output), the
    workspace in NATS, the transcript before upload, and the landing and job
    outboxes;
  - `ShredThread` and `ShredRun` as `kin-control` `shred`: unreadable at once,
    physically removed within 24 h, irreversible; `ShredRun` removes a held
    run's state with `heldstate.Discard` (R3 Task 3's owner-free delete;
    Kin's Task 3 review);
  - **a key-free "shredded" marker per thread** (Kin review): destroying a
    thread key (`runkeys.DestroyThreadKey`) purges its record and tombstone,
    so a later `ThreadKey` or `NewRunKey` would otherwise quietly mint a new
    key. `ShredThread` therefore writes a marker that holds no key material,
    only the (issuer, tenant) key, the thread key id and the time, and
    `ThreadKey` and `NewRunKey` refuse a thread that carries it. Test:
    `TestShreddedThreadRefusesNewKeys`.
  - `offboard_tenant`, which destroys the tenant key.
- **Unblocks:** Kin's M5 (erasure), and what P12 relies on.
- **Depends on:** R3's key hierarchy, R4, R6.
- **Proof (§14):** shred, shred coverage, and the restore drill's shred part.

### R7 Credentials and context
- **Delivers:**
  - the credential broker: ext_authz beside agentgateway plus OpenBao, built
    on the four spike rules (`docs/spikes/2026-12-agentgateway-creds.md`,
    branch `spike/agw-creds` 47f9863):
    1. on allow, always return every header named in
       `includeResponseHeaders`;
    2. `requestHeaderModifier` strips only the `x-kin-*` inputs (it runs
       after ext_authz);
    3. `config.sensitiveHeaders` lists the credential header;
    4. client headers are stripped by allow-list;
  - auth modes in order (§12d.1);
  - `exchange_grant` with `jwt_bearer` by default and the connect-time probe
    (§12d.1a);
  - `PutConnection` descriptors: immutable fields, the operator check,
    `secret_version`, no private addresses (§12d.3);
  - the consent flow with the connect intent, PKCE (S256), the pending
    token, `ConfirmConnect` and `ReportConnectCompleted` (§12d.4);
  - the per-person vault with a transit key per person, under issuer-scoped
    neutral names with no raw tenant or person id (one KV v2 mount per app
    at `conn/<ak>`, created by `artctl issuers apply` with the app's policy
    and certificate binding; entries `<tk>/<connection_id>` and
    `<tk>/<connection_id>/<pk>`; transit key `conn-<ak>-<tk>-<pk>`; the
    app's policy exactly `conn/<ak>/data/+/+` create/update/delete and
    `conn/<ak>/metadata/+/+` delete; offboarding deletes the `<tk>/` prefix; contract §12d.2, vectors
    in `conformance/key-vectors.json`; built from `internal/tenancy`
    `IssuerKeyFor`/`KeyFor`; VLT-4 proves the confinement and the transit
    key name against a real OpenBao), `disconnect`,
    `erase_subject` with revocation, and the 90-day and 30-day idle limits
    (§12d.2, §12d.5);
  - the context token as `Agent-Context`, with a pairwise `sub` for outside
    tools and the `context_keys` allow-list (§12e).
- **Unblocks:** (f), Kin's SF3 and connections.
- **Depends on:** R1 (ctx), R4 (`allowed_tools`), R5 (person keys).
- **Proof (§14):** modes, consent, consent CSRF, descriptors, exchange
  grant, vault, erasure, context, pairwise, confirm replay, operator check,
  IdP token, credentials.

### R8 Restore
- **Delivers:**
  - OpenBao backups kept ≤ 30 days;
  - the post-restore sweep: `ListCommandsSince` replays every control
    command, the latest descriptor per connection and the latest settings
    per thread;
  - the store stays closed until the sweep completes, and while Kin is
    unreachable;
  - the `secret_version` gate with `ReportSecretOutdated`;
  - the post-reopen `iat` cut-off, with no leeway;
  - pending connect tokens older than 10 minutes purged;
  - operator destructions replayed from the runtime's audit log.
- **Unblocks:** Kin's P11 and M5 drill (both sides).
- **Depends on:** R3, R5, R7.
- **Proof (§14):** the restore drill, the command log scope (Kin's part),
  and the post-restore tests.

### SDK: clients for app teams (after R3's contract changes land)

Owner decision (2026-12-18): ship ready-made clients in this repo under `sdk/`, instead of publishing the protos to the Buf registry.

- **Layout:** `sdk/go`, `sdk/typescript`, `sdk/python`, `sdk/rust`, each generated from the contract protos in `docs/contracts/app-runtime-v1/` with `buf generate` and local plugins (no registry). Each SDK is its own package: `sdk/go` has its own `go.mod`, so apps don't pull the runtime's dependencies.
- **Contents per language:**
  - generated typed clients (app → runtime) and server stubs (the callbacks an app implements per capability);
  - hand-written signing helpers: the settings document, `app-message+jwt` with its digests, approvals, controls and watch tokens, plus verification of the runtime's call tokens on callback endpoints;
  - the shared conformance vectors (JCS, history/messages digests, action hash), run in each SDK's CI;
  - the `.proto` files, so a team on another language can generate its own code.
- **Distribution while private:** git tags, one per SDK release, matching the contract version:
  - Go: a submodule tag `sdk/go/vX.Y.Z`;
  - Rust: a Cargo git dependency;
  - Python: pip from git with `#subdirectory=sdk/python`;
  - TypeScript: GitHub Packages.
  Public registries only if outside teams need them.
- **Order:** Go first (grown from `internal/appfake`), then TypeScript, Python and Rust.
  **Update (owner, 2026-12-18):** Go and Rust started alongside R3, and the **Python track is in** too (client and server side; plan `2026-12-18-sdk-go-rust.md`, tasks P1–P4). TypeScript follows.
- **Done when:** per language, a sample app with no capabilities and one with all nine pass the conformance tests against a local runtime.
- **Kin** may adopt the Rust SDK; that's the Kin lead's call. Kin's own generator stays supported.
- **CI:** one job per language; a contract change that breaks a vector or a generated SDK fails the gate.
- **Documentation (owner, 2026-12-18), part of each SDK's done-check:**
  - **A README per SDK, with the same sections in every language:**
    1. install from the git tag;
    2. a 5-minute quickstart;
    3. keys and the issuer (registry) entry;
    4. one short section per capability: what to implement and which generated server stub to use;
    5. errors and retries;
    6. compatibility with the contract version.
  - **An API reference in each language's own tool** (godoc, TypeDoc, pdoc, rustdoc), with doc comments carried over from the contract protos.
  - **Links both ways:** the `/docs` guide ("Integrating with agent-runtime") links to each SDK and its examples, and each README links back to the guide and the contract.
- **Examples, the same two in every language,** under `sdk/<lang>/examples/`:
  1. `minimal`: an app with no capabilities, about 50 lines. It creates a thread with signed settings, sends a message with its digest, watches the run and prints the answer.
  2. `signals`: a small server that receives `approval_requested` and answers with a signed approval.
  - CI runs the examples against a local runtime; it doesn't just compile them.
  - README snippets are tested too: Go example tests, Rust doc tests, Python doctest and a TypeScript test file.
  - No large sample application.
- **Toolchains through mise (owner, 2026-12-18):**
  - **Pinned in `mise.toml`:** Node and pnpm, Python and uv, Rust, Go, buf, the per-language protoc plugins, TypeDoc and pdoc. Nothing is installed globally.
  - **Tasks:** `sdk-generate`, `sdk-test` (unit tests, the shared vectors, the README snippets), `sdk-examples` (both examples against a local runtime) and `sdk-docs`.
  - **The gate:** `sdk-check` joins `mise run check`, so a contract change that breaks any SDK, example or snippet can't merge.
  - **App teams:** one `mise install` gives an app team the exact toolchain CI uses.

## Infrastructure (independent of the R-phases)

- **Design:** `docs/specs/2026-12-17-infra-design.md` (OpenTofu with
  `siderolabs/talos`, Flux, GitLab CI images; owner's choice 2026-12-17).
- **Delivers:** Talos nodes from OpenTofu (per-role schematics and patches),
  the layered Flux bootstrap (Cilium → Zot on a local volume → platform →
  External Secrets → runtime → policies), the signed image pipeline with
  digests published to sandboxd, OCI→ext4 conversion for Firecracker, a dev
  cluster in VMs, and backups within the 30-day rule.
- **Depends on:** nothing in the R-phases; R6's scan image and warm pool use
  the image pipeline once both exist. The Kata choice waits for a hardware
  measurement (`spike/kata`).

## Conformance harness (agreed with Kin, 2026-12-16)

- **One test list:** §14 lives once, as a language-neutral list in the
  contract (`docs/contracts/kin-skills-v1/conformance/tests.yaml`). Each test
  has an ID, a section, a side (runtime, Kin or both), a phase, inputs and
  expected answers. Each side implements a runner. R1 converts §14 into the
  list: R1's tests in full, the rest as stubs by ID, each filled in when its
  phase starts.
- **Fakes:** the runtime ships a **fake Kin** (`internal/kinfake`: JWKS,
  signed settings, message tokens, controls and approvals, and
  `GetThreadSettings`, growing per phase). Kin ships a **fake runtime** (P5).
  Each side runs the list against the other's fake.
- **Real-to-real:** once both real sides exist, a nightly real-to-real run on
  the shared machine, under
  `/Users/plaenen/.claude/projects/-Users-plaenen-Documents-github-rust-actor/lead/heavy.lock`,
  on non-reserved ports.
- **Fixtures:** the skill hash and JCS fixtures stay vendored in the contract
  (`fixtures/`, `reference/`), unchanged.

## Early deliverable (a) for Kin

Before R1 ends (R1 task 12), the runtime sends Kin:
- **Runtime JWKS URL:** `{RUNTIME}/.well-known/jwks.json`. EdDSA (Ed25519),
  the same signer as tool tokens, told apart by `typ`. In dev:
  `http://127.0.0.1:<runtime port>/.well-known/jwks.json`.
- **Dev deployment id:** `agent-runtime:dev`.
- **The dev issuer config:** the runtime's `KIN_ISSUERS_FILE` entry for Kin's
  dev issuer: `iss`, pinned JWKS URL, allowed `typ`s, the `aud` deployment
  id, `dev: true` (refused in production), and the mTLS client-cert pin.
- **A reference for Kin's fake runtime:** `internal/kinfake`'s mirror image,
  meaning the exact JSON of a minted call token, a `CreateThread` and
  `SendMessage` exchange, and the conformance list's R1 entries, in
  `docs/contracts/kin-skills-v1/conformance/runtime-reference.md`.
