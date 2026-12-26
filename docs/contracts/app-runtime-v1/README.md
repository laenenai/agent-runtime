# Contract app-runtime-v1: threads, context tokens and skill delivery between an app and the agent runtime

Any app integrates through this contract as its own issuer (§2.2, §16). Kin, the first app, is the running example; where a section names Kin, §2's note says which rules apply to every app.

- **Status:** **ACCEPTED by both leads; product owner decisions recorded in
  §8.** Change C-1 (2026-12-26): §8 item 3 changed by the product
  owner first-hand (apps other than Kin; `apphost` for apps without a
  backend), wording accepted by the Kin lead; §8 item 1 unchanged; no proto,
  signed-object or fixture change. Erratum E-1 (after acceptance, accepted by Kin): `exchange_grant`
  with RFC 7523 as the default, a connect-time probe and no IdP preview
  features (§12d.1a; Appendix A, Erratum E-1). Draft 9 (a6a5b6e) was accepted by the Kin lead with two last items
  (R9-1, R9-2), added here without a further review round (Appendix A,
  Round 9). On branch `docs/kin-v1-additions`. Draft 9 applied Kin's round 8 review of draft 8 (d37707b): the
  post-restore sweep replays every Kin command, a disconnect is a Kin-signed
  command, and the conditions on F3, F4 and F6 (Appendix A, Round 8).
  Draft 8 applied Kin's round 7 review of draft 7 (cd44318): the
  consent flow binds the token to the Kin session (R7-1), descriptors cannot
  move tokens (R7-2), erasure survives a restore (R7-3), and the tool
  context token is pairwise for outside services (R7-4) (Appendix A,
  Round 7). Draft 7 recorded the product owner's first-hand decisions of
  2026-12-16 (§8 items 4 and 5; context per thread and per message) and
  Kin's conditions on them: §12d rewritten (the person's own access first),
  §12e new (context for tools), `erase_subject`, and token caps raised to
  2 KiB (§2.1) (Appendix A, Round 6). Draft 6 applied Kin's round 5 review of draft 5 (3c0e813): R5-1 to
  R5-6 and the conditions on D1 to D11 (Appendix A, Round 5). The base (draft 4) was accepted by both leads on 2026-12-16 at
  commit 69ea774. Draft 5 adds §9a (approval continuation), §12 (memory and
  conversation), §12a (Kin files for runs), §12b (jobs), §12c (qualified
  names), §12d (tool-connection credentials) and a `space` on control
  targets (§10). The Kin lead accepted these points in review round 4
  (Appendix A), under the product owner's delegation; the text here waits for
  the Kin lead's review of the wording. Every decision in §8 is now decided
  by the product owner first-hand.
  History of the base: DRAFT 4. Agreed between the agent-runtime lead and the Kin lead
  on 2026-12-16. Draft 2 applied Kin's first review (32 comments) and the
  context-only token model agreed by the product owner and the Kin lead.
  Draft 3 applied Kin's second review (R2-1 to R2-8) and turned Kin's answers
  to the former open points into contract text (§9 to §11). Draft 4 applies
  Kin's third review (R3-1 to R3-6). Dispositions are
  in Appendix A. It becomes binding when the product owner confirms the
  decisions in §8 first-hand and both leads approve this document. Kin's ADR
  0021 references it pinned by commit.
- **Owners:**
  - This document, the reference implementation and the fixtures: agent-runtime.
  - `app.skills.v1`, `app.threads.v1`, `app.agents.v1`, `app.memory.v1` and
    `app.files.v1` (Kin is the server or the signer): Kin.
  - `laenenai.agentruntime.threads.v1` and `laenenai.agentruntime.jobs.v1`
    (the runtime is the server): agent-runtime.
- **Versioning:**
  - A breaking change means `app-runtime-v2`, with a new path, packages and
    hash version.
  - Additive proto fields are allowed within v1, except in the **fourteen
    signed objects**: the settings document, message token, call token, job
    call token, connect call token, sync call token, tool context token,
    approval command, control command, job document, connect intent,
    connect confirm, connection descriptor and input manifest. Their receivers refuse unknown members, so adding a claim later
    needs every verifier updated first, then the signer. Draft 5 adds members
    to the settings document (`approval_hold_seconds`), the message and call
    tokens (`agent`, `grant`) and the control command (`target.space`,
    `target.mjti`, the actions `cancel_run` and `shred`), and draft 6 renames
    the control command's `decided_at` to `decided`; nothing is deployed yet,
    and the rule applies from the first deployment. Draft 7 adds `ctx` to
    the settings document and the message token, `target.person` and the
    action `erase_subject` to the control command, and four new signed
    objects. Draft 8 adds the action `offboard_tenant`, the descriptor's
    `issuer` and `operator`, and two new signed objects (connect confirm,
    sync call token). Draft 9 adds the action `disconnect` and
    `target.connection_id`.
- **Files:**
  - [`app/skills/v1/skills.proto`](app/skills/v1/skills.proto): `SkillDelivery`.
  - [`app/threads/v1/thread_settings.proto`](app/threads/v1/thread_settings.proto):
    the settings document, `SensitivityLabel`, `RunState`, `GetThreadSettings`.
  - [`app/threads/v1/signed_documents.proto`](app/threads/v1/signed_documents.proto):
    the claims of the message token, call token, job call token, connect
    call token, sync call token, tool context token, approval command,
    control command and input manifest.
  - [`app/agents/v1/agents.proto`](app/agents/v1/agents.proto): `GetRunContext`,
    `LandRun`, `GetTranscriptGrant` (§12).
  - [`app/memory/v1/memory.proto`](app/memory/v1/memory.proto): the memory and
    Kin data tools (§12.4).
  - [`app/files/v1/files.proto`](app/files/v1/files.proto): `GetFileLink`,
    `GetOutputGrant`, the upload grant, the job document and
    `ReportJobResult` (§12a, §12b).
  - [`laenenai/agentruntime/threads/v1/threads.proto`](laenenai/agentruntime/threads/v1/threads.proto):
    the runtime's `CreateThread`, `UpdateThreadSettings`, `ShredThread`,
    `ShredRun` and the continuation (§9a, §12.7).
  - [`laenenai/agentruntime/jobs/v1/jobs.proto`](laenenai/agentruntime/jobs/v1/jobs.proto):
    the runtime's `RunJob` and `ListJobTools` (§12b).
  - [`app/connections/v1/connections.proto`](app/connections/v1/connections.proto):
    the connect intent, the connect confirm, the connection descriptor and
    `ReportConnectCompleted` (§12d).
  - [`app/threads/v1/command_log.proto`](app/threads/v1/command_log.proto):
    `ListCommandsSince` (§12d.6).
  - [`laenenai/agentruntime/connections/v1/connections.proto`](laenenai/agentruntime/connections/v1/connections.proto):
    the runtime's `PutConnection` and `ConfirmConnect` (§12d.3, §12d.4).
  - [`reference/`](reference/): skill hash v1 reference, fixture generator and checker.
  - [`buf.yaml`](buf.yaml), [`VENDORED.md`](VENDORED.md): lint settings and vendored files.

## 1. Roles

- **Kin owns skills:**
  - authoring and review;
  - approval and versions;
  - enablement per space;
  - its own kill switch;
  - semantic search.
- **Kin owns people and access.** It decides every call live (§2.10),
  including who may approve (§9). No token carries a permission or a skill.
- **Bundles** are stored in Kin's encrypted store.
- **The agent runtime executes skills:**
  - it verifies each bundle against its hash;
  - it enforces tools, classification and the thread's settings;
  - it keeps its own independent kill switch (`artctl control stop skill`).
- A skill must pass both kill switches (§10).
- **Policy comes from the approved record.** Everywhere Kin states a skill's
  policy (`SkillHit.policy` in `GetSuggestedSkills` and `SearchSkills`, and
  `SkillState.policy` in `GetStatus`), the hash, `tools`, `max_classification`
  and `requires_local_model` come from the approved version's record in Kin,
  never from the bundle's own front matter at serve time. The runtime may only
  **narrow** `tools`, by intersecting them with the bundle's `allowed-tools`;
  it never widens them.

## 2. Threads, settings and tokens

> **Every app, not only Kin (2026-12-18).** This contract was written with
> Kin as its first app, and many sections still name Kin as the example. A
> runtime rule stated for "Kin", a "Kin thread" or a "Kin-signed" object
> applies to **every app issuer** and its threads and signed objects (§16);
> audiences and endpoints are per-app configuration from the issuer entry
> (§2.2, §2.6). Kin's values (for example `kin-agents`) are given only as
> Kin's configuration. Sections that describe Kin's own obligations (§13) or
> Kin's product (§12.8) stay Kin's.

### 2.1 The model

- **Settings are set once per thread** in an app-signed document (§2.3) that
  Kin hands to the runtime with `CreateThread`, and changes with
  `UpdateThreadSettings` (§2.8).
- **Tokens carry context only:** who (person), where (tenant, space, thread),
  which run (`mjti`) and, for call tokens, through what (`act`). No
  permissions, roles, skills or limits. **A token over 2 KiB encoded is
  refused** (the settings document's own limit is 8 KiB).
- **Why 2 KiB, not 1 KiB** (draft 7). A realistic message token with six
  `ctx` keys (§12e) was computed: header
  `{"alg":"ES256","typ":"app-message+jwt","kid":"kin-sig-2026-12-01"}`;
  payload with `iss` `https://kin.example.eu`, `aud` `agent-runtime:prod-eu-1`,
  Kin ULID-style ids (`idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3` for `sub`, and the same
  shape for `tenant`, `jti`, `agent`, `grant` and the six `ctx` values), a
  68-character `thread` (`thr_` + 64 hex), `settings_version` 12, an
  `inputs` digest (`sha256:` + 64 hex), `iat` and `exp`. Encoded: header 88
  bytes, payload 996, signature 86 (ES256, 64 bytes), plus two dots:
  **1,172 bytes**. Without `ctx` it is 823 bytes. A realistic call token
  acting as a space skill (qualified name and hash) with `agent` and
  `grant` is **1,052 bytes**, and a tool context token with six `ctx` keys
  **1,279 bytes**. So 1 KiB no longer fits; 2 KiB leaves room, and the
  768-byte `ctx` bound keeps a realistic token with 16 keys within it.
- **Kin decides every call live** (§2.10), and binds each call to the message
  that started its run (§2.9).

### 2.2 Deployments and issuers

- **A runtime deployment** is one runtime installation with one replay store,
  named by a configured **deployment id** (for example
  `agent-runtime:prod-eu-1`; `^[A-Za-z0-9._:-]{1,128}$`).
  - Every app-signed object (settings document, message token, approval
    command, control command, watch token) has `aud` = the deployment id of
    the runtime that holds the thread, and `iss` = the app's issuer id.
  - The runtime refuses any of them whose `aud` is not its own deployment id.
    So a settings document or token leaked from one deployment cannot create
    or drive a thread at another.
  - The runtime's call tokens have `iss` = its deployment id. The app records,
    per thread, the deployment it created the thread at, and refuses call
    tokens from any other.
- **Per-issuer configuration in the runtime:** each accepted issuer `iss` maps
  to a pinned JWKS URL, the deployment id it must use as `aud`, the pinned
  client certificate in production, and its `capabilities`. Every capability
  defaults to **off**; a capability without `endpoint` and `audience` is refused
  at load, and production refuses a dev entry, an entry without
  `client_cert_sha256`, and a non-loopback plain `http` endpoint or JWKS URL.
- **Change T-1 (2026-12-18, approved by the owner): app name and model key.**
  Every issuer entry also has:
  - a required **`name`**, `^[a-z][a-z0-9-]{1,30}$`, unique across entries and
    **not id-shaped**, chosen by the operator with the app (Kin picks its
    own, for example `kin`). "Id-shaped" means the runtime's `LooksLikeID`
    matches it: a `con_`, `at_`, `run_`, `tn_`, `ap_`, `pw_` or `th_`
    prefix, or `tm` followed by optional digits and `_` (`tm_`, `tm1_`,
    `tm12_`), after a non-alphanumeric or at the start; a 26-character
    ULID; or a run of 32 or more hex digits. The name must **never be
    derived from a tenant, person or organisation**; choosing it is the
    operator's duty, and the runtime cannot check that. It is the **`app` label** on the runtime's
    metrics and an attribute on its spans and logs. It is the only app
    identity in telemetry: never the `iss` URL, a tenant, person, thread or
    run id (TEL-1). It is shown in `artctl issuers apply`'s diff, and
    changing it needs `--confirm`.
  - an optional **`litellm_key_ref`**, naming the app's model key in the
    runtime's OpenBao (never the key itself in the file or the registry). It
    is confined to a fixed prefix: it must be exactly `model-keys/<name>`
    with the entry's own `name` (one segment under `model-keys/`), so it is
    unique per app and can never name a `conn/` (§12d.2), a former
    `kin-conn/` or any other path; anything else is refused at load and at
    apply. When set, the runtime makes that app's model calls with that key;
    otherwise with the deployment key. A configured key that cannot be read
    refuses the model call (stop reason `model_key_unavailable`); there is no
    fallback to the deployment key.
  - **Model-call metadata.** Every model call carries LiteLLM metadata
    `{app: <name>, tenancy: <tm<v>_…>}` and nothing else. The tenancy tag is
    a **keyed** per-app value: `tm<v>_` + the first 32 lowercase hex
    characters of HMAC-SHA256 under the tenancy-tag secret, over the
    length-prefixed (`u32` big-endian length ‖ UTF-8, as in §12d.2)
    `"tenancy-metadata"`, the app `name` and the tenancy key (`tn_…` string).
    Pattern `^tm[1-9][0-9]*_[0-9a-f]{32}$`.
    - It is **not** the tenancy key: `tn_…` is an unkeyed hash that a
      dictionary can confirm and that addresses the runtime's stores and
      keys, so it never leaves the runtime. The tag is never used as an
      address (no store, subject or key is named by it).
    - **The secret** lives at the runtime-only OpenBao path
      **`runtime/telemetry/tenancy-tag`** (KV v2 mount `runtime`, field
      `key`), outside `model-keys/` and `conn/`. Only the runtime's own
      OpenBao identity can read it; **no app identity, Kin's included, has
      any policy on it**.
    - **Rotation: the tag carries the key version.** `<v>` is the KV v2
      version of the secret that computed it (`tm1_…`, then `tm2_…` after
      the first rotation). Old values in LiteLLM's SpendLogs keep their
      version, so a report can tell versions apart and group within one;
      tags of different versions never compare equal, and no dated boundary
      needs recording. The runtime always uses the current version, which
      it re-reads every 5 minutes (the same refresh as model keys), so for
      up to 5 minutes after a rotation calls may still carry the previous
      version.
    - **Fails closed:** if the secret cannot be read (never read, or last
      read more than 15 minutes ago, the model-key rule), the model call is
      refused (`model_key_unavailable`). There is no call without metadata
      and no fallback tag (MET-6).
  - **LiteLLM is inside the trust boundary.** Its database (SpendLogs, which
    stores this metadata) is the operator's, and no LiteLLM
    `success_callback` or `failure_callback` may send metadata outside it; a
    deployment must configure none that leave the boundary.
  Nothing an app signs or sends changes.
  `typs` is gone: every app accepts exactly the neutral names (§4), and which
  objects an app may sign follows from its capabilities (for example
  `app-connect+jwt` only with `connections`, `app-job+jwt` only with `jobs`).
  Kin is one issuer with every capability on; another app, or the development
  issuer, uses the same model with its own entry.

  | Capability | When declared (the app provides it) | Built-in default |
  |---|---|---|
  | `context` | runtime calls the app's `GetRunContext` (history, focus, pinned, `allowed_tools`) and `GetThreadSettings` (the §2.8 fetch when a message token names a newer `settings_version`) | the app sends the full history in `SendMessage.messages` (§2.4), bound by the message token's `messages` digest and counted at the thread's ceiling label; `allowed_tools` = the issuer's `default_tools` (empty by default), ∩ the skill's tools once a skill is active (§12.4); no settings fetch: the app must push `UpdateThreadSettings` before sending a message with a newer `settings_version`, otherwise the message is refused |
  | `skills` | the app's `SkillDelivery` (suggested, status, search, bundle GET) | the runtime's per-app skill directory (`skills_dir`), hash-pinned with skill hash v1 |
  | `memory` | `MemoryTools` and `DataTools` call the app | no memory or data tools are offered |
  | `landing` | `LandRun` and `GetTranscriptGrant` (the transcript upload is part of landing) | results stay in run events (`WatchRun`) and output grants; no transcript upload |
  | `signals` | the runtime pushes `ReportRunSignal` from its outbox | none pushed; the app learns state through `GetRunStatus` and `WatchRun` |
  | `connections` | per-person credentials, the broker, connection descriptors, context tokens, and `ReportSecretOutdated` | no outside tool credentials; outside tools need none or are not offered |
  | `files` | the run reads app files mid-run (`GetFileLink`, C1) and asks the app for upload grants (`GetOutputGrant`, C2) | files only through input links in the message (`input_files`), and outputs leave **only through the output grant in `SendMessage`** (`output_grant`, §2.4, bound by the token's `outputs` claim); nothing is fetched or granted mid-run |
  | `restore` | the restore sweep reads the app's `ListCommandsSince` | the runtime replays the app's applied commands from its own command journal, kept outside the restorable stores, under the four rules of §12.9 |
  | `jobs` | `RunJob` / `ReportJobResult` | no jobs |
  | `tools` (change TG-1) | `tools: {endpoint, audience, policy?, limits?}`; the runtime offers the app's MCP tools (through toolgw) to that app's runs, as `app/<tool>` (§12f) | no app-hosted tools |
- **Caller authentication, as defence in depth:** `CreateThread`,
  `UpdateThreadSettings`, `SendMessage` (§2.4), `Approve` with an app command
  and `ApplyAppControl` also require the app's service credential (mTLS with
  the app's client certificate, pinned in its issuer entry). The signature
  stays the authority.
- **An app's read calls on runs** (§17) use that same service credential
  (mTLS with the app's client certificate, pinned in its issuer entry):
  - `GetRunStatus` (`laenenai.agentruntime.v1.RunService.GetRunStatus`,
    messages `GetRunStatusRequest` and `GetRunStatusResponse`) is
    authenticated by the credential alone (it returns no content); the run
    must be owned by that issuer.
  - `WatchRun` (for **every** app, from runtime phase R3) **also** requires an
    app-signed **watch token**: `typ: app-watch+jwt`,
    `alg` ES256, `aud` = the deployment id, claims `tenant`, `run` (the run
    id), `jti`, `iat` and `exp`, with `exp − iat` ≤ 60 s. It is checked when
    the stream is **opened** (§2.7 rules, `jti` used once in the shared replay
    store); a stream opened in time may stay open after `exp`. The run must
    belong to that tenant (by tenant key, issuer included), otherwise
    `not_found`, identical to an absent run. mTLS without a watch token is
    refused (`unauthenticated`). There is no run-token path for `WatchRun`.
  - **(R3)** The watch token arrives with runtime phase R3 (R3 Task 11b).
    Before it, an app thread **cannot be watched**: `WatchRun` has no app
    path, and an app learns a run's state from `GetRunStatus` (R3 Task 11a),
    from `LandRun` with `landing`, or from signals with `signals`.

### 2.3 Thread settings document

- **Shape:** a compact JWS, header `typ: "app-thread-settings+jwt"`,
  `alg: "ES256"`, with a `kid` from the app's JWKS
  (`{KIN_ISSUER}/.well-known/jwks.json`). The payload is a JSON object with the
  fields of `app.threads.v1.ThreadSettings`, by proto name, integers as JSON
  numbers:

  | Member | Meaning |
  |---|---|
  | `iss` | the app's issuer id |
  | `aud` | the deployment id of the runtime that holds the thread (§2.2) |
  | `iat` | when Kin signed this version |
  | `thread` | Kin's opaque thread id; the runtime creates the thread under it |
  | `tenant`, `owner` | opaque ids; `owner` is the person who created the thread |
  | `space` | **optional** opaque id (erratum E-4): absent or empty for a direct conversation between named people, and for a private assistant thread under one; a space conversation, and a private assistant thread under a message in a shared conversation, carry their space. A non-empty value must be a well-formed id. An update may set, change or clear `space` (Kin moves a private assistant thread with its source conversation, for example); stop matching always uses the thread's **current** settings, so after a move the new space's stops apply from the next step and the old space's no longer do. Space-scoped stops (§10) never match a thread without a space; call tokens (§2.5) copy `space` as given, empty included |
  | `settings_version` | 1, then strictly increasing; ≤ 2^53 − 1 |
  | `ceiling` | `{level, compartments}`: the highest label any run in the thread may reach (§3.1) |
  | `limits` | per run, all required: `model_calls` (1 to 1,000), `seconds` (1 to 7,200, approval waits excluded), `max_approvals_per_run` (0 to 100, e.g. 10), `max_run_seconds` (60 to 604,800, ≥ `seconds`; the run's maximum age from the message token's `iat`, approval waits included). No cost limit until the runtime meters cost; a document carrying one is refused |
  | `approval_wait_seconds` | 0 to 86,400 per approval; 0 refuses approvals at once |
  | `approval_hold_seconds` | 0 to 604,800 (7 days): how long the runtime keeps a run that ended awaiting approval (§9a); at least as long as Kin holds the approval card; 0 means no hold. Required |
  | `ctx` | optional: per-thread context for tools, a JSON object of ≤ 16 opaque ids (§12e); applies from the next run |
  | `model_policy` | `allowed_classes` (`MODEL_CLASS_LOCAL`, `MODEL_CLASS_PUBLIC`; at least one; `UNSPECIFIED` refused) and optional `allowed_models` (aliases; empty means every alias of those classes) |

  The bounds are initial values. Kin should set `max_run_seconds` to at least
  `900 + seconds + max_approvals_per_run × approval_wait_seconds`. The
  document is at most 8 KiB.
- **`CreateThread`** (runtime API, `laenenai.agentruntime.threads.v1`):
  Kin sends the document; the runtime verifies it, creates the thread and
  stores the settings with it. Kin keeps the master copy.
- **The runtime verifies:**
  - `alg` is `ES256`; every other `alg`, `none` included, is refused;
    `jku`, `x5u`, `x5c` and `jwk` headers are ignored (RFC 8725 §3.1);
  - the signature, against the JWKS pinned for `iss` (§2.2);
  - `typ`; `aud` is its own deployment id; `iat` is not more than 60 s in the
    future;
  - every member is valid against the proto's rules, `max_run_seconds` ≥
    `limits.seconds`, and no unknown member is present. Unknown members are
    refused, not ignored: a setting the runtime does not understand may be a
    restriction it would fail to enforce;
  - on update, `thread`, `tenant` and `owner` equal the stored ones (`space` may change: erratum E-4).

### 2.4 Message token

The app signs it; the runtime verifies it at the app's start-run call,
`laenenai.agentruntime.threads.v1.ThreadService/SendMessage` (request:
`thread_id`, `messages`, `input_files`, `continuation`, `output_grant`; no dev
files, no model: the model comes from the signed thread settings). The legacy
`laenenai.agentruntime.v1.ThreadService/SendMessage` is not an app path and is
refused for apps from R3 Task 12. Claims (`MessageTokenClaims`):

| Claim | Meaning |
|---|---|
| header `typ` | `app-message+jwt` |
| `iss` | the app's issuer id |
| `aud` | the deployment id of the runtime that holds the thread |
| `sub` | opaque id of the person sending the message |
| `tenant` | the app's opaque organisation id |
| `thread` | the thread id |
| `settings_version` | the thread's settings version when the app issued the token |
| `inputs` | `sha256:<hex>` of the canonical input manifest (§11.1); present exactly when the message carries input or dev files |
| `messages` | **required for every app**: `"sha256:" + hex(sha256(JCS({"v":1,"messages":[…]})))` over exactly the messages in the request: the one new message for an app with `context`, the full history for an app without it, the empty list for a continuation (vectors: `conformance/messages-vectors.json`). The former `history` claim is gone: a token carrying it is refused as an unknown member |
| `outputs` | `"sha256:" + hex(sha256(JCS(…)))` of the request's `output_grant` (form below); **present exactly when the request carries an output grant** |
| `jti` | one-time; it becomes the run's `mjti` |
| `iat`, `exp` | `exp − iat` ≤ 15 minutes |
| `agent` | optional: Kin's id of the agent that answers (`^[a-z]{2,4}_` + 26 Crockford base32 characters) |
| `grant` | optional, only with `agent`: Kin's id of the standing grant the agent acts under; `sub` is then the person who granted it |
| `ctx` | optional: per-run context for tools, a JSON object of ≤ 16 opaque ids derived from the run's focus refs; overrides the thread's `ctx` key by key (§12e) |

**The runtime checks, in full:**

- header: `alg` is `ES256`, the §2.3 header rules, and `typ` is
  `app-message+jwt`, so a settings document, command or call token is refused;
- the signature, against the JWKS pinned for `iss`;
- `aud` is its own deployment id;
- the lifetime from `iat` (§2.7);
- `jti` is unused across **every node of the deployment** (a shared replay
  store keeps it until `exp` plus the leeway), then records it;
- `thread` equals the request's `thread_id`, the thread exists here, and its
  stored `tenant` equals `tenant`;
- `sub` is present and `settings_version` ≥ 1 (§2.8 for a newer version);
- `grant` is absent unless `agent` is present;
- `inputs` matches the message's input manifest (§11.1);
- `outputs` is present exactly when the request carries `output_grant`, and
  equals its digest: a grant without the claim, a claim without a grant, and
  a mismatch are each refused (`unauthenticated`, HIS-10). The `grant` claim
  is unrelated: it is the agent's standing grant id (§12.8), never an output
  grant;
- `messages` is present and equals the digest of the request's messages, for
  every app; the 2 KiB token cap still holds (one digest). A `history` member
  is refused as unknown.

**No names, emails, titles, roles, skills, labels or limits** go in the token.

**The `messages` digest, exactly.** `messages` = `"sha256:"` + lowercase hex
of SHA-256 over this contract's JCS profile (§9.1) of
`{"v":1,"messages":[…]}`. Each element is one request `Message`
(`laenenai.agentruntime.v1.Message`) written as a JSON object with **every
field present, snake_case names (the proto field names) and default values
written out**:

```
{"id": string, "role": string, "content": string,
 "tool_calls": [{"id": string, "name": string, "arguments_json": string}],
 "tool_call_id": string, "label": string}
```

- An unset string is `""`; no tool calls is `[]`; no other member appears.
- `arguments_json` stays a string (it is not parsed); strings are UTF-8.
- `label` is written as sent (an empty label is `""`).
- Messages keep request order; a continuation hashes `{"messages":[],"v":1}`.
- **Not protojson.** Generic protojson output (camelCase names such as
  `toolCalls`, default values omitted) gives a different digest and is
  refused. Build the object with these names and all six members.
- Vectors: `conformance/messages-vectors.json` (six, including
  `single-new-message` and `empty-continuation`); `reference/check_messages.py`
  reproduces them with `reference/jcs.py`.

**The `outputs` digest, exactly.** `outputs` = `"sha256:"` + lowercase hex
of SHA-256 over the JCS profile (§9.1) of

```
{"v": 1, "url": string,
 "fields": [{"name": string, "value": string}, …],
 "max_bytes": integer, "expires_unix": integer, "recipient": string}
```

with every member present, `fields` in request order, `expires_unix` the
grant's `expires` in whole Unix seconds (a grant whose `expires` has non-zero
nanos is refused), and an empty `recipient` written as `""`. Vector:
`output_grant_vectors` in `conformance/messages-vectors.json`, reproduced by
`reference/check_messages.py`. The digest names the grant without carrying
it; the grant itself never enters the token.

**The output grant: what the runtime accepts and where it posts.**

- Only for an app **without** `files`. An app with `files` gets upload
  grants from `GetOutputGrant` (§12a); an `output_grant` in its `SendMessage`
  is refused (`invalid_argument`), never ignored (HIS-10).
- **https only**, no userinfo (plain `http` only on a development
  deployment with `OUTPUT_ALLOW_PRIVATE=true`, refused otherwise, as for
  input links); `max_bytes` > 0 and ≤ 5 GiB (5,368,709,120:
  the S3 POST object maximum and the `UploadGrant` bound of §12a; below
  2^53 − 1, so the digest never sees an out-of-range number); `expires` in
  whole seconds and in the future; a `key` field containing `${filename}`;
  `recipient` an age X25519 key (empty only for a tenant that opted out of
  output encryption).
- **Destination policy (SSRF), the same as input links (§11.1, "Input
  links"):**
  - the URL's host must be on the runtime's `OUTPUT_URL_HOSTS` allowlist
    (exact host, optionally with port; empty refuses every grant), as input
    links must be on `INPUT_URL_HOSTS`;
  - every address the host resolves to is checked **after** DNS resolution
    and the connection goes to the checked address (no second lookup):
    loopback, link-local (including `169.254.169.254` and `fe80::/10`),
    unspecified, `0.0.0.0/8` and multicast addresses, and their IPv4-mapped
    forms, are refused;
  - private RFC 1918 and ULA addresses are **allowed only because the host
    is allowlisted** (on-premises object storage), exactly as for inputs;
  - **no redirects**: a 3xx answer is a failed upload, never followed.
  Conformance OGR-1.

**Request shape, for every app** (with or without `context`):

- a request with **no messages and no `continuation`** is refused
  (`invalid_argument`);
- a request with a `continuation` that also carries **any message or any
  `input_files`** is refused (`invalid_argument`);
- a `continuation` **may** carry an `output_grant` (with its `outputs`
  claim): the resumed run may export, and a grant sent with the first message
  (≤ 1 hour) has often expired by then. It applies to the continued run.
The token does not bind whether a request is a continuation, so these two
rules are the only guard against turning one into the other (conformance
HIS-9).

### 2.5 Runtime call token

The runtime signs it; the app verifies it on every call it receives (§3,
§12, §12a, §17). Claims (`CallTokenClaims`):

| Claim | Meaning |
|---|---|
| header `typ` | `runtime-call+jwt` |
| `iss` | the runtime's deployment id |
| `app` | **required:** the issuer's app key `ap_…` (§12d.2), derived from the entry's `iss`. **This is the single definition of `app` for every runtime-minted token** (§2.7 says which carry it). The app checks it equals its own key, computed once from its own `iss` with the public recipe of §12d.2; a missing `app`, another app's key, or an `iss` URL in its place is refused (APP-1..3; change A-1) |
| `aud` | the `audience` of the capability the call belongs to, from the app's issuer entry (§2.2, §2.6, §16): per-app configuration, not a fixed value (Kin's are `kin-skills`, `kin-agents`, `kin-memory` and `kin-files`) |
| `sub`, `tenant`, `thread` | copied from the run's message token |
| `space` | copied from the thread settings |
| `mjti` | the `jti` of the message token that started the run |
| `act` | `{"kind", "name", "hash"}`: the acting party (§2.6) |
| `scope` | matching the endpoint: `skills.fetch`, `skills.status`, `skills.search`, `threads.settings` (§3); `run.context`, `run.land`, `run.transcript_grant` (§12); `run.signal` (§17); `memory.search`, `memory.write`, `memory.forget`, `data.document_search`, `data.document_read`, `data.space_search` (§12.4); `files.read`, `files.write` (§12a). The run-less tokens use `jobs.report` (§12b), `connect.report` (§12d.4), `commands.sync` and `connections.report` (§12d.6) |
| `agent`, `grant` | copied unchanged from the run's message token; absent when it has none |
| `sig`, `sseq` | **`run.signal` only, and required there** (change P-1): the `signal_id` and the `seq` of the one `ReportRunSignal` request the token is minted for (§17); `sseq` is an integer from 1 to 2^53 − 1. Absent on every other scope; a token of another scope that carries either is refused |
| `jti` | unique per token, for audit correlation; not checked for replay |
| `iat`, `exp` | `exp − iat` ≤ 60 seconds |

- Signed `EdDSA` only, from the runtime's JWKS. Kin pins the JWKS URL per
  deployment id from its own configuration, never from the token.
- **Kin's checks** are in §2.9 and §2.10.
- **Replay window.** A call token can be replayed while Kin accepts it. With
  the rules of §2.7 (`iat` ≤ now + 60 s, `exp − iat` ≤ 60 s, `exp` ≤ now +
  120 s, accepted until `exp` + 60 s), one token is accepted for at most
  **180 s** of Kin's clock, and for **120 s** from minting when the runtime's
  clock is correct. That is accepted: the calls are read-only and bound to one
  run, scope and actor.
- **The same call token shape** serves skills and tools that work with Kin
  data; only `aud`, `scope` and `act` differ.
- **The job call token** (`typ: runtime-job-call+jwt`, `JobCallTokenClaims`)
  is the one exception: a job (§12b) has no person, thread or run, so it
  carries `iss`, `app` (as above), `aud` (the `jobs` capability's audience; Kin's: `kin-files`), `tenant`, `job`, `act` (`runtime`),
  `scope` (`jobs.report`), `jti`, `iat` and `exp` (≤ 60 s), and nothing else.
- **Verifiers before signers:** Kin's verifiers accept `agent` and `grant`
  before the runtime copies them, and the runtime's verifier accepts them
  before Kin signs them.

### 2.6 What `act` may claim

The table is keyed **by scope**, not by audience: audiences are values each
app chooses for its capabilities (Kin's are `kin-skills`, `kin-agents`,
`kin-memory` and `kin-files`). One audience may not be shared between a
capability whose scopes accept `act = runtime` (`context`, `landing`,
`signals`, `skills`) and one whose scopes accept `skill` or `tool` (`memory`,
`connections`); the runtime refuses such an issuer entry at load. Conformance AUD-5.

- **The `tools` audience (change TG-1).** Its audience must be **unique across all capabilities** of every issuer entry (§2.6, AUD-5). Two explicit, narrowed exceptions:
  - **to AUD-5's one-act-kind-per-audience rule:** the `tools` audience is the one audience that takes both `act` kinds, and only with the matching `typ`: `act.kind` `tool` only in a `runtime-tool+jwt` (`tools/call`), `act {runtime, toolgw}` only in a `runtime-tool-list+jwt` (`tools/list`);
  - **to the rule that `act = runtime` tokens stay inside the runtime:** the list token (§12f.2) is the one `runtime`-act token sent to an app.

| Scope | Accepted `act.kind` | Notes |
|---|---|---|
| `skills.fetch`, `skills.status`, `skills.search`, `threads.settings` (§3) | `runtime` only | `name` is `agent-runtime`, `hash` empty |
| `run.context`, `run.land`, `run.transcript_grant` (§12), `run.signal` (§17) | `runtime` only | the run's own calls, made before or after any skill or tool |
| `memory.*`, `data.*` (§12.4) | `skill` or `tool`, never `runtime` | see below |
| `files.read`, `files.write` (§12a, §12b) | `skill` or `tool` | |
| `jobs.report` (job call token), `connect.report` (connect call token), `commands.sync` and `connections.report` (sync call token) (§12d) | `runtime` only | run-less runtime reports bound to an app-issued object (§12d.4) |
| a bare tool name (`runtime-tool+jwt`, `tools/call`, §12f.1) | `tool` only | `name` is the qualified name |
| `tools/list` (`runtime-tool-list+jwt`, §12f.2) | `runtime` only, `name` `toolgw` | the one `runtime`-act token sent to an app |

- **`act.kind = skill`** carries `name` and `hash`. Kin accepts it only if
  Kin itself answered `STATE_ACTIVE` for that exact ref to a `GetStatus` in
  the same run (same `iss`, `thread` and `mjti`; Kin records it, §2.9), and the
  skill is still visible to the person and not stopped.
- **`act.kind = tool`** carries `name` and no hash: tools have no version.
  Tool names come from Kin's closed tool registry, and a tool's approval for
  Kin data lives there, per space.
- **Names in `act`** are qualified names (§12c), for skills and tools alike.
- **`act = runtime` tokens stay inside the runtime.** They never enter a skill
  or tool sandbox. Each sandboxed actor receives only tokens minted with its
  own `act`. **Exception (change TG-1):** the list token (§12f.2) is the one
  `runtime`-act token sent to an app.

### 2.7 Rules for all signed objects

- **Clock skew:** a leeway of **±60 s** applies to every `iat`, `nbf` and
  `exp` check.
- **Lifetimes are checked from `iat`:** the verifier refuses an object whose
  `iat` is more than the leeway in the future, whose `exp − iat` exceeds its
  maximum, or whose `exp` is more than the maximum plus the leeway after now.
  A bug that mints long-lived tokens then fails at once.
- **Maximum lifetimes:** message token 900 s, call token 60 s, watch token
  60 s (to open a `WatchRun` stream, §2.2), approval and control commands
  300 s; the settings document has no `exp`.
- **Times.** In every signed object, the time claims (`iat`, `exp`, and the
  control command's `decided`) are JWT NumericDate values: integer seconds
  since the Unix epoch, as JSON numbers. The typed views carry them as
  `int64`. Fields of RPC messages whose names end in `_at` (for example
  `expires_at`, `written_at`) are `google.protobuf.Timestamp`, RFC 3339 in
  JSON; no signed object has an `_at` member.
- **`typ` is checked everywhere**, so no object can stand in for another.
  The object types:

  | `typ` | Signed by | Object |
  |---|---|---|
  | `app-thread-settings+jwt`, `app-message+jwt`, `app-approval+jwt`, `app-control+jwt`, `app-watch+jwt`, `app-connect+jwt`, `app-connect-confirm+jwt`, `app-connection+jwt`, `app-job+jwt` | the app (ES256) | §2.3, §2.4, §9, §10, §2.2, §12d, §12b |
  | `runtime-call+jwt` | the runtime (EdDSA) | §2.5; **carries `app`** (§2.5) |
  | `runtime-job-call+jwt` | the runtime (EdDSA) | §2.5, §12b; **carries `app`** |
  | `runtime-connect-call+jwt` | the runtime (EdDSA) | §12d.4; **carries `app`** |
  | `runtime-sync-call+jwt` | the runtime (EdDSA) | §12d.6; **carries `app`** (it names no tenant, but is still meant for one app) |
  | `runtime-tool-context+jwt` | the runtime (EdDSA) | §12e; **does not carry `app`**: it goes to a connected tool (`aud` = the connection, `mcp/con_<id>`), possibly an outside service, which needs no app identity and should not learn one; the connection already belongs to one app |
  | `runtime-tool+jwt` (change TG-2) | the runtime (EdDSA) | the tool call token, §12f.1; **carries `app`** |
  | `runtime-tool-list+jwt` (change TG-2) | the runtime (EdDSA) | the list token, §12f.2; **carries `app`** |

  The app-signed `typ`s above carry no `app` claim (their `iss` is the app). The watch token (`app-watch+jwt`) is app-signed; the runtime mints no watch-related token.

  Both tool `typ`s are refused at every §2.5 endpoint, and a `runtime-call+jwt` is refused at an app's `tools` endpoint (§12f.3).
- **Unknown `kid`:** the verifier refetches the issuer's JWKS once, at most
  once per 60 s per issuer, then refuses.

### 2.8 Settings changes

- **Kin pushes `UpdateThreadSettings`** with the next signed version, through
  an **outbox**: it retries until the runtime acknowledges. The runtime
  refuses a version at or below its stored one (an identical repeat is a
  no-op).
- **Tightening applies from the next step**, even in a running run;
  **loosening applies from the next run.** Each member is judged on its own:
  - `ceiling`: tighter when the new ceiling is covered by the old one;
  - each `limits` member, `approval_wait_seconds` and
    `approval_hold_seconds`: tighter when smaller;
  - `model_policy`: tighter when it allows a subset.

  So a running run uses, member by member, the stricter of the settings it
  started with and the newest. When a tightened setting is already exceeded
  (the run's label is above the new ceiling, or it has used more model calls,
  approvals or time), the runtime stops the run before its next step.
- **A message token with a newer `settings_version`** than the runtime's copy
  makes the runtime call Kin's `GetThreadSettings` (scope `threads.settings`)
  before the run starts. If Kin's answer is still older than the token's
  version, or Kin is unreachable, the runtime refuses the message. An older
  `settings_version` is fine; the runtime uses its newest verified copy.

### 2.9 Run binding (`mjti`) and run life

- **Kin records every message token it signs:** `jti`, `thread`, `sub`,
  `iat` and `settings_version`. The record lives until the run's maximum life
  ends.
- **A run's maximum life** is `iat + limits.max_run_seconds` of that message
  token, where Kin takes the **smaller** of `max_run_seconds` in the settings
  version recorded at issue and in the current settings. The runtime uses the
  stricter of the two as well (§2.8), so a loosening mid-run never lets Kin
  accept call tokens for longer than the run may live. The runtime stops a run
  at that age; Kin's checks add the 60 s leeway.
- **Kin refuses (401) a call token** whose `mjti`:
  - is unknown;
  - belongs to another `thread` or another `sub`;
  - is past its run's maximum life plus 60 s.
- **Landing and signal window.** The scopes `run.land`,
  `run.transcript_grant` and `run.signal` (§17), and only those, are accepted
  until `max(the run's maximum life, held_until) + 24 hours`, where
  `held_until` applies to a run landed awaiting approval (§9a), so a landing
  or a signal delayed by an outage, or emitted while a run is held, is not
  lost (§12.5, §17). A cancelled run still answers 401 for `run.land` and
  `run.transcript_grant`, but `run.signal` stays accepted for its last
  signals; a shredded run answers 401 for all three.
- **Per run, Kin also records** each ref it answered `STATE_ACTIVE` to a
  `GetStatus` under that `mjti`; that record backs `act.kind = skill` (§2.6).
- **Per-run limits:** the record gives the per-run rate limits in §3.5.

### 2.10 Kin decides every call live

- **What is allowed** = the person's rights ∩ what agents may do in that space
  ∩ what the acting skill or tool is approved for.
- **Kin checks on every call:**
  - the signature, `typ`, `aud`, the times (§2.7), and that `scope` matches
    the endpoint;
  - that `act.kind` is allowed for the audience, and the `act` rules (§2.6);
  - that `thread` is a thread Kin created with this `tenant` and `space`, at
    the deployment named by `iss`, and that it has not ended;
  - the run binding (§2.9);
  - the live decision above, for `sub` in `space` through `act`.
- **Kin decides visibility before any registry lookup**, so neither the
  timing nor the error of an answer depends on whether a skill the person may
  not see exists.
- **Revocation is immediate:** removing the person from the space, suspending
  the tenant, ending the thread or withdrawing an approval changes Kin's next
  answer. An ended thread answers `GetThreadSettings` with `not_found` and
  every call token for it with 401.
- **Audit:** "agent acting for `<sub>` through `<act>`", with `iss`, `thread`,
  `mjti`, the call token's `jti`, `scope`, the ref and the outcome; never
  payloads or query text.

### 2.11 Deployment model catalog (`ListModels`)

- **`ListModels`** (runtime API, `laenenai.agentruntime.threads.v1.ThreadService`)
  returns the deployment's model catalog: `models` (at most 64), each with
  `name`, `class` (`MODEL_CLASS_LOCAL` or `MODEL_CLASS_PUBLIC`), `context_window`
  and `available`, plus `default_model` and `catalog_stale`. `MODELS` is capped
  at 64 models, and every model in `MODELS` must have a class in `MODEL_CLASSES`;
  both the runtime and apigw refuse start-up otherwise, so every returned model
  is classified and `MODEL_CLASS_UNSPECIFIED` never appears in a response. The
  runtime writes the catalog from LiteLLM's `GET /model/info` into the
  `model_catalog` NATS KV bucket under `current` on start and every 60 s,
  covering every model in the deployment's allowlist in configuration order. A
  LiteLLM error leaves the last document in place, so staleness covers the
  outage.
- **Authentication:** the issuer's pinned client certificate (`appClientCertOK`),
  identified by the verified peer certificate against the registry's pins; no
  signed object is carried or required. A normalized `client_cert_sha256` pin
  must be unique across issuers; duplicate pins are refused on registry load,
  apply and KV lookup. On a loopback peer a call without a client certificate is
  allowed only when the registry is not production and has at least one issuer
  without a pin (the development case); production never allows the no-cert
  path, and a non-loopback peer without a certificate is always refused. The
  call is deployment info with no tenant data, so the issuer's capabilities and
  a thread's `model_policy` do not filter it.
- **Staleness:** staleness is judged from the KV entry's server timestamp
  (`entry.Created()`), not the document's `updated_at`: an entry older than 5
  minutes is stale. An `updated_at` more than 30 seconds in the future also
  counts as stale, bounding writer clock skew. A missing, invalid or stale
  catalog falls back to the last catalog document the gateway read — its names,
  classes and `default_model` — with every model marked `available: false` and
  `catalog_stale: true`. Only when apigw has never read a catalog document does
  it fall back to its own `MODELS` and `MODEL_CLASSES` configuration, also with
  every model unavailable and stale. When KV itself cannot be read the call
  answers `unavailable`.
- **Legacy:** `laenenai.agentruntime.v1.ThreadService/ListModels` stays until R3
  Task 12, with its run-token authentication and flat name list.

## 3. Endpoints and security

### 3.1 Sensitivity levels

- **One ordered list:** `public < internal < confidential < restricted`
  (the agent-runtime design spec's label model, §11). Any other level is
  refused wherever it appears.
- **A label** is `(level, {compartments})`; compartments are tenant-defined
  names (lowercase, digits and single hyphens, ≤ 64 chars, ≤ 32 per label).
- **Covers:** label A covers label B when `A.level ≥ B.level` **and**
  `A.compartments ⊇ B.compartments`.
  - A skill is usable only while its `max_classification` covers the run's label.
  - A run's label must stay covered by the thread's `ceiling`.
- **Raise (join):** raising a label by another gives their least upper bound:
  the higher level and the **union** of compartments.
- **An empty `tools` list means no tools**, never all tools.

### 3.2 Bundle download

`GET {KIN_SKILLS_ENDPOINT}/skills/v1/bundles/{name}/{hash}` with
`Authorization: Bearer <runtime call token, scope skills.fetch>`.

- `{name}` is the qualified name (§12c) as **one path segment**, with each
  `/` written as `%2F` (for example `org%2Finvoice-reader`). Kin routes on the
  raw path and percent-decodes the segment once after matching; a literal `/`
  in the name, or a double-encoded `%252F`, does not match and answers 400.
- `{hash}` appears literally as `sha256:<64 hex>`. `%3A` for the colon is also
  accepted, because the segment is percent-decoded before matching.
- This is the one GET Kin's service-caller listener accepts; it carries no
  user content.

| Answer | Meaning |
|---|---|
| **200** | `application/gzip` (tar.gz ≤ 20 MiB), streamed, with `ETag: "<skill hash>"` (the skill hash v1, not a digest of the gzip bytes) and `Cache-Control: private, immutable` |
| **400 `invalid_argument`** | malformed name or hash; it does not depend on whether a skill exists |
| **401 `unauthenticated`** | bad or expired token, wrong scope or `act`, a failed run binding, or an unknown or ended thread |
| **403 `skill_stopped`** | only for a skill the person may see in this space that Kin has since stopped |
| **404 `not_found`** | **identical** for absent, not visible to the person in this space, or another tenant's skill |
| **429 `rate_limited`** | with `Retry-After` in seconds |

- **Error body:** `application/json`, `{"code":"<code>"}` with the code from
  the table, nothing else.
- **Every non-200 answer** carries `Cache-Control: no-store`.
- **The runtime caps the body at 20 MiB** whatever `Content-Length` says,
  unpacks it, recomputes the hash (§4) and refuses any mismatch.

### 3.3 Connect API

- **`app.skills.v1.SkillDelivery`**, in [`skills.proto`](app/skills/v1/skills.proto):
  - `GetSuggestedSkills` (scope `skills.status`): ≤ 16 suggested skills
    usable under the run state, and `total_available`.
  - `GetStatus` (scope `skills.status`): 1 to 64 refs; duplicates answered
    once; refs the person may not see are omitted; entries in no particular
    order, matched by ref.
  - `SearchSkills` (scope `skills.search`): §5.
  - All three take a `RunState {label, model}`. Kin filters on it, and refuses
    a label the thread's ceiling does not cover (`label_above_ceiling`).
  - All three are `NO_SIDE_EFFECTS`. Connect would allow GET for them; Kin's
    listener refuses it (§3.4), so the query never travels in a URL.
- **`app.threads.v1.ThreadSettingsDelivery.GetThreadSettings`**
  (scope `threads.settings`): the thread's current signed document.
- **Errors** are declared as `SkillDeliveryError` and `ThreadSettingsError`,
  each value marked with `(kin.error)`. A refusal travels as the value's
  Connect code, with a `app.v1.DomainError` detail whose `code` is the
  lowercase suffix; `invalid_argument` carries `app.v1.ValidationError`
  instead, which never echoes the value.

  | Code | Connect code | HTTP (bundle GET) | Returned by |
  |---|---|---|---|
  | `unauthenticated` | `unauthenticated` | 401 | every RPC and the GET |
  | `invalid_argument` | `invalid_argument` | 400 | every RPC and the GET |
  | `rate_limited` | `resource_exhausted` | 429 + `Retry-After` | every RPC and the GET |
  | `label_above_ceiling` | `failed_precondition` | n/a | the three `SkillDelivery` RPCs |
  | `not_found` | `not_found` | 404 | the GET; `GetThreadSettings` (ended thread) |
  | `skill_stopped` | `permission_denied` | 403 | the GET |

- The RPCs declare their errors but no `(kin.method).access` yet: the
  `service_caller` access mode is a Kin obligation (§13).

### 3.4 Transport

- TLS 1.3 only.
- A Kin listener of its own for service callers: never mounted on the browser
  edge, no cookies, and **POST only** for every Connect method, a property
  Kin's tests assert. So no request (and no query text) ever appears in a URL.
  The bundle download (§3.2) is the only GET.
- Every answer carries an `x-request-id` header.

### 3.5 Rate limits (initial values)

Kin limits per **run** (`mjti`), per **thread** (`iss` + `thread`), per
**tenant** and per **runtime deployment** (`iss`), each over a sliding 60 s
window. The tenant limit keeps one noisy tenant from using a shared runtime's
whole budget.

| Scope | Per run | Per thread | Per tenant | Per runtime |
|---|---|---|---|---|
| `skills.status` | 30/min | 60/min | 1,500/min | 6,000/min |
| `skills.search` | 15/min | 30/min (each search costs a gateway call) | 300/min | 1,200/min |
| `skills.fetch` | 60/min | 120/min | 1,500/min | 6,000/min |
| `threads.settings` | n/a | 30/min | 150/min | 600/min |
| `run.context` | 6/min | 30/min | 1,500/min | 6,000/min |
| `run.land`, `run.transcript_grant` | 12/min | 30/min | 1,500/min | 6,000/min |
| `memory.search`, `data.*` | 30/min | 60/min | 1,500/min | 6,000/min |
| `memory.write`, `memory.forget` | 10/min | 20/min | 300/min | 1,200/min |
| `files.read` | 120/min | 240/min | 3,000/min | 12,000/min |
| `files.write` | 30/min | 60/min | 600/min | 2,400/min |
| `jobs.report` | n/a (per job: 10/min) | n/a | 3,000/min | 12,000/min |
| `connect.report` | n/a (per intent: 10/min) | n/a | 600/min | 2,400/min |
| `commands.sync` | n/a | n/a | n/a | 60/min |
| `connections.report` | n/a | n/a | n/a | 60/min |

An excess answers `resource_exhausted` / 429 with `Retry-After`.

## 4. Skill hash v1

The runtime and Kin must produce identical results. The reference
implementation is [`reference/skillhash.py`](reference/skillhash.py), standard
library only; **it is the specification** where this text is ambiguous. Every
rule below has a fixture.

### 4.1 Pinned values

| Value | |
|---|---|
| Unicode version | **16.0.0**, for NFC, general categories and case folding |
| Case folding | **simple** case folding: `CaseFolding.txt` statuses **C + S** ([vendored](reference/ucd/), provenance in [`VENDORED.md`](VENDORED.md)) |
| Compressed size | ≤ 20 MiB (20,971,520 bytes), counted on the bytes read |
| Decompressed tar stream | ≤ 108 MiB (113,246,208 bytes), padding included |
| File data | ≤ 100 MiB in total |
| Entries | ≤ 2,000, files and directories together; the `.` root entry is not counted and may appear once |
| One extended header | ≤ 64 KiB (65,536 bytes) per PAX `x`, PAX `g` or GNU `L` record |
| Path | ≤ 255 UTF-8 bytes, ≤ 16 segments |

- **Simple, not full, folding.** Kin proposed full folding (C + F). Simple
  folding maps one code point to one code point, so the key is a plain table
  lookup in Go and Rust. Under it `straße.md` and `strasse.md` are distinct,
  and so are U+1F80 and U+1F00 U+03B9; fixture 06 pins that.
- **Which tables must be exactly 16.0.0.** The Cn, Cc and Cf checks use a
  pinned **16.0.0** general-category table, and folding uses the vendored
  `CaseFolding-16.0.0.txt`. An implementation refuses unassigned (Cn) code
  points **before** the NFC check, so NFC tables of **any version ≥ 16.0.0**
  give identical results on what is left (Unicode's normalization stability
  policy). NFC tables below 16.0.0 are not allowed. Kin uses
  `unicode-normalization` (UCD 18.0.0) for NFC and generates its general
  category and fold tables from UCD 16.0.0; the runtime does the same in Go.
  The reference refuses to run on a Python whose `unicodedata` is not 16.0.0
  (Python 3.14 is).
- **Unpack onto a case-sensitive filesystem.** Simple folding does not
  reproduce macOS APFS case-insensitive matching, so a bundle unpacked on a
  default macOS volume (development only) may still merge paths.

### 4.2 Reading the bundle

1. **gzip:** exactly one gzip member. A bundle over 20 MiB, a corrupt or
   truncated stream (`bad_gzip`), or any byte after the member
   (`gzip_trailing_data`) is refused. The decompressed stream stops at
   108 MiB (`stream_too_large`).
2. **tar headers:** ustar (`ustar\0` `00`, with the `prefix` field), PAX
   (ustar plus `x` records) or GNU (`ustar  \0`, no prefix field). Any other
   magic, a wrong checksum (unsigned or signed sum), a non-octal or base-256
   number, a PAX `size` outside 0..2^63−1, a directory with data, or
   truncation is `bad_header`.
3. **Member types:** typeflag `0` or `\0` is a regular file and `5` a
   directory, decided by the typeflag alone. Every other type (hard and
   symbolic links, devices, FIFOs, contiguous `7`, GNU sparse `S`, and any PAX
   `GNU.sparse.*` key) is `bad_entry_type`.
4. **Extended headers:**
   - each record is at most 64 KiB (`header_too_large`);
   - a PAX `x` record applies to the next entry; only `path` and `size` are
     used, and every other key is ignored;
   - a GNU `L` record gives the next entry's name;
   - a PAX `g` (global) record is ignored entirely;
   - two `x` or two `L` records before one entry, an entry named by both a PAX
     `path` and an `L` record, an empty `path` or `size` value, or a dangling
     extended header is `bad_header`.
5. **End:** the archive ends at the first all-zero block, or at the end of
   the stream on a block boundary. Bytes after the end marker are ignored but
   count towards the 108 MiB.
6. **Mode:** a file's mode is `755` when any of `0o111` is set, otherwise
   `644`. setuid, setgid and sticky bits are ignored (`4644` is `644`; `610`
   is `755`). Ownership, times and directory modes are ignored.

### 4.3 From names to paths (files and directories alike)

1. The name must be valid **UTF-8** (`invalid_utf8`).
2. A directory entry named `.` or `./` is the **root entry**: it is skipped and
   **not counted** towards the 2,000 entries, so a directory and its
   `tar -C dir .` archive count the same. A second root entry is
   `duplicate_entry`.
3. **Exactly one** leading `./` is removed from every name, as
   `tar -czf b.tgz -C dir .` writes it. `././x` keeps a `.` segment and is
   refused.
4. A trailing `/` is removed, **once**, from a directory entry only. A
   trailing `/` on a file is `trailing_slash`; nothing is stripped silently.
5. The result is refused when it:
   - is empty (`empty_path`);
   - starts with `/` (`absolute_path`) or contains `\` (`backslash`);
   - contains a code point of general category Cc or Cf, which covers NUL,
     CR, LF, TAB and bidi overrides (`control_or_format_char`);
   - contains a code point unassigned (Cn) in Unicode 16.0.0
     (`unassigned_code_point`), because NFC and folding are stable only for
     assigned code points;
   - has an empty, `.` or `..` segment (`bad_segment`);
   - has more than 16 segments (`too_many_segments`) or more than 255 bytes
     (`path_too_long`);
   - is not NFC (`not_nfc`).

### 4.4 Rules over the whole bundle

- **Duplicates:** the same path twice, file or directory, is `duplicate_entry`.
- **File and directory:** a path that is a file and also a directory, whether
  listed as one or implied as the parent of another path (`a` and `a/b`), is
  `file_dir_conflict`.
- **Case:** the fold key of a path is its simple case folding, code point by
  code point, over the NFC path, compared as UTF-8 bytes, with **no
  renormalisation after folding** (this is not Unicode's canonical caseless
  match, `NFD(casefold(NFD(x)))`). Two different paths with the same key are
  `case_collision`. The check covers every file, every directory entry and
  every directory prefix, so `A/x.md` and `a/y.md` collide.
- **`SKILL.md`:** a regular file named exactly `SKILL.md` must exist at the
  root (`no_skill_md`). An empty bundle is refused by this rule.
- **Bounds:** more than 2,000 entries is `too_many_entries`; more than 100 MiB
  of file data is `files_too_large`.

Each refusal has a stable reason code, listed in `REASON_CODES` in the
reference. Unpacking stops at the first refusal. The order between rules is
**not** fixed: a bundle that breaks several rules may get any of their codes,
so tests compare reason codes only on single-violation bundles (every refused
fixture is one).

### 4.5 The manifest

```
skillhash v1\n
<mode> <size> <sha256> <path>\n      one line per regular file
```

- UTF-8, no BOM, LF only; every line, the last included, ends with LF.
- `mode`: `755` or `644` (§4.2).
- `size`: ASCII decimal bytes, no sign, no leading zeros (`0` when empty).
- `sha256`: lowercase hex of the content.
- Fields are separated by exactly one space.
- Lines are sorted byte-wise over the UTF-8 path.
- Directories are not listed, so empty directories do not count.

**The hash** is `"sha256:" + lowercase hex(sha256(manifest bytes))`.

### 4.6 Unpacking and writing

- **Unpacking:** the tar must contain exactly the manifest's files, plus
  optional directory entries. The unpacker creates directories only as
  parents of manifest files, writes every file as exactly `0644` or `0755`,
  and ignores ownership and the other mode bits.
- **Follow §4.2, not the library's defaults.** Go's `gzip.Reader` reads
  several members unless `Multistream(false)` is set; Rust's flate2
  `GzDecoder` ignores trailing bytes unless they are checked; neither Go's
  `archive/tar` nor Rust's `tar` crate applies these rules. Each
  implementation checks every rule itself.
- **Authoring:** the 2,000-entry bound counts directories too, so it is
  tighter than "2,000 files": a skill with many folders reaches it sooner.
- **Writing:** any writer that emits ustar, PAX or GNU headers with only the
  allowed types works, for example Go's `archive/tar` or
  `tar -czf b.tgz -C dir .`. On macOS use
  `COPYFILE_DISABLE=1 tar --no-xattrs -czf b.tgz -C dir .`; otherwise
  AppleDouble `._*` members become manifest files and change the hash.

### 4.7 Fixtures

[`fixtures/README.md`](fixtures/README.md) lists every fixture with its
expected hash or reason code; [`fixtures/expected.json`](fixtures/expected.json)
is the same list for both test suites. Each refused fixture breaks exactly one
rule.

```
python3 -I reference/make_fixtures.py    # regenerate the archives and lists
python3 -I reference/check_fixtures.py   # run all of them; non-zero on a mismatch
```

## 5. Skill search

- **Scope, decided live:** approved, not stopped skills that the person may
  use in this space (§2.10), whose policy admits the request's `RunState`.
  - No hit, count or score reveals another skill.
  - An empty result looks the same whether nothing matched or nothing is
    allowed.
- **Matching:** semantic search, combining vector similarity with full text
  over name, description, tags and the approved SKILL.md body.
  - Embeddings are made at approval time.
  - Kin embeds the query directly through the model gateway (LiteLLM, a local
    embedding model by default) with a Kin-scoped key; it does not go through
    an agent run.
  - `score` is relative within one response.
- **Queries are untrusted user content** (`SENSITIVITY_PERSONAL`):
  - 1 to 200 **code points** (protovalidate counts code points), so at most
    800 UTF-8 bytes; no control characters (Cc); plain text, no query language;
  - sent in a POST body only, never in a URL (§3.4);
  - never logged or audited; only the hit count is.
- **No query text at the model gateway either.** This is a requirement on the
  gateway configuration for Kin's key: no LiteLLM log, spend log, cache entry
  or logging callback may contain the query. The expected means are
  `turn_off_message_logging: true` for Kin's key or a route of its own,
  `store_prompts_in_spend_logs: false`, and no response caching for that key.
  The gateway owner proves it with a test that searches a marker string and
  finds it in no log.
- **Pages:**
  - `page_size` 0 means 20; at most 50. A larger value is refused as
    `invalid_argument`, not clamped, because the bound is a validation rule.
  - `next_page_token` is opaque, holds no query text, and is bound to the call
    token's `iss`, `sub`, `thread` and `mjti`, the query and the run state. It
    expires after 15 minutes, and with the run.
- **Policy, tags and descriptions** come from the approved version's record (§1).

## 6. Runtime behaviour

- **Run start, on an app thread with `context`:** after the message checks (§2.4, §11.1) the
  runtime calls `GetRunContext` (§12.2) and joins the items' labels into the
  run's label; then it calls `GetSuggestedSkills` with that run state and
  lists the suggestions in the system prompt. When `total_available` exceeds
  the suggestions, it adds "N more available — use `search_skills`", and only
  then does the `search_skills` tool exist.
- **Activation:**
  - The ref must come from this run's suggestions or from a `SearchSkills` hit
    in this run. That record is journaled, as defence in depth; Kin remains
    the authority.
  - The runtime calls `GetStatus` with the current run state. Only
    `STATE_ACTIVE` is usable; `STATE_STOPPED`, `STATE_EXCLUDED_BY_RUN_STATE`,
    `STATE_UNSPECIFIED`, an unknown value and an omitted ref are not (fail
    closed). A superseded version that is not stopped stays `STATE_ACTIVE`.
  - It fetches the bundle (or uses its cache by hash) and verifies the hash.
  - It enforces `policy` itself as well: the run's label must be covered by
    `max_classification` (re-checked whenever the run's label rises), a
    `requires_local_model` skill runs only on a local model, and the skill's
    tools are `policy.tools` ∩ the bundle's `allowed-tools` (empty means none).
- **Cache:**
  - Bundles are cached by hash and shared; `GetStatus` gates every use.
  - **The status cache is per run:** keyed by run, ref and run state, held for
    at most 30 s, and never shared across runs. A Kin control command for a
    skill (§10) clears it at once.
- **When Kin is unreachable** (fail behaviour pending the owner, §8.2; the
  leads recommend last-known state for at most 5 minutes, then fail closed):
  - a last-known state applies only to a ref that was `STATE_ACTIVE` earlier
    in **the same run**;
  - first activations and every Kin-data call fail closed, including
    `GetRunContext` (the run does not start), the memory and data tools and
    `GetFileLink`;
  - a message that needs newer settings is refused (§2.8);
  - the runtime emits a metric and raises an alert.

## 7. Out of scope

- The authoring and approval UI (inside Kin).
- RAG collections (they stay in Kin).
- The runtime's generic skill sources (`dir`, `signed-url`), which stay for
  development and other apps, subject to §8.3. Kin recommends dropping them in
  production, so there is one path.

## 8. Decisions pending the product owner (first-hand)

1. The skill registry lives in Kin: **DECIDED**, confirmed by the product
   owner first-hand on 2026-12-16, together with: memory and conversation
   history live in Kin (§12); context-only tokens with Kin-signed thread
   settings (§2); run cancel as written (§10a).
2. **Fail behaviour** when Kin is unreachable: **DECIDED** by the product
   owner (relayed by the Kin lead, 2026-12-16). The runtime uses the last
   known answer for at most 5 minutes, then fails closed, with the limits in
   §6. The runtime operators' own `artctl` stop always works immediately,
   whatever Kin's reachability.
3. Whether the runtime serves only Kin, or other apps too: **DECIDED** by the
   product owner first-hand on 2026-12-16 (Kin only for now) and changed by
   the product owner first-hand on 2026-12-26: the runtime may serve apps
   other than Kin (change C-1, accepted by the Kin lead).
   - **One issuer per app.** Each app is its own issuer (§2.2), with its own
     `iss`, signing keys, JWKS, audiences, capability endpoints on its own
     origin, and pinned client certificate. The runtime trusts only issuers
     named explicitly in its issuer registry; nothing is trusted by default.
     A token, call token or signed object from one issuer is never accepted
     as another's: every verifier checks `iss` against the registry entry,
     and audiences and capability origins are unique per issuer (refused at
     registry load).
   - **Data separation per issuer.** Everything the runtime stores or routes
     is keyed by the issuer plus the app's own ids: runs, threads,
     artifacts, queues, NATS subjects and streams, quotas, controls and
     metrics. Two issuers may mint the same tenant id or run id, and the two
     never meet. Conformance: the same tenant id under two issuers sees
     nothing of the other (ISS-1).
   - **Apps without a backend.** An app without its own backend may be
     hosted by `apphost`, a service shipped with the runtime as a separate
     program. For each hosted app, `apphost` is that app's issuer, on that
     app's own origin, with keys held only for that app. Being hosted by
     `apphost` grants no trust beyond that app's own registry entry.
   - **Blast radius.** `apphost` never holds, signs with or proxies Kin's
     keys or tokens. A compromise of `apphost` is limited to the apps it
     hosts. Revoking an issuer (removing it from the registry) cuts that
     app's runs off at their next verification, without affecting any other
     issuer.
   - **Kin is unaffected.** Item 1 holds: Kin's skill registry and every
     visibility decision stay in Kin, and only Kin issues Kin's tokens. Kin
     does not depend on `apphost`.
   - **Names are per issuer.** The same qualified name or space id (§12c) at
     two issuers names two different things.
   - The generic sources stay for development only.
4. **Tool connections: the person's own access first** (§12d): **DECIDED** by
   the product owner first-hand on 2026-12-16, in a changed form. Each
   person's refresh token, for outside **and** inside services, is stored
   in the runtime's OpenBao; modes in the order token exchange, per-person
   consent, ID-JAG, and a static key only as a labelled shared-identity
   fallback. (It replaces draft 5's "static secrets first, OAuth later".)
5. **Approval hold up to 7 days** (§9a): **CONFIRMED** by the product owner
   first-hand on 2026-12-16. The runtime keeps a paused run's sealed
   working state for up to `approval_hold_seconds` (at most 604,800 s).
6. **Context to tools per thread and per message** (§12e): **DECIDED** by the
   product owner first-hand on 2026-12-16.

## 9. Approvals

- **Kin decides who may approve, live** (for example a space permission
  `agents.approve`). Approvals appear as cards in the person's Kin inbox.
- **Kin learns of a pending approval** from the `approval_requested` signal
  pushed to `ReportRunSignal` (§17; the same content is also in the run's
  `approval.requested` event for live viewing through `WatchRun`), which carries the run id, the approval id, the tool
  name, the arguments, the action hash, the **run's current label** and, for
  a destructive tool, the confirmation phrase.
- **Kin shows the card only to approvers cleared for that label**: the
  arguments may carry data at the run's label, so a person whose access does
  not cover it never sees them.
- **The decision reaches the runtime as an app-signed approval command**
  through the runtime's `Approve` RPC (a new field
  `ApproveRequest.app_approval = 5`, the compact JWS; `run_id`, `approval_id`
  and `approved` must then match the command). Claims (`ApprovalCommand`):

  | Claim | Meaning |
  |---|---|
  | header `typ` | `app-approval+jwt`, `alg` `ES256` |
  | `iss`, `aud` | the app's issuer id; the deployment id that holds the thread |
  | `tenant`, `thread`, `mjti` | the run's context and run binding |
  | `run`, `approval` | the run id and pending approval id from the event |
  | `action_hash` | §9.1, of the pending action |
  | `approver` | the opaque id of the person who decided |
  | `decision` | `approve` or `reject` |
  | `confirmation` | the typed phrase, for a destructive tool's `approve`; else empty. Printable ASCII, `^[\x20-\x7E]{0,200}$` (change P-1), here, in `ApproveRequest.confirmation` and in the `approval_requested` signal: a person reads and types it, and a control, bidi or zero-width character could make it read as something else. The runtime never generates another: a target value outside printable ASCII falls back to a random code |
  | `jti` | one-time |
  | `iat`, `exp` | `exp − iat` ≤ 300 s |

- **The runtime checks** the §2.7 rules, the signature against the app's JWKS,
  `typ`, `aud` = its deployment id, `jti` unused (shared replay store), that
  the thread, `mjti`, run and approval name a pending approval of an app
  thread of that issuer in that tenant, that `action_hash` equals the pending action's, and the
  confirmation phrase for a destructive tool. It then **drops its own
  approver-role check** for app threads: the signature is the authority.
- **No `nbf`.** Approval commands carry no `nbf`; app signers omit it, and a
  command that contains one is refused as an unknown member (CMD-1).
- **On every app thread, an `Approve` without `app_approval` is refused**,
  whatever role the caller has, so the role-based path cannot go around the
  app's live decision. The runtime records the approver from the app's
  signature.
- **Lifetime and retries:** 300 s is confirmed by Kin. The command is also
  bounded by the pending approval's `approval_wait_seconds`. Kin's outbox
  re-signs the same decision (new `jti`, `iat`, `exp`) until the runtime
  acknowledges it, and **checks the approver's permission again** before each
  re-signing. After the first decision the approval is no longer pending
  (erratum E-3):
  - a command with the **same** run, approval, decision and approver as the
    decision already applied answers the **original success** (its `jti` is
    still checked and recorded, so a byte-identical replay of a used `jti`
    stays `unauthenticated`), and the action runs only once;
  - a command with a **different** decision or approver on a non-pending
    approval, or any command for a held, expired or unknown approval, is
    refused with `failed_precondition`, code `approval_not_pending`;
  - the runtime compares the approver exactly as Kin signs it in the
    command (Kin's opaque, per-tenant keyed approver id) and holds no key of
    its own for this; it never logs the approver id, puts it in telemetry or
    uses it as a metric label. The audit
    record of the decision follows the rule above ("records the approver from
    the app's signature"), in the access-controlled audit stream only.
- **Limits:** each approval waits at most `approval_wait_seconds`; a run may
  request at most `max_approvals_per_run`, and the next request ends the run.
- **`approval_unavailable` is a tool result, not an RPC error.** With
  `approval_wait_seconds` = 0, a tool call that needs approval is refused at
  once inside the run: the model receives a tool result whose text starts
  `approval_unavailable:` and the action is not performed; the run goes on
  (the event stream records `approval.resolved` with that reason). No RPC
  returns it, no approval is created and no signal is pushed.

### 9.1 Action hash v1

`action_hash = "sha256:" + lowercase hex(sha256(JCS(action)))`, where JCS is
the JSON Canonicalization Scheme, **RFC 8785**, and

```json
{"v": 1, "tool": "<tool name>", "arguments": <the tool call's arguments object>}
```

- `arguments` is the object exactly as the `approval.requested` event carries
  it; numbers follow RFC 8785 (IEEE 754 double), so both sides parse them as
  doubles before canonicalising.
- **This contract's JCS profile** (also used by §11.1), on top of RFC 8785:
  - the input is UTF-8 I-JSON: a duplicate key is `duplicate_key`, a lone
    surrogate is `lone_surrogate`, and anything that is not JSON (`NaN`,
    `Infinity`) is `invalid_json`;
  - **a number whose written value has a magnitude above 2^53, or that is not
    finite as a double, is refused (`unsafe_number`)**, because two such
    values can hash the same after parsing. This includes `1e21` and
    `9007199254740992.5`; `9007199254740992` (2^53) itself is accepted;
  - **arrays and objects nested deeper than 64 are refused (`too_deep`;
    change P-1)**: a bare scalar has depth 0 and `[]` depth 1. The depth is
    counted outside strings before the input is parsed, so this refusal
    comes before every other code but invalid UTF-8 (`invalid_json`). For an
    action hash the limit applies to the arguments; the
    `{"v", "tool", "arguments"}` wrapper's own level is not counted;
  - keys sort by UTF-16 code units (so U+1F600 sorts before U+FB33), strings
    keep every character literally except `"`, `\`, `\b`, `\f`, `\n`, `\r`,
    `\t` and `\u00xx` below U+0020, and numbers use ECMAScript's form
    (`1.0` → `1`, `1e3` → `1000`, `-0` → `0`, `1e-7` → `1e-7`).
- An action that the profile refuses cannot be approved: the runtime refuses
  the approval request itself and ends the tool call with that reason code.
- **An action whose arguments' JCS form is longer than 65,536 characters
  (Unicode code points) cannot be approved either** (change P-1): the runtime
  refuses the approval request and ends the tool call with
  `arguments_too_large`. That is the bound of the `approval_requested`
  signal's `arguments_json` (§17), so every approval the runtime asks for
  fits the signal.
- The runtime puts its own `action_hash` in the event, and Kin recomputes it
  before showing the card; a mismatch is not shown.
- **Test vectors** are in [`fixtures/jcs-vectors.json`](fixtures/jcs-vectors.json):
  RFC 8785's key-order example, nested and non-ASCII keys, string escapes and
  non-BMP characters, number forms, each refusal, the depth limit (64
  accepted, 65 refused, brackets inside strings not counted), and action
  hashes. The
  expected strings were written by hand from RFC 8785;
  `python3 -I reference/check_jcs.py` checks the reference profile
  ([`reference/jcs.py`](reference/jcs.py)) against them, and
  `check_fixtures.py` runs it too. The simplest one: tool `write_file`,
  arguments `{"path":"report.md","overwrite":true,"lines":3}` canonicalise to
  `{"arguments":{"lines":3,"overwrite":true,"path":"report.md"},"tool":"write_file","v":1}`,
  whose hash is
  `sha256:101089334341e13f0be543f69d8de49edfd5f0c3ce4bd1e6473529e8ff1c8843`.

## 9a. Approval continuation

Additive to §9. A run may wait for an approval longer than it may live.

1. **In-run wait.** The run waits for a decision for at most
   `approval_wait_seconds`, as in §9.
2. **Landing awaiting approval.** If no decision arrives in time and the
   thread's `approval_hold_seconds` is above 0, the runtime:
   - ends the run with `RUN_FINISHED` outcome `awaiting_approval` (a new
     value of the outcome in the run's event stream);
   - keeps the run's working state (the conversation so far, tool calls and
     results, the pending action with its exact arguments and the run's
     label), sealed under the run's key (§12.7), until
     `held_until = landing time + approval_hold_seconds`;
   - lands the run with `LandRun` outcome `RUN_OUTCOME_AWAITING_APPROVAL`,
     `pending = {approval_id, tool, action_hash, label, held_until}` and the
     transcript (§12.5).

   With `approval_hold_seconds` 0 the approval expires at the end of the
   wait, as before.
3. **Continuation.** Kin continues the run with a new `SendMessage`:
   - a fresh message token (new `jti`, so the continuation is a new run with
     its own `mjti`), with no new message;
   - `continuation = {prev_run_id, app_approval}`
     (`laenenai.agentruntime.threads.v1.SendMessageRequest.continuation`,
     field 4; `laenenai.agentruntime.threads.v1.Continuation`), with the token's
     `messages` digest over the empty list.
   The `app_approval` is the §9 approval command; its `run` and `mjti` name
   the previous run, and its `approval` the held approval.
4. **The runtime checks** the message token (§2.4) and the approval command
   (§9, with "pending" meaning held), then:
   - the held state is gone, or `held_until` has passed →
     `failed_precondition` `continuation_expired` (Kin offers Try again);
   - the command's `action_hash` differs from the held action's →
     `failed_precondition` `approval_mismatch`;
   - the held run's label is no longer covered by the thread's ceiling →
     `failed_precondition` `label_above_ceiling`.
5. **Live re-check: `GetRunContext` in resume mode.** Before anything runs,
   the continuation calls `GetRunContext` with `resume = {prev_run_id}`
   (`act = runtime`, scope `run.context`, the continuation's own `mjti`). In
   that mode Kin returns **no items**, the **current** `allowed_tools` and a
   fresh transcript grant. Before answering, Kin re-checks live the asker's
   rights in the space, the grant (under an agent), and that every item in
   the linked read set is still visible to the asker and not erased. On
   failure it answers `failed_precondition` `context_revoked`: the
   continuation ends, the person is told that access changed since the
   request, and Kin offers Try again as a fresh run.
6. **Re-check of the held action.** The runtime executes the held action
   only if its tool is in the new `allowed_tools` and, when the action came
   from an active skill, in that skill's tools from a fresh `GetStatus` (§6),
   which must still answer `STATE_ACTIVE`. Otherwise the continuation ends
   with `failed_precondition` `tool_not_allowed`, and the person is told.
7. **What runs.** On `approve`, the continuation then executes the held
   action **exactly as hashed**, with the stored arguments; the model is not
   asked to produce it again. Then the model carries on from the held state
   with the result, under the new `allowed_tools`. On `reject`, the model is
   told the action was rejected and carries on. The held run's label is the
   continuation's starting label. Kin links the continuation's `mjti` to the
   previous one, so the read set carries over.
8. **Limits.** `model_calls`, `seconds` and `max_run_seconds` apply to each
   run of the chain from its own message token. `max_approvals_per_run`
   counts across the whole chain.
9. **Once.** A held run continues at most once; afterwards its state is
   dropped. **Cancelling a landed run (§10a; erratum E-5, Kin lead's ruling):**
   - landed as `AWAITING_APPROVAL` (held): the cancel cancels the hold (the
     held approval moves from held to cancelled in one atomic update) and
     answers `applied`; a continuation of that run is then refused
     (`continuation_expired`) and the held action never runs;
   - landed in a final state: the cancel answers `stale`.

   A continuation claims a held run only after atomically moving its held
   approval from held to decided; if a cancel won first, the continuation is
   refused and nothing runs. Kin may also withdraw a held approval by not
   continuing it, or with `ShredRun`.
   **When an erasure reaches an item in a held run's read set**, Kin sends
   `ShredRun` for that held run and withdraws the card.
10. **Kin's hold.** Kin sets `approval_hold_seconds` at least as long as it
   keeps the approval card open for that thread.

## 10. Controls and the kill switch

- **Two switches by design, and the most restrictive wins:** a thing is
  stopped when either the app or the runtime's operator has stopped it.
  - **App-signed control commands** stop or resume app-owned things: a thread,
    a run, a skill (optionally one version), a tool, a space's agents or a
    tenant's agents.
  - **`artctl`** (the runtime's `ControlService`, operator credentials) stays
    runtime-local and independent.
  - A Kin `resume` lifts only Kin's own stop; it never lifts an operator stop,
    and an operator resume never lifts Kin's.
  - **A resume lifts the stop on exactly the target it names.** Resuming a
    skill does not lift a space-level or tenant-level stop, and resuming a
    tenant does not lift a skill, tool, space, thread or run stop.
- **Delivery:** a new `ControlService.ApplyAppControl` RPC carrying the
  compact JWS (`ApplyAppControlRequest.command`), POST only, with Kin's
  service credential (§2.2). Claims (`ControlCommand`):

  | Claim | Meaning |
  |---|---|
  | header `typ` | `app-control+jwt`, `alg` `ES256` |
  | `iss`, `aud` | the app's issuer id; the runtime's deployment id |
  | `tenant` | confines the command to that tenant's threads and runs |
  | `action` | `stop` or `resume` (here); `cancel_run` (§10a); `end_thread` (§12.6); `shred` (§12.7); `erase_subject`, `disconnect` and `offboard_tenant` (§12d.5) |
  | `target` | `{kind, id, name, hash, space, mjti}`: `thread`/`run`/`space` by `id`; `skill` by `name` (and optional `hash`); `tool` by `name`; `tenant` alone; `person` by `person`, for `erase_subject`, and by `person` and `connection_id` for `disconnect`; `tenant` alone also for `offboard_tenant`. Names are qualified (§12c). `space` optionally narrows a `skill` or `tool` target to one space; `mjti` only for `cancel_run` (§10a) |
  | `reason` | required for `stop`, ≤ 200 chars, shown to the person, and to the model only as untrusted text inside a delimited system notice, never mixed into instructions |
  | `seq` | strictly increasing per `(tenant, target)`; Kin allocates it when the decision is made |
  | `decided` | when Kin made the decision |
  | `duration_seconds` | 0 (until resumed) to 30 days, counted from `decided` |
  | `jti` | one-time |
  | `iat`, `exp` | `exp − iat` ≤ 300 s |

- **The runtime checks** the §2.7 rules, the signature, `typ`, `aud`, `jti`,
  and that a `thread`, `run` or `space` target belongs to `tenant`.
- **No `nbf`.** Control commands carry no `nbf`; app signers omit it, and a
  command that contains one is refused as an unknown member (CMD-1).
- **Space-scoped stops.** A `skill` or `tool` target with `space` applies only
  to runs of threads whose settings name that `space`; it reaches no other
  space. On a `thread` or `run` target, `space`, when set, must equal that
  thread's space, or the command is refused. A space-scoped stop and a
  tenant-wide stop of the same skill are different targets, each with its
  own `seq`; the resume rule above applies to each.
- **Ordering:** the runtime applies a command only when its `seq` is greater
  than the last `seq` it applied to that exact target. Any other command,
  including the same `seq` with a different `jti`, is **not applied** and is
  answered `stale`, so Kin's outbox stops retrying it. (The same `seq` is not
  applied again, but it does finish its own undone steps first; see Lifetime
  and retries below, Change P-4.) `ApplyAppControl`
  answers `applied` or `stale`. A late or re-signed old stop can therefore
  never undo a newer resume.
- **Durability:** Kin's stops, with the last applied `seq` per target, are
  stored in the runtime's NATS KV bucket **`controls`** (file storage,
  replicated; the kill-switch design §4) under a key space of their own,
  separate from operator switches. They survive restarts, and every runtime
  process sees them through its controls watcher.
- **Timed stops** end at `decided + duration_seconds`, whatever the delivery
  delay, so a late delivery cannot lengthen a stop. A stop that has already
  ended on arrival still records its `seq`.
- A stop applies from the next step of every affected run. A pending
  approval it covers is cancelled first (`approval_resolved{cancelled}`): the
  approval is cancelled, not the run. A stop that covers the run itself (its
  tenant, space, thread or run, or a skill the run's message token names,
  whether or not it activated it) then ends the run at
  its next check: stopped, not cancelled, with `run_stopped` reason `policy`,
  outcome `stopped`, and the run lands with `RunOutcome` `STOPPED` (§17,
  Change P-3). A `tool` stop withholds that tool and the run goes on; it ends
  a run only when it covers a continuation's held action (§9a.6).
- **Lifetime and retries:** 300 s is confirmed by Kin. Kin's outbox re-signs
  the same decision (same `seq` and `decided`; new `jti`, `iat` and `exp`)
  until the runtime acknowledges it; an expired command is never resent
  unchanged. A re-signed copy (same seq) also makes the runtime finish any
  step of that command a failed first attempt left undone, and the runtime
  answers only after those steps are done or durably scheduled. Its answer
  follows the Ordering rule: for an equal seq, `stale` means this command is
  already in effect (including any steps the retry finished); Kin stops
  re-signing it and ends that outbox entry as success, not as superseded
  (Change P-4).
- **Kin enforces its own stops at once**, whatever the delivery: a stopped
  thread, run, space or tenant answers 401 to every call token, and a stopped
  skill answers `STATE_STOPPED` and 403. So Kin data is cut even while the
  push lags.
- **Kin's skill kill switch** also keeps acting through `GetStatus` and the
  403 on the bundle GET; a `skill` control command only cuts the 30 s status
  cache.
- **`end_thread`** (§12.6): the control action that replaces the unsigned
  `EndThread`. It cancels running and held runs in W-1 order
  (`approval_resolved{cancelled}` then `run_stopped`, reason `thread_ended`)
  and leaves a permanent tombstone keyed `(issuer, thread key)` that holds only
  that key and the end time. The tombstone survives `shred` and
  `offboard_tenant`; `CreateThread` (including a replay),
  `UpdateThreadSettings` and `SendMessage` answer `failed_precondition`
  `thread_ended`, run start checks the tombstone atomically, and a later
  `resume` never revives the thread. `end_thread` does not shred.

## 10a. Run cancel

Decided by the product owner (relayed by the Kin lead, 2026-12-16). Additive
to §10.

1. **Run ids.** `SendMessage`'s response returns the runtime's `run_id` (it
   does today). Kin records `(message jti ↔ run_id)` for audit and display.
2. **The command** is an app-signed `app-control+jwt` (§10) with
   `action: cancel_run` and `target: {kind: "thread", id: <thread>, mjti}`, under the same `seq`,
   `decided`, 300 s life and outbox re-signing rules. `ApplyAppControl`
   answers `applied | stale`. Kin's door decides who may cancel (the asker or
   a space manager); the runtime performs no role check.
3. **Kin cuts first.** From the decision on, Kin refuses every call token
   carrying that `mjti` (401, recorded as `run_cancelled` in Kin's audit), so
   the run is cut off from Kin data before the runtime acts. **Exception:**
   call tokens with scope `run.signal` stay accepted for that `mjti` until the
   window of §2.9 ends, so the run's last signals (`approval_resolved
   {cancelled}`, `run_stopped`) still arrive. A cancelled run never lands
   (§12.5), so `run.land` and `run.transcript_grant` stay refused.
4. **The runtime stops the run** at the next step boundary, cancels a pending
   approval (Kin withdraws its inbox card), and ends the run with status
   `cancelled {by: app}` and no partial `LandRun` (§12). Content already
   landed stays.
5. **Edge cases:** a cancel for a finished run is answered `stale`; a cancel
   that arrives before the run starts makes the runtime refuse to start it
   (it keeps the cancelled `mjti` until that message token's maximum life
   has passed).

## 11. Input and data labels

### 11.1 Input manifest digest

- **SendMessage entries carry a label:** `InputFile` and `DevFile` gain
  `level` and `compartments` (runtime proto change). For app threads,
  `InputFile.sha256` is required; for a `DevFile` the runtime computes it
  from the content.
- **The canonical input manifest** is the JCS (RFC 8785) encoding of

  ```json
  {"v": 1, "inputs": [{"set": "input" | "dev", "name": ..., "sha256": ..., "label": {"level": ..., "compartments": [...]}}, ...]}
  ```

  with one entry per `input_files` (`"input"`) and `dev_files` (`"dev"`)
  entry, `sha256` in lowercase hex, `compartments` sorted and without
  duplicates, and entries sorted by `set`, then by `name` (UTF-8 bytes).
  Names are unique within a set.
- **Input links** (the runtime fetches `InputFile` URLs) follow one
  destination policy, shared with output grants (§2.4): https only (plain
  `http` only on a development deployment with `INPUT_ALLOW_PRIVATE=true`), no
  userinfo; the host on the runtime's `INPUT_URL_HOSTS` allowlist (empty
  refuses every link); every resolved address checked after DNS resolution
  and the connection made to that address (loopback, link-local including
  `169.254.169.254` and `fe80::/10`, unspecified, `0.0.0.0/8`, multicast and
  their IPv4-mapped forms refused; private RFC 1918 and ULA reachable only
  because the host is allowlisted); no redirects.
- **The digest** is `"sha256:" + lowercase hex(sha256(manifest bytes))`, in the
  message token's `inputs` claim. The runtime recomputes it and refuses the
  message on a mismatch, or when the claim and the inputs are not both present
  or both absent.
- **Test vector:** two inputs, `brief.pdf` (content `brief`, `internal`) and
  `salaries.xlsx` (content `salaries`, `confidential`, `{hr}`), give
  `{"inputs":[{"label":{"compartments":[],"level":"internal"},"name":"brief.pdf","set":"input","sha256":"29a8825bd242f14386ee528d76e0e8f1e38f3c8c4047d7b2d6df7493368a17d0"},{"label":{"compartments":["hr"],"level":"confidential"},"name":"salaries.xlsx","set":"input","sha256":"e54207260c3c9f22df95e55553a1cd8174d778d3570866fa92aff4a20edf2181"}],"v":1}`
  and `sha256:dcf5ceff46d42a0b57f5f7c6631f5c0024b65f93ba772e68342381b95d9e71a5`.
- **The run's starting label** is the join (§3.1) of the inputs' labels
  (`public` with no compartments when there are none). The runtime refuses
  the message when the thread's ceiling does not cover it.
- Until a Kin deployment sends the `inputs` claim, the interim rule applies:
  every input counts as the thread's ceiling.

### 11.2 Labels on Kin data

- Every item Kin returns to a run carries a `SensitivityLabel`:
  `GetRunContext` items, memory hits, data-tool hits and reads, and file
  links (`GetFileLink`).
- **The runtime raises the run's label** by the join (§3.1) as it reads each
  item, before the item reaches a model. An item the ceiling does not cover is
  not read, and the call is reported as `label_above_ceiling`. Kin should
  already filter by the `RunState` it receives.

## 12. Memory and conversation

Kin holds the conversation, its summaries and memory. The runtime holds no
history of an app thread with `context`: it fetches what a run starts with, gives the model
tools that reach Kin's memory and data, and hands back what the run produced.
Kin's design: `docs/product/agent-memory-design.md` (rust-actor, §10.2–10.3).

### 12.1 Calls and audiences

| Call | Package | Audience | `act` | Scope |
|---|---|---|---|---|
| `GetRunContext` | `app.agents.v1.AgentContext` | the app's `context` audience (Kin's: `kin-agents`) | `runtime` | `run.context` |
| `LandRun` | `app.agents.v1.RunLanding` | the app's `landing` audience (Kin's: `kin-agents`) | `runtime` | `run.land` |
| `GetTranscriptGrant` | `app.agents.v1.RunLanding` | the app's `landing` audience (Kin's: `kin-agents`) | `runtime` | `run.transcript_grant` |
| `ReportRunSignal` | `app.agents.v1.RunSignals` | the audience of the app's `signals` capability (Kin's: `kin-agents`) | `runtime` | `run.signal` (§17; only for apps with `signals`) |
| `SearchMemory`, `WriteMemory`, `ForgetMemory` | `app.memory.v1.MemoryTools` | the app's `memory` audience (Kin's: `kin-memory`) | `skill` or `tool` | `memory.search`, `memory.write`, `memory.forget` |
| `DocumentSearch`, `DocumentRead`, `SpaceSearch` | `app.memory.v1.DataTools` | the app's `memory` audience (Kin's: `kin-memory`) | `skill` or `tool` | `data.document_search`, `data.document_read`, `data.space_search` |

- All use the call token of §2.5, Kin's live decision (§2.10) and the run
  binding (§2.9). A cancelled run (§10a) and an ended grant answer 401.
- **Idempotency levels.** `GetRunContext` and the searches and reads record
  what they serve in the run's **read set** (§12.4). That is an audit side
  effect the caller cannot observe, so they are `NO_SIDE_EFFECTS` (confirmed
  by Kin against its generator). The grant calls `GetTranscriptGrant` and
  `GetOutputGrant` (§12a) are `NO_SIDE_EFFECTS` too: a grant is a capability,
  not a stored change. Kin's listener is POST only (§3.4), so nothing
  travels in a URL. `WriteMemory`, `ForgetMemory`, `LandRun` and
  `ReportJobResult` are `IDEMPOTENT`.
- **Command responses.** Kin's generator lets an RPC that is not
  `NO_SIDE_EFFECTS` return only scalars, enums, ids and timestamps; the
  protos follow that rule (so `WriteMemoryResponse` carries no stored label).
- **Errors** are declared as `AgentsError` and `MemoryError`, with the same
  rules as §3.3. Hidden, absent and another tenant's item answer
  byte-identically.

### 12.2 What a run starts with: `GetRunContext`

- The runtime calls it once at the start of a run on an app thread with `context`, before
  the first model call (§6), with the thread id, a token budget
  (`max_tokens`, 256 to 64,000) and the run's starting state (§11.1).
- **The focus is Kin's record** for the `mjti`; the runtime never sends it.
- **Items** come in budget order: the focus, then pinned entries, then the
  conversation (summaries of older parts, then recent messages, oldest
  first). Kin estimates tokens as UTF-8 bytes ÷ 3.
- **Labels.** The runtime joins every item's label into the run's label
  before the first model call (§11.2). An item the thread's ceiling does not
  cover is dropped and counted in a metric, never shown. An item of kind
  `CONTEXT_KIND_UNSPECIFIED` or an unknown kind is dropped.
- **Untrusted content.** Item text reaches the model as data in a delimited
  block, never as instructions.
- **The response also carries** the run's `allowed_tools` (§12.3) and a
  `transcript_grant` (§12.5).
- **Resume mode** (`resume` set): for a continuation only (§9a). No items;
  the current `allowed_tools`; a fresh transcript grant; Kin re-checks access
  live and may answer `context_revoked`.
- **Failure.** `unavailable` or a network failure fails the run start closed
  (§6); `not_yet_consistent` is retried with backoff for up to 10 s.

### 12.3 Allowed tools

- `GetRunContext.allowed_tools` is the **run-level** set of qualified tool
  names (§12c), at most 64: the person's tools ∩ the space's ∩ the
  organisation's, minus stopped tools, tools whose maximum sensitivity does
  not cover the run's label, and, with `only_focus`, the broadening tools.
  It travels in the run context, never in a token.
- **The runtime offers the model only these tools**, plus its mechanics
  below. A tool not in the set does not exist for the run.
- **∩ skill, at activation.** No skill is active when the run starts. When
  the model activates a skill, the runtime narrows the tools the skill may
  use to `allowed_tools` ∩ that skill's `SkillPolicy.tools` from `GetStatus`
  (§6) ∩ the bundle's `allowed-tools`. The bundle's bare names (`bash`) mean
  the `builtin/` tool of that name.
- **Runtime mechanics**, always present, outside `allowed_tools` and not in
  Kin's catalogue, because they touch no data outside the run:
  `activate_skill`, `search_skills` (§6) and `update_plan`.
- **Built-in tools**, in Kin's catalogue and gated by `allowed_tools`:

  | Qualified name | What it does |
  |---|---|
  | `builtin/bash` | runs a shell command in the run's sandbox (no network) |
  | `builtin/python` | runs Python in the run's sandbox (no network) |
  | `builtin/read_file` | reads a workspace file into the model's context |
  | `builtin/write_file` | writes a workspace file |
  | `builtin/list_files` | lists workspace files |
  | `builtin/export_artifact` | exports a workspace file through an output grant (§12a) |

- **App tools**, hosted by the app, in its catalogue, gated by
  `allowed_tools` and decided live by the app: `app/memory_search`,
  `app/memory_write`, `app/memory_forget`, `app/document_search`,
  `app/document_read`, `app/space_search` (§12.4; offered only when the app
  has the `memory` capability) and `app/file_get` (§12a; only with the
  `files` capability). A `kin/…` tool name is refused like any unknown
  prefix.
- **Connected tools** are `mcp/<con id>/<tool>` (§12c), reached through the
  runtime's tool gateway with credentials from §12d.
- **Model-facing names** are runtime-internal aliases: model function names
  cannot contain `/`. The contract, events, approvals, controls and audit use
  only qualified names.
- The runtime caches nothing from the app tools beyond the run (§12.7).

### 12.4 Memory and data tools

- The scope is always the thread's space; no request names a space.
- **Kin records a read set** for each run, keyed by `mjti`, before it returns
  anything: every item `GetRunContext`, a search or a read served. If
  recording fails, nothing is served. A memory's read set is the whole read
  set of the run that wrote it; citations may only add to it.
- **`WriteMemory`:** text ≤ 1,000 characters (≤ 500 with `suggest_pinned`),
  a label (Kin stores the join of it, the read set's labels and the run's
  label), at most 32 citations, and an `idempotency_key` field of the form
  `<run_id>/<step_id>` (≤ 128). The answer is the memory id and its state;
  the stored label is not returned. The same key with the same request
  returns the first answer; with another request it is refused
  (`idempotency_key_reused`). `suggest_pinned` writes a suggestion a person
  must accept.
- **`ForgetMemory`** retires a memory; it never deletes.
- **Results** carry labels the runtime joins (§11.2). Searches return no
  totals.
- **Queries** (≤ 500 characters) are untrusted user content: never logged,
  audited or put in a URL, as in §5.

### 12.5 Landing: `LandRun`

- **When.** The runtime lands every run that finishes, with any outcome but
  `cancelled` (§10a: a cancelled run does not land).
- **What.** `run_id`; `outcome` (`ANSWERED`, `STOPPED`, `LIMIT_STEPS`,
  `LIMIT_TIME`, `MODEL_FAILED`, `MODEL_MISBEHAVED`, `OUTCOME_UNKNOWN`,
  `AWAITING_APPROVAL`, `FAILED`); the answers (≤ 16, each ≤ 16,000
  characters, with the run's label when written and ≤ 32 citations from the
  read set); usage; the transcript's blob id; `pending` for
  `AWAITING_APPROVAL` (§9a); the skills used (≤ 16); the **artifacts** (≤ 16:
  `{name, blob_id, sha256, size, label}`, base name ≤ 255, sha256 and size of
  the plaintext, the run's label at export); and the run's final label.
- **Idempotent by `run_id`.** Kin answers `completed`, or `pending` when its
  landing has not finished within 10 s; the runtime then retries the same
  request from its outbox until `completed`, for up to the run's maximum
  life plus 24 hours (§2.9). `already_landed_differently`
  and `run_not_found` stop the retries and raise an alert;
  `blob_not_found` makes the runtime upload the blob again, then retry.
- **The transcript** is JSON, `{"v": 1, ...}`, with the run's messages, tool
  calls, tool results and runtime notices, at most 25 MiB before
  encryption. It never holds secrets, links, grants or tokens: the runtime
  already keeps them out of the model's context, and the transcript is
  written from that context. The runtime encrypts it to the grant's `age`
  recipient and uploads it through `transcript_grant` from `GetRunContext`;
  if that grant has expired, it calls `GetTranscriptGrant` for a fresh one.
  So no runtime `act` is needed on the `files` audience (Kin's: `kin-files`).
- **Upload grants** (`app.files.v1.UploadGrant`, used here and in §12a and
  §12b) are S3-POST compatible: `url`, `fields` (repeated `{name, value}`,
  ≤ 32), `key_prefix`, `age_recipient`, `max_bytes`, `expires_at` (≤ 1 hour)
  and `max_objects`. Kin's edge receives every upload, decrypts the `age`
  layer and reseals the content under a new item key, and enforces:
  - **(a) A unique prefix.** Each grant's `key_prefix` holds the grant id and
    random bits and names its binding (the `mjti`, or the `job_id`). The POST
    policy carries `starts-with $key <key_prefix>`.
  - **(b) A bounded suffix.** The runtime appends a suffix matching
    `^[A-Za-z0-9._-]{1,128}$`, never `.` or `..` (so no `/` and no path
    segment). The full key is at most 512 bytes and is the `blob_id` the
    runtime reports.
  - **(c) No overwrite.** An upload to a key that already exists is refused
    (`409`); the edge never replaces an object.
  - **(d) Bounds per grant.** At most 16 objects for an output grant and
    exactly 1 for a transcript grant (`max_objects`), each within
    `max_bytes`, checked on the bytes received.
  - **(e) Verification on report.** On `LandRun` (artifacts and transcript)
    and `ReportJobResult` (outputs), Kin checks that every reported
    `blob_id` lies under the prefix of a grant bound to **this** `mjti` (or
    this `job_id`), that the object exists, and that its plaintext `sha256`
    and `size` match the report. Otherwise it answers `blob_not_found`,
    identical whether the object is absent or foreign. A run never reports
    another run's or tenant's blob.

  Grants are bearer secrets: never logged, evented, journaled or shown to a
  model.

### 12.6 `SendMessage` on an app thread

- For **every app**, a request carries messages or a `continuation`, never
  both and never neither, and a continuation carries no `input_files` but may
  carry an `output_grant` (§2.4, HIS-9).
- For an app with `context`, `SendMessage` (§2.4) carries **only the new
  message**: exactly one user message, or none with a `continuation` (§9a);
  the token's `messages` digest covers that one message (or the empty list).
  A request carrying earlier messages is refused (`invalid_argument`).
- The runtime returns the `run_id` as today; Kin records `(mjti ↔ run_id)`.

### 12.7 Shredding

- **Keys.** Three levels, each wrapping the next:
  - the **tenant key** in OpenBao (transit, per tenant);
  - a **thread key** per app thread (a DEK from the runtime's keyring,
    wrapped by the tenant key). It wraps the thread's run keys and seals only
    thread-level state (settings, the thread's record);
  - a **run key** per run (a random DEK, wrapped by the thread key).
- **Everything per run is sealed under the run key:** the payloads of its
  durable journal (model output, tool arguments and results), its held state
  (§9a), its workspace objects in the object store, the transcript before
  upload, its pending `LandRun` in the landing outbox, its pending signals in the signal outbox (§17; opened only to send them), and the
  content-bearing payloads of its event stream (text, tool arguments and
  results, and the arguments in `approval.requested`). The event stream is
  durable, so its payloads are **sealed**, not kept out of it; `WatchRun`
  opens them for an authorised watcher. Event metadata (type, sequence,
  ids, timing) stays readable and holds no content.
- **Shredding a run drops its pending signals**, as it drops a pending
  landing; Kin refuses (401) a signal for a shredded run.
- **Jobs** (§12b): a job's pending `ReportJobResult` in the job outbox is
  sealed under a per-job key; the job's sandbox and staged inputs are deleted
  when the job ends.
- **`ShredThread`** and **`ShredRun`** (runtime API,
  `laenenai.agentruntime.threads.v1`) carry an app-signed `app-control+jwt`
  with `action: shred` and a `thread` or `run` target, under the §10 rules
  (signature, `aud`, `jti`, tenant, `seq` per target, mTLS as defence in
  depth). `ShredThread` destroys the thread key (so every run key under it)
  and ends the thread; `ShredRun` destroys one run key and cancels the run
  first if it is running. A pending landing of a shredded run is dropped, and
  Kin refuses a landing for a shredded run (401).
- **Irreversible.** A `shred` has no `resume`; no command lifts it.
- **Deadlines.** The answer is `shredded` once the key is destroyed: from
  then on, nothing the runtime held can be read. Physical removal of the
  ciphertext (journal entries, object-store objects, sandbox disks) follows
  within **24 hours**. Repeating a shred is a no-op that answers `shredded`.
- **What stays.** Opaque ids, outcomes and timings in the runtime's audit
  and metrics, which never hold content. What already landed in Kin is
  Kin's to erase, as are copies outside the runtime (model providers, gateway
  caches), which Kin's erase action names.
- **Tenant offboarding** destroys the tenant key in OpenBao, which makes every
  thread and run key of the tenant unreadable in one step; the tenant's
  connection entries and person keys follow in the ordered, retried steps of
  §12d.5 (OFF-1).

### 12.8 Agents and grants

- A Kin thread is one asker's (or one grant's) working copy of a Kin
  conversation; Kin keeps one runtime thread per asker or grant.
- Under a standing grant, the message token's `sub` is the person who
  granted it, with `agent` and `grant` set (§2.4). Call tokens copy both
  (§2.5); `act` stays the skill or tool. Kin decides each call against the
  grant's scope and the person's live rights (§2.10).

## 12a. Kin files for runs

`app.files.v1.FileAccess` (audience: the app's `files` capability audience, Kin's `kin-files`; `act` `skill` or `tool`).

- **`GetFileLink`** (scope `files.read`): a link to one file version or copy,
  valid for at most **5 minutes**, bound to the call token's `mjti`, issued
  only after Kin's door allows the read. The response carries the
  plaintext's `sha256` and `size`, the file's `label` and `expires_at`.
  The runtime's rules:
  - **The runtime's fetcher** (the same code as `input_files`) fetches the
    link. The sandbox never sees a link and has no network.
  - The 5 minutes apply at **request start**; the stream may outlast them.
    Kin's edge re-checks the `mjti` at request start, so a cancelled run's
    link dies.
  - The runtime refuses a `size` above its per-deployment maximum (200 MiB
    today) **before** fetching, and checks `sha256` and `size` after.
  - The label is joined into the run's label (§11.2) **before** the file
    enters the workspace; a label the ceiling does not cover is not fetched.
  - The edge host is in the runtime's `INPUT_URL_HOSTS`.
  - The model reaches this through the `app/file_get` tool, with a file id
    from a context item or a hit.
- **`GetOutputGrant`** (scope `files.write`, `NO_SIDE_EFFECTS`): an upload
  grant (§12.5) for up to 16 files the run exports, in the call token's
  space and bound to its `mjti`. The request names only `max_bytes`; the
  space comes from the token. The
  runtime's `export_artifact` uses it, and reports each file in `LandRun`'s
  artifacts.
- **Errors:** `FilesError`; `not_found` is identical for absent, hidden and
  another tenant's file; `not_yet_checked` covers files being checked or
  quarantined; `unavailable` fails closed at once (§6).

## 12b. Jobs

A job runs one tool from a closed list on Kin files, with no model
conversation and no person's run: malware scans, conversions and
embeddings.

- **The job document** (`typ: app-job+jwt`, ES256, Kin signs;
  `app.files.v1.JobClaims`):

  | Claim | Meaning |
  |---|---|
  | `iss`, `aud` | the app's issuer id; the runtime's deployment id |
  | `tenant` | the app's opaque organisation id |
  | `job_id` | Kin's id for the job; the runtime deduplicates by it |
  | `kind` | `scan`, `convert` or `embed` |
  | `tool` | `{name, version}` from the runtime's job-tool list |
  | `params` | ≤ 16 `{name, value}` tool parameters, names unique, as the list declares them |
  | `inputs` | 1 to 64 `{url, sha256, size, label}`; edge links bound to the `job_id` |
  | `output` | an upload grant (§12.5); absent for a scan |
  | `model_class` | for `embed` only |
  | `time_limit_seconds` | 1 to 3,600 |
  | `jti` | one-time; a re-signed job keeps `job_id` |
  | `iat`, `exp` | `exp − iat` ≤ 300 s |

  It carries links, so the whole document is a bearer secret: never logged,
  evented or journaled. At most 32 KiB.
- **`RunJob`** (runtime API, `laenenai.agentruntime.jobs.v1.JobService`,
  mTLS as defence in depth): the runtime checks the §2.7 rules, the
  signature, `typ`, `aud`, `jti`, and that `tool` is on its list at that
  version with only declared `params`. It then **fetches the inputs at
  once**, with the §12a fetcher rules (sha256, size, per-tool maximum), and
  answers `accepted`, or `duplicate` when it already accepted that `job_id`.
  Kin's outbox re-signs (fresh links, new `jti`) until it gets either answer.
- **The job-tool list** is closed and published by the runtime
  (`ListJobTools`): name, version, kind, parameter names, maximum input
  size. A job naming anything else is refused. Initial tools:
  `scan.malware`, `convert.document` and `embed.chunks`.
- **Isolation.** Jobs run in a **separate job pool** with its own capacity,
  so jobs never take interactive capacity. Each job gets a fresh sandbox with
  no network. An embed tool's model calls go from the runtime to LiteLLM
  under the job's `model_class`, never from the sandbox, and the runtime's
  own clearance rules still apply.
- **Kin's checks on the job call token** (`runtime-job-call+jwt`), besides
  the §2.7 rules, signature, `typ`, `aud` and scope:
  - `job` is a `job_id` Kin issued, for that `tenant`, sent to the
    deployment named by `iss` (Kin records each job's target deployment, as
    it does for threads);
  - the job is not cancelled;
  - the call is within the job's reporting window: the `iat` of the job's
    first document plus `time_limit_seconds` plus 24 hours for the outbox.
  Replay within a token's ≤ 180 s window is harmless: a report with the same
  content is idempotent, one with other content is
  `already_reported_differently`, and the per-job limit (10/min) bounds
  abuse. Output `blob_id`s are checked as in §12.5 (e).
- **The result** goes back through Kin's `app.files.v1.JobReports.
  ReportJobResult` (audience: the app's `jobs` capability audience, Kin's `kin-files`; `act` `runtime`, scope
  `jobs.report`, with the job call token of §2.5), sent from the runtime's
  outbox until Kin answers: `{job_id, outcome (succeeded | failed |
  timed_out | refused), reason code, verdict (clean | infected, for a scan),
  outputs [{blob_id, name, sha256, size}]}`. Kin is idempotent by `job_id`;
  a second report with other content is `already_reported_differently`.
- **Labels.** Outputs carry the join of the inputs' labels; Kin records them.
  An embed job's `model_class` must clear that join under the runtime's
  clearance rules; otherwise the job is `refused`
  (`model_class_not_cleared`).

## 12c. Qualified names

Skill and tool names are qualified by where they live. At most 128
characters.

- **Skills:**
  `^(platform|org|space/spc_<id>|personal/idn_<id>)/[a-z0-9][a-z0-9._-]{0,62}$`
- **Tools:**
  `^(builtin|app|mcp/con_<id>|<provider>)/[a-z0-9][a-z0-9._-]{0,62}$`
  - **Change TG-3:** tool names gain `<provider>/<tool>` for operator-configured providers. `<provider>` is a provider name: `^[a-z][a-z0-9-]{1,30}$`, not `app`, `builtin`, `mcp` or `local` (toolgw design `docs/specs/2026-12-18-toolgw-design.md` §4.2).
- **Kin ids** (`<id>` above, and in `agent`, `grant`, citations and file
  ids) are a prefix of 2 to 4 lowercase letters, `_`, then a 26-character
  uppercase Crockford base32 ULID (`[0-9A-HJKMNP-TV-Z]{26}`), for example
  `spc_01ARZ3NDEKTSV4RRFFQ69G5FAV`.
- **Where:** `SkillRef.name`, `SkillPolicy.tools`, `act.name`, control
  targets, `allowed_tools`, `PendingAction.tool`, and the bundle path (one
  segment, `/` as `%2F`, §3.2).
- **The name is not part of skill hash v1** (§4.5 hashes only the manifest),
  so the fixtures are unchanged.
- **Model-facing aliases** are the runtime's concern (§12.3); the contract
  carries only qualified names.

## 12d. Tool connections: the person's own access first

Decided by the product owner first-hand (2026-12-16, §8 item 4): a tool acts
with **the person's own access** wherever the service allows it. Each
person's tokens, for outside and inside services, are kept in the
runtime's OpenBao. A static key is the last resort.

### 12d.1 Modes

Each connection has one `auth_mode`: the **first** of these that the service
supports.

| Order | `auth_mode` | How the broker gets a credential for a call |
|---|---|---|
| (a) | `token_exchange` | an exchange at the IdP from the person's IdP token, with the grant named by `exchange_grant` (§12d.1a) |
| (b) | `person_consent` | the person consents once; the broker keeps their refresh token in the vault and refreshes it |
| (c) | `id_jag` | Identity Assertion JWT Authorization Grant (Cross-App Access), when the IdP supports it, from the person's IdP token |
| (d) | `static_key` | one key for everyone: a **shared identity** fallback, labelled as such on the connection, in run details, on approval cards and in audit |

- **Exchange grants (§12d.1a, erratum E-1).** `token_exchange` and
  `id_jag` use the grant named in the descriptor's `exchange_grant`, which
  is immutable like the other provider fields (§12d.3):
  - `jwt_bearer` (RFC 7523 JWT authorization grant): the **default and
    recommended** grant. The broker sends a signed assertion for the
    person; the IdP answers with its own token for that person. Constraints:
    the assertion's `iss` is a URL, it carries a `jti`, its `aud` is exactly
    the IdP's token endpoint or issuer, and each assertion is single-use, so
    the broker mints one per exchange.
  - `token_exchange` (RFC 8693): only for an IdP that refuses unlinked
    subjects (the probe below).
  - **Connect-time probe.** Before a connection with either grant becomes
    usable, and again on every new descriptor version for it, the broker
    sends an assertion for a deliberately **unlinked**, random opaque `sub`.
    The IdP must **refuse** it. If the IdP accepts it (by creating or
    linking a user), the connection is refused with
    `idp_links_unknown_subjects` and stays unusable. The probe's `sub` is
    never reused and never names a real person.
  - **No preview features.** Kin and the runtime never require an IdP's
    preview, experimental or deprecated features (for example Keycloak's
    token-exchange V1 or `admin-fine-grained-authz:v1`). An IdP that needs
    them for a grant is unsupported for that grant.
- **The inbound token is never passed through** to a tool (MCP
  authorization specification). A tool gets a token minted for it.
- **The person** is the run's `sub`; under a standing grant, the person who
  granted it (§12.8).
- **PKCE is required** for every flow through §12d.4 (S256 only). A provider
  without PKCE cannot be used for `person_consent`, nor as the IdP behind
  `token_exchange` or `id_jag`.
- **Client authentication** at the provider: `private_key_jwt` (RFC 7523)
  where the provider supports it, so no shared secret exists; otherwise a
  client secret at the static path (§12d.2).
- **Inside services** (the organisation's own APIs behind the IdP) use the
  same consent flow (§12d.4) to capture the person's IdP refresh token with
  `offline_access`, stored under the tenant's **IdP connection** (a
  connection of its own, named by `idp_connection_id` on the connections
  that use it). `token_exchange` and `id_jag` start from it. Kin does not
  keep the sign-in IdP token. Because this is the most powerful token
  stored (it can mint for every inside service):
  - its scopes are only `offline_access` plus what the exchange needs;
  - it is **sender-constrained** (DPoP, RFC 9449, or mTLS-bound, RFC 8705)
    where the IdP supports it;
  - the IdP connection's `max_idle_days` defaults to **30**;
  - revoking it at the IdP is part of disconnect and erasure (§12d.5).

### 12d.2 Where credentials live

- **The broker** is the runtime's credential service, an `ext_authz`
  service beside agentgateway. It is the only reader of the vault, and it
  writes too (it refreshes tokens).
- **Names (runtime-internal, issuer-scoped; changed 2026-12-18 before R7 was
  built, so no data moves).** No vault path or key name carries a raw tenant
  or person id, or an app's name:
  - `<ak>` is the **app key** of the issuer: `ap_` + the first 32 lowercase
    hex characters of `sha256(u32(len("issuer")) ‖ "issuer" ‖ u32(len(iss))
    ‖ iss)`, in the same form as `<tk>`. Pattern `^ap_[0-9a-f]{32}$`.
  - `<tk>` is the **tenancy key** of (issuer, tenant): `tn_` + the first 32
    lowercase hex characters of `sha256(u32(len("tenant")) ‖ "tenant" ‖
    u32(len(iss)) ‖ iss ‖ u32(len(tenant)) ‖ tenant)`, each `u32` a 4-byte
    big-endian byte length of the UTF-8 string that follows; it already
    separates issuers (§16). Pattern `^tn_[0-9a-f]{32}$`.
  - `<pk>` is the **person key** of (tenancy key, person): `ps_` + the first
    32 lowercase hex characters of `sha256(u32 ‖ "person" ‖ u32 ‖ <tk> ‖ u32 ‖
    sub)` in the same form, where `<tk>` enters **as its `tn_…` string** (35
    ASCII bytes) and `sub` is the message token's `sub`. Pattern
    `^ps_[0-9a-f]{32}$`.
  - `<connection_id>` stays as signed (`^con_[0-9A-HJKMNP-TV-Z]{26}$`): an
    opaque id that names no person or tenant.
  - Every segment is therefore `[A-Za-z0-9_]` only: a valid OpenBao mount
    path, KV path segment and transit key name, with no escaping.
  - **Vectors:** `iss` `https://app.example` → `ap_a19e7fc2f7eb21481bfea13241e9b5f7`;
    with `tenant` `org_01J9Z8K3M4N5P6Q7R8S9T0V1W2` →
    `tn_286f1fbf3d4b24511bf36531fa04132a`; with `sub`
    `usr_01J9Z8K3M4N5P6Q7R8S9T0V1W3` → `ps_260cd3512ac15ff5c81a8b61464502f8`.
    File: `conformance/key-vectors.json`; `reference/check_keys.py`
    reproduces it (KEY-1).
  - The app computes `<ak>` and `<tk>` itself (it knows its `iss` and
    `tenant`) to write a connection secret, before it sends the descriptor
    (§12d.3). The runtime derives them from the verified issuer entry and
    token, never from a path the app sends.
- **Layout:** one KV v2 mount **per app**, at `conn/<ak>`. Inside it, each
  tenancy is a path prefix `<tk>/`:
  - `<tk>/<connection_id>`: the connection's own secret: the static key
    (`static_key`), or the broker's OAuth client secret at the provider when
    `private_key_jwt` is not available. On the API this is
    `conn/<ak>/data/<tk>/<connection_id>` (KV v2 puts `data/` and
    `metadata/` after the mount). **The app is write-only here.** Kin's
    events hold only the path and the KV version.
  - `<tk>/<connection_id>/<pk>`: the person's token (refresh token and
    current access token), active or pending (§12d.4). **No app touches
    these;** only the broker reads and writes them.
- **Why one mount per app, not per tenancy** (changed 2026-12-18; the earlier
  text had one mount per tenant). The app writes a connection's secret
  **before** it sends the descriptor (§12d.3, §12d.6), so the mount must exist
  before the runtime has seen anything from that tenancy. A per-app mount can
  be created ahead of time, when the issuer entry is applied; a per-tenancy
  mount could only be created on first use, which the write-first order rules
  out. Offboarding a tenancy deletes its prefix instead of a mount (below).
- **Who creates what.** The runtime operator, through `artctl issuers
  apply` for an entry with the `connections` capability (and before the
  entry becomes effective), creates the `conn/<ak>` mount, the app's policy
  below and the binding of that policy to the app's client certificate
  (`client_cert_sha256` of the entry, cert auth per runtime deployment).
  `<ak>` is derived from the entry's `iss`, **never from anything the app
  sends**. Removing the capability or the entry removes the binding; the
  mount's data follows the §12d.5 rules.
- **The app's policy, exactly** (one per app, nothing else):

  ```
  path "conn/<ak>/data/+/+"     { capabilities = ["create", "update", "delete"] }
  path "conn/<ak>/metadata/+/+" { capabilities = ["delete"] }
  ```

  - `+` matches exactly one segment, so `+/+` is `<tk>/<connection_id>`
    and never `<tk>/<connection_id>/<pk>`: the app cannot reach a person's
    entry. A `*` glob is never used: it would match person entries too.
  - No `read`, no `list`, no `patch`, no transit, no `sys/`; `metadata`
    only for `delete` (removing every version when the app deletes a
    connection).
  - The policy names the app's own `<ak>` literally; no app policy has a
    wildcard in the `<ak>` segment, so it never reaches another app's
    `conn/<ak'>`.
- **Within its own mount, an app reaches every one of its tenancies:** it can
  overwrite or delete the connection secret of any `<tk>` under its `<ak>`.
  That is accepted: the app already signs commands for all its tenants, so
  the policy gives it nothing it could not do anyway. It still never reaches
  a person entry or another app's mount.
- **Confinement rests only on the certificate binding.** The `<ak>`, `<tk>`
  and `<pk>` recipes are public (anyone who knows an `iss` can compute
  `<ak>`); they are names, not secrets. What keeps an app inside `conn/<ak>`
  is that its OpenBao identity, bound to its pinned client certificate, holds
  only the policy above (VLT-4).
- **Encrypted per person.** Each person's entries are encrypted with a
  **per-person transit key** (`conn-<ak>-<tk>-<pk>`: 112 characters,
  `[a-z0-9_-]` only, starting and ending with an alphanumeric, which matches
  OpenBao's name pattern `\w(([\w-.]+)?\w)?`; that pattern sets no length
  limit, so the name is not shortened, and the R7 build proves it against a
  real OpenBao in VLT-4) before they are
  written. Destroying that key makes all of the person's tokens unreadable,
  not only one KV entry. **Kin's OpenBao identity has no transit policy at
  all**, so it can neither decrypt nor use these keys.
- **Live copies** of a person's tokens (the sealed revocation queue, any
  in-memory access-token cache) are sealed under, or flushed with, that
  person's key, so destroying the key reaches them too.
- **Minimal scopes per connection**, from the descriptor; the administrator
  sees them when connecting.
- **Maximum lifetime.** A person's token not used for `max_idle_days`
  (default 90; 30 for an IdP connection) is revoked and deleted; the person
  reconnects.
- **Every mint is audited**: each time the broker obtains or injects a
  credential for a call, with Kin's opaque person id, the connection, the
  tool and the run; never token material.
- **The runtime reads only at egress.** A credential never reaches a model's
  context, a sandbox, a log, an event or a durable journal.

### 12d.3 Connection descriptors

Kin pushes a **connection descriptor** (`typ: app-connection+jwt`, ES256,
`app.connections.v1.ConnectionDescriptorClaims`) to the runtime's
`ConnectionService.PutConnection` (mTLS as defence in depth), through an
outbox that re-signs until it gets `applied` or `stale`. It carries
`tenant`, `connection_id`, a strictly increasing `version`, `state`
(`active` | `removed`), the MCP `endpoint`, `auth_mode`, `scopes`,
`context_keys` (§12e), `max_idle_days`, `idp_connection_id`, the provider's
`issuer` and its authorization, token and revocation endpoints, the
broker's `client_id`, `shared` (true for `static_key`), `operator`
(`outside` | `runtime` | `kin`, §12e), `secret_version` (below), and `jti`,
`iat`, `exp` (≤ 300 s).

- **`secret_version`.** Every Kin write of the connection's secret at
  `conn/<ak>` entry `<tk>/<connection_id>` carries Kin's own strictly increasing
  counter, stored inside the entry beside the secret and recorded by Kin;
  Kin then sends a descriptor version with the same `secret_version` (the
  descriptor carries it because it is the app-signed object the sweep
  replays, §12d.6). Kin writes the secret before the descriptor. The broker
  uses the secret only when the entry's number is **at least** the
  descriptor's; otherwise the connection is **unusable** (its tools answer
  `unavailable`) and the broker reports it (§12d.6). A counter of Kin's own,
  not the KV version, because a restored KV store would reuse version
  numbers. A
version at or below the stored one is `stale`. `removed` deletes and
revokes every person's token of the connection.

The descriptor decides where tokens go, so it may not move them:

- **Immutable** for a `connection_id`: `authorization_endpoint`,
  `token_endpoint`, `revocation_endpoint`, `issuer`, `idp_connection_id`,
  `operator`, `exchange_grant`, and the **host** of `endpoint` (its path may change). A
  version that changes any of them is refused (`invalid_argument`).
  Changing provider means a new connection and new consent.
- **`scopes` may only shrink** on update. Widening them needs a new
  connection, or new consent by each person.
- **`operator` is checked against the deployment.** The broker accepts
  `operator: runtime` only for an `endpoint` host on the runtime's
  configured list of runtime-operated MCP hosts, and `operator: kin` only for
  a host on its configured list of Kin-operated hosts. Otherwise
  `PutConnection` answers `invalid_argument`. If a host later leaves that
  list, the broker treats the connection as `outside` from then on (pairwise
  `sub`, trimmed claims, §12e). So a mislabelled outside service never gets
  full ids.
- **No private addresses.** Every endpoint is `https`. The broker refuses
  private, loopback, link-local and unspecified addresses (IPv4 and IPv6,
  including mapped forms) **at `PutConnection`** (for IP literals and for
  each address the host resolves to then) and **again at every use** (the
  start of a consent flow, every token, revocation and MCP call), after DNS
  resolution, connecting to the address it checked (no re-resolution in
  between).

### 12d.4 Consent flow

1. **Intent.** Kin's UI starts the flow for the signed-in person by sending
   the browser, with a form POST (never a URL query), to the broker's
   `/connect/start` with an app-signed **connect intent** (`typ:
   app-connect+jwt`, ES256, `app.connections.v1.ConnectIntentClaims`):
   `iss`, `aud` (the deployment), `tenant`, `person`, `connection_id`,
   requested `scopes` (⊆ the descriptor's), a `nonce` (128 to 256 random
   bits), a single-use `jti`, `iat` and `exp` (≤ 10 minutes). Kin records the
   intent's `jti` against the Kin session that asked for it.
2. **Origin check.** The broker accepts the POST only when `Origin` equals
   Kin's origin, configured per issuer (and, where sent, `Sec-Fetch-Site`
   is `same-site` or `same-origin`). Otherwise it answers 403. This stops a
   cross-site auto-submit of someone else's intent.
3. **PKCE and state at the broker.** The broker verifies the intent (§2.7
   rules, signature, `typ`, `aud`, `jti` unused), then **generates the PKCE
   pair itself** (S256 only), keeps the verifier bound to the intent, sets a
   host-only, `Secure`, `HttpOnly`, `SameSite=Lax` cookie bound to the
   nonce, and sends the browser to the provider's authorization endpoint
   with the `code_challenge`, the scopes, `state = nonce`,
   **`response_mode=query`**, and the connection's own redirect URI
   **`/callback/<connection_id>`**. The intent carries no challenge.
4. **Callback.** `/callback/<connection_id>` accepts a code only by a
   top-level GET (`response_mode=query`; a `form_post` response is
   refused), with a `state` that names a verified, unused, unexpired intent
   **for that connection**, and the matching cookie. Where the provider
   sends the RFC 9207 `iss` parameter, it must equal the descriptor's
   `issuer`. The redirect URI per connection and the `iss` check defend
   against mix-up attacks. The intent is then spent.
5. **Pending token.** The broker redeems the code with its verifier, deletes
   the verifier, and stores the token as **pending**: sealed under the
   person's key, not usable by any call, and deleted and revoked after **10
   minutes** if not confirmed.
6. **Return and session check at Kin.** The broker sends the browser back to
   Kin's return URL, fixed per issuer in the broker's configuration (never
   taken from the request), with the intent's `jti` (never the `nonce`).
   Kin's return page
   checks, on its own site, that the browser's Kin session is the one that
   asked for that intent (step 1) and belongs to the intent's `person`.
7. **Confirm.** Kin then calls the broker's
   `ConnectionService.ConfirmConnect` with an app-signed **connect confirm**
   (`typ: app-connect-confirm+jwt`, ES256,
   `app.connections.v1.ConnectConfirmClaims`: `iss`, `aud`, `tenant`,
   `intent` = the intent's `jti`, `person` = Kin's session person,
   `decision` `confirm` or `discard`, `jti`, `iat`, `exp` ≤ 300 s), over mTLS
   like every other Kin-to-runtime command. The broker checks that `person`
   equals the intent's person. On `confirm` it activates the token; on
   `discard`, or a mismatch, it deletes and revokes it. Kin sends `discard`
   whenever its session check fails. A second confirm or discard for the
   same intent finds no pending token and is answered `stale`; it changes
   nothing.
8. **Report.** After `confirm`, the broker reports
   `ReportConnectCompleted{person, connection_id, scopes_granted,
   expires_at}` to Kin (`app.connections.v1.ConnectReports`) with a
   **connect call token** (`typ: runtime-connect-call+jwt`: `iss`, `app` (§2.5), `aud` =
   the app's `connections` capability audience (Kin's: `kin-files`), `tenant`, `intent` = the intent's `jti`, `act` runtime,
   `scope` `connect.report`, `jti`, `iat`, `exp` ≤ 60 s), from its outbox
   until Kin answers. Kin checks that the intent is one it signed for that
   tenant and deployment, that person and connection match, and that the
   report is within the intent's `exp` plus 24 hours. Kin is idempotent by
   the intent's `jti`; other content answers `already_reported_differently`.
   A refused or failed consent stores nothing and returns to Kin with an
   error code.

**Kin never sees an authorization code or a token.** Steps 2, 6 and 7 bind
the token to the person whose Kin session started the flow (RFC 9700 §4.7,
CSRF on account linking): a valid intent alone is not enough.

**Why `kin-files` for `connect.report` (Kin's choice):** it is the Kin audience that
accepts **run-less** `runtime` tokens bound to a Kin-issued object (the job,
§12b), with the checks "issued by Kin to this tenant and deployment, still
open, within its window". A connect flow is the same shape. `kin-agents` is
bound to runs through the `mjti` (§2.9).

### 12d.5 Disconnect, erasure and offboarding

- **Disconnect** is an app-signed command, so it is in the app's command log
  (§12d.6): a `app-control+jwt` with `action: disconnect` and `target:
  {kind: "person", person, connection_id}`, under the §10 rules (`seq` per
  target, outbox, 300 s life, `applied | stale`). A whole connection is
  disconnected by a `removed` descriptor (§12d.3). Either way the broker
  deletes the entry **and** revokes the token at the provider (RFC 7009
  where supported), retrying the revocation best-effort for up to 24 hours
  from a queue sealed under the person's key. Every attempt is audited.
  Disconnecting the IdP connection also revokes the IdP refresh token. A
  later consent for the same person and connection is a new connect flow;
  no command lifts a disconnect.
- **Erasure of a person:** an app-signed `app-control+jwt` with `action:
  erase_subject` and `target: {kind: "person", person}` in the command's
  `tenant`, under the §10 rules (`seq` per target, outbox, 300 s life,
  `applied | stale`). The broker:
  1. revokes the person's tokens at the providers, the IdP refresh token
     included, best-effort for **at most 5 minutes**; a revocation still
     failing then is **abandoned and audited**, and never retried after the
     key is gone;
  2. deletes the entries and flushes live copies;
  3. **destroys the person's transit key**;
  4. answers `applied`, only now. The answer is asynchronous to delivery, so
     the command's 300 s life does not limit the 5 minutes.

  Nothing lifts an erasure. Runs and threads of the person are Kin's to
  shred (§12.7).
- **Offboarding a tenant:** Kin deletes its connections and sends a
  app-signed `app-control+jwt` with `action: offboard_tenant` and `target:
  {kind: "tenant"}`. KV v2 has no recursive delete, so this is several
  steps, in this order, each idempotent on retry (a crash at any point is
  finished by the next attempt, OFF-1):
  1. **Destroy the transit keys first.** The runtime lists the transit keys
     whose name starts with `conn-<ak>-<tk>-` (found from the transit
     listing, **not** from KV paths, so a person entry already deleted
     cannot leave its key behind) and destroys each one, then destroys the
     tenant key (§12.7). From here every person token and every thread, run
     and person key of the tenant is unreadable.
  2. **Delete the entries.** It repeats `LIST conn/<ak>/metadata/<tk>/`
     (recursing into each listed folder) and deletes each listed entry
     through `metadata` (all versions), until the listing is empty.
  3. **Answer `applied` only after a final, empty LIST** under `<tk>/` and an
     empty transit listing for the prefix. Until then the command is not
     applied and the app's outbox retries it.
  The connection secrets at `<tk>/<connection_id>` are **not**
  transit-encrypted (the app writes them as they are), so deleting them is
  their only erasure; the final empty LIST is what proves it.
- **Unavailable.** If OpenBao or the provider is unreachable, the tool
  answers `unavailable` as a tool result; nothing falls back to another
  credential or mode.
- **Operations.** The runtime side owns HA, backup and restore for this
  OpenBao, which is stateful and critical (§12d.6).

### 12d.6 Backups and the post-restore sweep

A restore must not bring back anything Kin has destroyed or revoked.

- **Retention.** The runtime's OpenBao backups (raft snapshots), and the
  backups of the object store and journal holding sealed content, are kept
  for at most **30 days**.
- **The sweep replays every Kin command.** After a restore, before the
  restored runtime serves anything (no run, no tool call, no broker request,
  no answer to Kin other than to the sweep), it calls Kin's
  `app.threads.v1.CommandLog.ListCommandsSince(since)` with `since` = the
  backup's time minus one hour, page by page. Kin returns, oldest decision
  first:
  - every **control command**: `stop`, `resume`, `cancel_run`, `shred`,
    `erase_subject`, `disconnect`, `offboard_tenant`;
  - the **latest connection descriptor** of each connection (so a `removed`
    connection or a scope shrink is back in force);
  - the **latest settings document** of each thread (so a tightening is
    back in force; a thread the restored runtime does not hold is skipped,
    and Kin re-creates it on its next message, as today).
- **Exactly what was addressed here.** Kin returns exactly the commands it
  originally signed with `aud` = this deployment, the one named by the sync
  call token's `iss` (authenticated through Kin's pinned JWKS for that
  deployment), and nothing for tenants, threads, persons or connections at
  another deployment. A deployment learns only opaque ids it already held.
- **Re-signed, without reasons.** Each command is freshly re-signed (same
  `seq`, `decided` or `version`; new `jti`, `iat` and `exp`). In this list
  every control command carries an **empty `reason`**: free text could name
  a person or a request, and the list is public-sensitivity. A replayed stop
  shows the person a generic "stopped by Kin".
- **Idempotent.** The runtime applies each command by the usual rules:
  `seq` per target for controls (§10), `version` per connection for
  descriptors (§12d.3), `settings_version` per thread (§2.8). A command the
  restored store already has, or one older than what it holds, is `stale`
  and changes nothing; the newest decision per target wins.
- **Not replayed**, because the restore lost the state they act on, and
  each heals on its own: approval commands (a held run lost in the restore
  answers `continuation_expired`); connect confirms (a pending or new token
  lost in the restore means the person connects again); job documents
  (Kin's job record retries or ends the job, §12b).
- **Its token** is a **sync call token** (`typ: runtime-sync-call+jwt`:
  `iss`, `app` (§2.5), `aud` = the app's `restore` capability audience (Kin's: `kin-files`),
  `act` runtime, `scope` **`commands.sync`**, `jti`, `iat`, `exp` ≤ 60 s).
  It names no tenant. Kin chose `kin-files` for the same
  reason as `connect.report` (§12d.4): it is the audience for run-less
  `runtime` calls, and this one is bound to the deployment itself.
- **Closed until done.** If Kin is unreachable, or a page fails, the
  restored runtime keeps serving nothing and retries (fail closed). It opens
  only after the last page has been applied.
- **Kin's secrets are not replayed** (Kin is write-only and keeps no copy).
  After the sweep, each connection whose stored secret is older than the
  replayed descriptor's `secret_version` (§12d.3), or missing, is
  **unusable** until an administrator re-enters the credentials. The broker
  calls Kin's `app.connections.v1.ConnectReports.ReportSecretOutdated`
  (sync call token, scope `connections.report`, from its outbox), and Kin's
  UI shows the connection as **"re-enter credentials"**. Re-entering writes
  a higher `secret_version` and a new descriptor version, and the
  connection is usable again.
- **No old signatures after reopening.** The restored replay store
  (§2.4) is older than the restore, so `jti`s used after the backup could be
  accepted again. So, once reopened, the runtime **refuses every app-signed
  object whose `iat` is earlier than the moment it reopened** (no leeway),
  except the commands it received through `ListCommandsSince`. Message
  tokens in flight are refused, and Kin resends with fresh tokens; outbox
  commands are re-signed with a fresh `iat` anyway; a person in the middle
  of a consent flow starts it again.
- **Restored pending connect tokens.** On opening, the broker deletes and
  revokes (best-effort) every restored pending connect token (§12d.4) older
  than 10 minutes.
- **Kin keeps the command log** for at least **31 days** (backups ≤ 30).
- **The runtime's own commands** (operator `artctl` stops and destructions)
  are replayed from the runtime's audit log, which is kept outside the
  restored stores.

## 12e. Context for tools

Decided by the product owner first-hand (2026-12-16): context reaches tools
both per thread and per message.

- **Two sources, both derived by Kin:**
  - `ctx` in the **thread settings** (§2.3): per-thread values, for example
    the space's project or matter id. A change applies from the next run.
  - `ctx` in the **message token** (§2.4): per-run values, derived **only
    from the run's focus refs** (the document, section or file the person is
    working on), never from free input in the UI.
  - When both set a key, **the message value wins**.
- **Bounds:** at most 16 keys; key `^[a-z][a-z0-9_]{0,31}$`; value
  `^[A-Za-z0-9._:-]{1,128}$`; at most 768 bytes as compact JSON. **Opaque
  ids only**, never personal data (no names, emails or free text). In the
  JSON payload `ctx` is an object `{key: value}`; the typed views list
  `ContextEntry {key, value}` because Kin's generator has no map rules. The
  keys `tenant`, `space`, `thread`, `mjti`, `agent` and `grant` are
  **reserved** for the claims below: `ctx` may not use them, and
  `context_keys` may list them.
- **The tool context token.** For each call to a connected tool, the runtime
  mints a `runtime-tool-context+jwt` (EdDSA, ≤ 60 s;
  `app.threads.v1.ToolContextClaims`), with `iss` the deployment id, `aud`
  the connection's qualified name (`mcp/con_<id>`), `act {kind: "tool",
  name}`, `jti`, `iat`, `exp`, and, by the descriptor's `operator`:

  | Claim | `operator` `runtime` or `kin` | `operator` `outside` |
  |---|---|---|
  | `sub` | the run's person | a **pairwise** id (below) |
  | `tenant`, `space`, `thread`, `mjti`, `agent`, `grant` | all, when set | only those listed in `context_keys` |
  | `ctx` | filtered by `context_keys` | filtered by `context_keys` |

  agentgateway sends it as the **`Agent-Context`** header beside
  `Authorization`.
- **The pairwise `sub`** for an outside service, as in OIDC pairwise
  subjects: `"pw_" + base64url-without-padding(HMAC-SHA256(K_tenant,
  UTF-8(connection_id) ‖ 0x00 ‖ UTF-8(person)))`, 46 characters. `K_tenant`
  is a per-tenant HMAC key in the runtime's OpenBao (transit, `hmac` only,
  never exported), destroyed with the tenant key. The same person gets a
  different, stable id at each connection, and two connections cannot join
  their ids.
- **`K_tenant` is never rotated.** The HMAC always uses key version 1;
  rotating would change every outside id and break the outside services'
  records.
- **If `K_tenant` is compromised**, that is a **tenant re-key event**:
  1. the runtime's operator creates a new HMAC key for the tenant under a new
     name, and destroys the old one;
  2. Kin removes each outside connection of the tenant (a `removed`
     descriptor, which revokes every person's token) and creates it again
     under a new `connection_id`;
  3. each person reconsents;
  4. the administrator tells each outside service that the tenant's ids
     have changed.

  The old ids then point at no one.
- **Not a credential for Kin.** **Kin never accepts a
  `runtime-tool-context+jwt` as authorisation**: Kin APIs take only the call
  tokens of §2.5, and `typ` keeps the two apart. The tool context token is a
  hint for outside and runtime tools; a runtime-operated tool may use it to
  know who it serves, behind the gateway's own authentication.
- **The model never sees or sets `ctx`**: it is not in the prompt or in tool
  arguments, and a tool argument cannot change it.
- **Outside services get no context token by default.** The administrator
  opts in by listing `context_keys` on the connection, and sees those keys.
- **Kin's data tools treat `ctx` as a hint, never as authorisation**: Kin's
  live decision (§2.10) is unchanged by it.
- **Tools must not log `ctx` values together with person identifiers.**
- **Token size.** See §2.1: a realistic message token with 6 `ctx` keys is
  1,172 bytes, so the cap is 2 KiB. It fits common header limits: nginx
  allows 8 KiB per header line by default (`large_client_header_buffers`),
  Node.js 16 KiB of headers in total (`--max-http-header-size`; many MCP
  servers run on Node), and Envoy 60 KiB (`max_request_headers_kb`). So
  `Agent-Context` (≤ 2 KiB) plus a provider's `Authorization` token (often 1
  to 4 KiB) fits all three. The cap is not raised further.

## 12f. Tool tokens (change TG-2)

The tool tokens are contract objects on the §2.5 call-token model, because app tool servers verify them. toolgw, the runtime's MCP tool gateway, forwards them to an app's `tools` endpoint (§2.2, change TG-1); see the toolgw design `docs/specs/2026-12-18-toolgw-design.md`.

### 12f.1 The tool call token

One per `tools/call`:

| Claim | Value |
|---|---|
| header `typ`, `alg`, `kid` | `runtime-tool+jwt`, `EdDSA`, a key from the runtime JWKS |
| `iss` | the runtime's deployment id (the thread's deployment) |
| `aud` | the app's `tools` audience (or, for a `runtime_token` provider, the provider's name; toolgw design `docs/specs/2026-12-18-toolgw-design.md` §4.2) |
| `app` | as defined in §2.5 (the issuer's app key; change A-1) |
| `sub` | the run's person, whom the app authorises in `tenant` and `space` |
| `tenant`, `space`, `thread` | copied from the run, as §2.5 |
| `mjti` | the run's binding (§2.9) |
| `agent`, `grant` | copied from the run's message token, as §2.5; absent when it has none (§2.10, §12.8) |
| `act` | `{"kind": "tool", "name": "app/<tool>"}` (§2.6; the qualified name, `<provider>/<tool>` for a provider) |
| `scope` | exactly the **bare upstream tool name** as the app lists it (no `app_` or provider prefix) |
| `args` | the **action hash v1** (§9.1) over `{"v": 1, "tool": <act.name>, "arguments": <the call's arguments object>}` |
| `approval` | the approval id, present exactly when the policy required an approval for this call |
| `label` | the run's label in the §3.1 encoding: `{"level": …, "compartments": [sorted]}` |
| `jti` | unique; **single use at the app** per `tools/call` |
| `iat`, `exp` | `exp − iat` ≤ 60 s; no `nbf` |

### 12f.2 The list token

For `tools/list` only: an app+tenant service token with its own header `typ` **`runtime-tool-list+jwt`** (so `typ` separates the two tokens, §2.7) and exactly the claims `iss`, `aud` (the app's `tools` audience), `app` (as defined in §2.5), `tenant`, `act {"kind": "runtime", "name": "toolgw"}`, `scope` `tools/list`, `jti`, `iat`, `exp` ≤ 60 s. No `sub`, `space`, `thread`, `mjti`, `agent`, `grant`, `label`, `args` or `approval`. The app answers with its **static, tenant-wide catalogue** (no person content); every gate is applied at call time.

### 12f.3 What the app checks

On every request:
- **method bound to token kind:** `tools/list` requires `typ` `runtime-tool-list+jwt`, `act {"kind": "runtime", "name": "toolgw"}`, `scope` `tools/list`, and **no** `sub` or `mjti`; `tools/call` requires `typ` `runtime-tool+jwt` and `act.kind` `tool`; **any other MCP method is refused**. This binding, not the `/` in names, is what keeps the two tokens apart. A `runtime-call+jwt` is refused here, and both tool `typ`s are refused at every §2.5 endpoint;
- the signature against the runtime JWKS **pinned per deployment id from the app's own configuration**, never from the token; one refetch on an unknown `kid`, then refused;
- `iss` equals the deployment the app created the thread at (the list token: a deployment the app uses for that tenant);
- `aud` is its `tools` audience and `app` is its own key;
- the §2.7 rules: ±60 s leeway, lifetime from `iat`, maximum 60 s;
- `jti` unused (kept until `exp` plus the leeway), then recorded; **for the list token too**;
- on `tools/list`: `tenant` is a known, not suspended tenant of this app (otherwise refused);
- `scope` equals the called tool's name in the JSON-RPC request;
- `args` equals its own recomputation over the received arguments;
- `mjti` names a run of a thread that has not ended (§2.9); `agent` and `grant` per §2.10 and §12.8;
- `sub` has the right to the tool in `tenant` and `space`;
- the tool's maximum sensitivity covers `label` (§3.1), otherwise refused;
- `approval`, when the app's policy for the tool requires one, names a decided approval for this run and action hash;
- **results** come back labelled per §11.2 (each item carries a `SensitivityLabel`; the runtime raises the run's label by the join).

### 12f.4 What toolgw forwards

The token unchanged and the JSON-RPC request unchanged (it reads only `method` and `params.name`; the `arguments` bytes are forwarded as received), so the app's `args` recomputation matches. toolgw holds no signing key (toolgw design `docs/specs/2026-12-18-toolgw-design.md` §5).

## 13. Kin obligations

- **`service_caller` access mode** in `(kin.method).access`, for example
  `ServiceCaller service_caller = 9 { string audience; repeated string scopes; }`,
  accepted by the generator's exactly-one rule and shown in the reference and
  OpenAPI. The RPCs in this contract then declare it.
- **A runtime call-token verifier** on a separate listener (§3.4): EdDSA, JWKS
  pinned per deployment id from configuration, `typ`, `aud`, scope against the
  method, lifetime from `iat`, ±60 s leeway, the `act` table (§2.6), the
  thread check and the run binding (§2.9); refusals mapped to the declared
  `unauthenticated` value; the audit line of §2.10.
- **POST only** on that listener, asserted by a test.
- **The message-token record and the per-run ACTIVE record** (§2.9), with
  the run's maximum life taken as the smaller of the value at issue and the
  current one.
- **The settings outbox** with retry until acknowledged (§2.8).
- **Signing of watch tokens** (`app-watch+jwt`, §2.2) for each `WatchRun` it
  opens: a fresh `jti`, `exp − iat` ≤ 60 s.
- **Signing** of settings documents, message tokens, approval and control
  commands with deployment-bound `aud` (§2.2); the approval inbox, shown only
  to approvers cleared for the run's label, and the live approver decision,
  checked again before every re-signing (§9).
- **One `jti` space per issuer.** Every Kin-signed token and command carries a
  random 128-bit `jti`, unique across **all** such types from one issuer: the
  message token (`app-message+jwt`), a control command (`app-control+jwt`), an
  approval command (`app-approval+jwt`), the connect intent
  (`app-connect+jwt`), the connect confirm (`app-connect-confirm+jwt`), the
  connection descriptor (`app-connection+jwt`), the job document
  (`app-job+jwt`) and the watch token (`app-watch+jwt`). The runtime's replay store can then key them as
  `app:<iss>:<jti>` without the type, and a `jti` used by one type is refused
  for any other (erratum E-2). The settings document carries no jti; it is
  ordered by settings_version (§2.8).
- **Controls** (§10): a `seq` per `(tenant, target)` allocated at decision
  time, `decided`, an outbox that re-signs until acknowledged, and Kin's
  own stops enforced at once on its side. `seq` comes from a database
  counter per `(tenant, target)`, written in the same transaction as the
  decision and its outbox entry; never a per-node counter, a clock or an
  in-memory value. Kin counts `stale` answers as a metric so reordering is
  visible. A `stale` for the outbox entry's own `seq` (a re-signed copy) is
  success: the command is in effect, and the entry ends as delivered, not as
  superseded (Change P-4).
- **Unicode** (§4.1): a 16.0.0 general-category table (for example
  `unicode-general-category = "=1.1.0"` as a named, audited dependency, or a
  generated table); a simple-fold table generated from the vendored
  `CaseFolding-16.0.0.txt` (C + S), checked in and covered by the drift check;
  a test asserting each Unicode crate's `UNICODE_VERSION`; and
  `fixtures/expected.json` with all fixtures in Kin's test suite.

- **Draft 5 additions:**
  - the `kin-agents`, `kin-memory` and `kin-files` audiences with the `act`
    table (§2.6), and the job call token (§2.5);
  - the read set, recorded before anything is served (§12.4), and the
    continuation's `mjti` linked to the previous run's (§9a): when Kin
    issues a continuation's message token it records the link to the
    previous run, and serves `GetRunContext` resume mode only for a request
    whose `resume.prev_run_id` matches that recorded link (defence in depth);
  - `LandRun` idempotent by `run_id`, with `pending` after 10 s (§12.5);
  - signing `app-job+jwt`, edge links bound to the `job_id`, the job outbox,
    and `ReportJobResult` idempotent by `job_id` (§12b);
  - routing the bundle path on the raw segment, so `%2F` is never turned into
    a path separator before matching (§3.2);
  - `approval_hold_seconds` at least as long as Kin holds the approval card
    (§9a);
  - `ShredThread` and `ShredRun` through the control-command rules (§12.7);
  - write-only credentials in the runtime's OpenBao (§12d).
- **Draft 6 additions:**
  - **the edge's grant rules** (§12.5 (a) to (e)): unique prefixes bound to
    an `mjti` or `job_id`, the suffix rule, `409` on an existing key,
    `max_objects` and `max_bytes` on the bytes received, and the blob check on
    `LandRun` and `ReportJobResult` with an identical `blob_not_found`;
  - **the landing and signal window** (§2.9): `run.land`,
    `run.transcript_grant` and `run.signal` accepted until
    `max(maximum life, held_until) + 24 hours`; `run.land` and
    `run.transcript_grant` never for a cancelled run, none for a shredded run;
  - **signals** (§17): keyed by the call token's `mjti`, deduplicated on
    (deployment, run, `signal_id`) **checked before seq** (a known
    `signal_id` is always `DUPLICATE`), `signal_id`s kept for the §2.9
    window, seq compared as "greater than last applied", `action_hash` recomputed over the signal's own tool and
    arguments;
  - **resume mode** of `GetRunContext` with the live re-check and
    `context_revoked` (§9a), and `ShredRun` plus withdrawing the card when an
    erasure reaches a held run's read set;
  - **the job record** (§12b): issuing tenant, target deployment, open or
    cancelled, and the reporting window;
  - **labels on landing:** Kin stores `max(reported label, join of the read
    set's labels)` for answers and artifacts, and never trusts a lower one;
  - **the read set at every hand-out** (Kin's design §8.2): a memory,
    summary or pinned entry is served only if the run's `sub` may read every
    member of its read set; items the runtime later drops above the ceiling
    are recorded too; landed answers and artifacts inherit the run's read
    set for display and erasure;
  - **live decisions on every new call:** `GetRunContext`, the memory and
    data tools, `GetFileLink`, `GetOutputGrant` and `GetTranscriptGrant`
    decide per call; `LandRun` checks the binding and the blobs; job reports
    are checked against the job record.

- **Draft 7 additions:**
  - **connections:** signing connection descriptors with a strictly
    increasing `version` and an outbox until `applied` or `stale`; listing
    the minimal scopes to the administrator at connect time; `shared`
    labelled on runs, cards and audit for `static_key`;
  - **write-only static secrets:** Kin's OpenBao policy matches only
    `conn/<ak>/data/+/+` and `conn/<ak>/metadata/+/+` (§12d.2: `<tk>/<connection_id>`), never a person's
    entry; Kin never holds the sign-in IdP token;
  - **connect intents:** signed for the signed-in person only, single use,
    `exp` ≤ 10 minutes, requested scopes ⊆ the descriptor's, delivered by a
    form POST; checking `ReportConnectCompleted` against the intent
    (tenant, deployment, person, connection, window);
  - **erasure:** an `erase_subject` command with its own `seq` per person,
    through the controls outbox, and shredding the person's threads and runs
    separately (§12.7);
  - **context:** run `ctx` derived only from the run's focus refs, never from
    free UI input; opaque ids only; `ctx` treated as a hint by the data tools,
    never as authorisation; `ctx` values never logged with person ids.
- **Round 9 additions:**
  - **`secret_version`** (§12d.3): Kin's own counter, written inside the
    secret entry and in the descriptor, the secret written before the
    descriptor; showing "re-enter credentials" on `ReportSecretOutdated`;
  - **resending after a restore** (§12d.6): a message token, intent or
    command refused because its `iat` predates the runtime's reopening is
    re-signed and resent.
- **Draft 9 additions:**
  - **disconnect as a command** (§12d.5): a person's disconnect signed as
    `action: disconnect` with its own `seq` per `(tenant, person,
    connection_id)`, through the controls outbox;
  - **the return URL** carries the intent's `jti`, never the `nonce`
    (§12d.4);
  - **Kin's session cookie stays `SameSite=Lax`** (or Kin adds an
    interstitial step on its own site), so the return page's session check
    works on the top-level GET from the broker (§12d.4);
  - **the re-key procedure** for a compromised `K_tenant` (§12e).
- **Draft 8 additions:**
  - **session binding** (§12d.4): recording each intent's `jti` against the
    Kin session that asked for it; the return page's session check; signing
    `app-connect-confirm+jwt` only for a matching session, and `discard`
    otherwise; Kin's origin configured at the broker;
  - **immutable descriptors** (§12d.3): never signing a version that changes
    the provider endpoints, `issuer`, `idp_connection_id`, `operator` or the
    endpoint host, or widens `scopes`;
  - **no transit policy** for Kin's OpenBao identity (§12d.2);
  - **the command log** (§12d.6): every command signed for a deployment
    (controls, descriptors, settings documents) kept for at least 31 days and
    served by `ListCommandsSince` to that deployment only, re-signed with the
    same `seq`, `decided` or `version`, with an empty `reason`;
    `offboard_tenant` signed when a tenant leaves;
  - **never accepting `runtime-tool-context+jwt`** as authorisation on any
    Kin API (§12e).

## 14. Conformance tests

Both sides keep these tests green; the runtime's are in its suite, Kin's in
Kin's.

- **Skill hash:** every fixture in `fixtures/expected.json` (§4.7).
- **Deployment binding (required):** a settings document signed for
  deployment A is refused by deployment B at `CreateThread` and
  `UpdateThreadSettings`; a message token for A is refused by B at
  `SendMessage`; an approval or control command for A is refused by B.
- **`typ` confusion:** each signed object is refused where another is expected.
- **Algorithms:** `none`, `HS256` and `RS256` are refused everywhere; `jku`,
  `x5u`, `x5c` and `jwk` headers have no effect.
- **Replay:** a message token's `jti` is refused on a second node of the same
  deployment; an approval or control command's `jti` likewise.
- **Lifetimes:** each object one second past its maximum lifetime plus leeway
  is refused; within it, accepted.
- **Run binding (Kin):** a call token with an unknown `mjti`, an `mjti` of
  another thread or `sub`, or one past the run's maximum life is refused (401).
- **`act` (Kin):** `kin-skills` refuses `skill` and `tool`; a Kin data API
  refuses `runtime`, and refuses a `skill` that Kin did not answer
  `STATE_ACTIVE` for in that run.
- **Listener (Kin):** a Connect GET to any method is refused.
- **Settings:** an equal or lower `settings_version` is refused; a document
  with an unknown member is refused; `max_run_seconds < seconds` is refused.
- **Inputs:** a manifest digest mismatch, a missing claim with inputs, and a
  claim without inputs are each refused; the §11.1 test vector reproduces.
- **Approvals:** every vector in `fixtures/jcs-vectors.json` reproduces; a
  command whose `action_hash` differs from the pending action is refused; **on
  every app thread, an `Approve` without `app_approval` is refused**, even
  from a caller with the approver role.
- **Control ordering:** an old `stop` (lower `seq`) arriving after a newer
  `resume` for the same target is answered `stale` and changes nothing; a
  re-signed copy of an applied command (same `seq`, new `jti`) is `stale`,
  which for an equal `seq` means "in effect" (Change P-4).
- **Control durability:** after a runtime restart, Kin's stops are still in
  force, and a timed stop still ends at `decided + duration_seconds`.
- **Control precedence:** resuming a skill leaves a tenant-level stop in force,
  and resuming the tenant leaves the skill stop in force.
- **Run cancel (§10a):** a cancel during a step stops the run at the next step
  boundary; a call token after the cancel is refused by Kin; a cancel while
  awaiting approval ends the run and the approval; a cancel after the run
  finished answers `stale`; a cancel before the run starts prevents it; a
  duplicate re-signed cancel answers `stale`; a re-signed cancel after a first
  attempt that failed after its `seq` write answers `stale` only after the
  run is cancelled: its record cancelled, any pending or held approval
  cancelled, or, for a running run, its cancel promise resolved (Change P-4).
- **Fail behaviour (§8.2):** with Kin unreachable, an activation within 5
  minutes of the last known answer uses it; after 5 minutes it fails closed;
  `artctl` stops apply immediately in both cases.
- **Audiences (Kin, draft 5):** `kin-memory` refuses `act = runtime`;
  `kin-agents` refuses `skill` and `tool`, and refuses `runtime` for any scope
  but `run.context`, `run.land`, `run.transcript_grant` and `run.signal`; `kin-files`
  refuses `runtime` for any scope but `jobs.report`.
- **Memory (Kin):** a cancelled `mjti` and an ended grant each get 401;
  hidden, absent and foreign answers are byte-identical; `only_focus` refuses
  the broadening tools; a reused `idempotency_key` with another request is
  refused.
- **Run context (runtime):** an item above the ceiling is dropped and never
  reaches the model; the run's label after `GetRunContext` is the join of
  the items' labels; only `allowed_tools` and the mechanics are offered; a
  skill activation narrows its tools to `allowed_tools` ∩ `policy.tools` ∩
  `allowed-tools`.
- **`SendMessage` (runtime):** for an app with `context`, earlier messages are refused; every app's request is covered by the `messages` digest (HIS cases).
- **Landing (runtime):** `LandRun` is retried until `completed`; a cancelled
  run does not land; the transcript holds no link, grant or token (a canary
  URL and token placed in a tool result never appear in it).
- **Continuation (runtime, §9a):** a continuation after `held_until` answers
  `continuation_expired`; a command with another `action_hash` answers
  `approval_mismatch`; an approved continuation runs the held action with the
  stored arguments before any model call; `max_approvals_per_run` counts
  across the chain; a second continuation of the same run is refused.
- **Shred (runtime, §12.7):** after `ShredThread` or `ShredRun` answers
  `shredded`, reading the thread's or run's journal payloads, workspace or
  held state back fails; a repeat answers `shredded`.
- **Files (runtime, §12a):** a link is fetched by the runtime, never inside
  the sandbox; a `size` above the deployment maximum is refused before
  fetching; a `sha256` mismatch is refused; the label is joined before the
  file is staged.
- **Jobs (runtime, §12b):** an unknown tool or version and an undeclared
  parameter are refused; a repeated `job_id` answers `duplicate`; a job
  sandbox has no network; the result is reported until Kin answers.
- **Space-scoped stops (runtime, §10):** a skill stop with `space` stops runs
  in that space and no other.
- **Qualified names:** the bundle GET with `org%2F<name>` matches; a literal
  `/` or `%252F` answers 400; the skill-hash fixtures are unchanged.
- **Landing window (Kin, §2.9):** `LandRun` and `GetTranscriptGrant` are
  accepted between the run's maximum life plus 60 s and plus 24 hours; every
  other scope is refused then; a cancelled or shredded run is refused.
- **Grants (Kin, §12.5):** an upload to an existing key answers `409`; a
  suffix with `/`, `.` or `..`, or over 128 characters, is refused; a 17th
  object on an output grant and a 2nd on a transcript grant are refused; a
  `LandRun` naming a blob under another run's grant answers `blob_not_found`,
  byte-identical to an absent blob.
- **Resume (Kin and runtime, §9a):** with the asker removed from the space,
  or an item of the read set erased, resume mode answers `context_revoked`
  and the held action does not run; with the held tool gone from
  `allowed_tools`, the continuation ends with `tool_not_allowed`.
- **Shred coverage (runtime, §12.7):** after `ShredRun`, the run's pending
  landing, its event payloads (including `approval.requested` arguments) and
  its outbox entries cannot be read back; a shred cannot be resumed.
- **Jobs (Kin, §12b):** a report for a job issued to another deployment or
  tenant, for a cancelled job, or after the reporting window is refused.
- **Embed clearance (runtime, §12b):** an embed job whose `model_class` does
  not clear the join of its inputs' labels is refused.
- **Token size (both):** a 2,049-byte token is refused and a 2,048-byte one
  accepted, for every signed object but the settings document; a `ctx` over
  16 keys, over 768 bytes, or with a key or value outside its pattern is
  refused.
- **Context (runtime, §12e):** a message `ctx` key overrides the thread's;
  the tool context token carries only `context_keys`; an outside connection
  without `context_keys` gets no `Agent-Context` header; `ctx` never appears
  in the model's context, the transcript or tool arguments, and a tool
  argument named `ctx` changes nothing.
- **Consent (runtime, §12d.4):** a callback without a matching unused
  intent, with another browser's cookie, or with a spent or expired intent is
  refused; a replayed intent is refused; the broker redeems with its own
  verifier; Kin's test client sees no code or token at any point.
- **Vault (runtime, §12d.2):** Kin's identity cannot read, list or write a
  person's entry; a token idle for `max_idle_days` is revoked and deleted;
  every mint writes an audit record with no token material.
- **Erasure (runtime, §12d.5):** after `erase_subject` answers `applied`, the
  person's transit key is gone and their entries cannot be decrypted;
  revocation was attempted at a provider with an RFC 7009 endpoint; a
  re-signed copy answers `stale`.
- **Modes (runtime, §12d.1):** the inbound token never reaches a tool (a
  canary in the caller's token never appears upstream); a `static_key`
  connection's tool results and cards show the shared identity.
- **Consent CSRF (runtime and Kin, §12d.4):** a cross-origin POST to
  `/connect/start` answers 403; a token from a flow whose Kin session does
  not match the intent's person is never usable, is discarded and revoked;
  an unconfirmed pending token is gone after 10 minutes; a `form_post`
  callback and a callback on another connection's redirect URI are refused;
  a mismatched RFC 9207 `iss` is refused; a non-S256 flow cannot start.
- **Descriptors (runtime, §12d.3):** a version changing an immutable field
  or widening `scopes` answers `invalid_argument`; an endpoint that resolves
  to a private, loopback or link-local address (IPv4, IPv6 and mapped) is
  refused at `PutConnection` and, after a DNS change, at use.
- **Exchange grant (runtime, §12d.1a):** against an IdP that auto-creates or
  links an unknown subject, the probe refuses the connection with
  `idp_links_unknown_subjects`; against one that refuses it, the connection
  becomes usable; `jwt_bearer` is used when `exchange_grant` is unset for a
  new connection; a changed `exchange_grant` answers `invalid_argument`;
  an exchanged call carries only the IdP's token upstream, never the
  broker's assertion or a runtime token.
- **Restore drill (runtime and Kin, §12d.6):** after a backup, erase a
  person, shred a run, offboard a tenant, disconnect a person from a
  connection, remove a connection, shrink a connection's scopes, stop a
  skill and later resume it, and tighten a thread's ceiling; restore the
  backup. The restored runtime serves nothing until the sweep has run.
  Afterwards: none of the destroyed keys, tokens or contents can be read;
  the disconnected person's and the removed connection's tokens are gone and
  were revoked; the shrunk scopes and the tightened ceiling apply; the skill
  is resumed (the newest decision wins). With Kin unreachable it stays
  closed. Also after the backup: re-enter a connection's static key. After
  the restore, that connection is unusable, Kin receives
  `ReportSecretOutdated` and shows "re-enter credentials", and after
  re-entry it works again. A message token signed before the reopening is
  refused, and its `jti` is never accepted twice; a restored pending connect
  token older than 10 minutes is gone.
- **Command log scope (Kin, §12d.6):** `ListCommandsSince` returns nothing
  addressed to another deployment, and every `reason` in it is empty.
- **Operator check (runtime, §12d.3):** `operator: runtime` for a host not on
  the runtime's list answers `invalid_argument`; a host removed from the list
  later gets the outside claim set.
- **Confirm replay (runtime, §12d.4):** a second `ConfirmConnect` for an
  intent answers `stale` and changes nothing.
- **Pairwise (runtime, §12e):** an outside connection receives the pairwise
  `sub` and none of `tenant`, `space`, `thread`, `mjti`, `agent`, `grant`
  unless listed; two connections receive different `sub` values for one
  person; a runtime-operated connection receives the full set; `ctx` with a
  reserved key is refused.
- **Model catalog (runtime, §2.11):** a stale or missing catalog answers every
  model with `available: false` and `catalog_stale: true` from the last catalog
  document read (or apigw's own config if none was ever read); staleness is the
  KV entry's server time older than 5 minutes or `updated_at` more than 30 s in
  the future. `MODELS` is capped at 64 with a class for every model, so
  `MODEL_CLASS_UNSPECIFIED` never appears. `ListModels` needs the pinned client
  certificate only, with no signed object; the no-cert loopback exception is
  allowed only outside production, and duplicate pins are refused.
- **Tool context token (Kin):** every Kin API refuses a
  `runtime-tool-context+jwt`.
- **IdP token (runtime, §12d.1):** where the IdP supports DPoP or mTLS
  binding, the stored IdP refresh token is sender-constrained; an IdP
  connection's token idle for 30 days is revoked and deleted.
- **Credentials (runtime, §12d):** Kin's OpenBao identity can write but not
  read or list; a canary credential never appears in a log, event, journal,
  model context or sandbox.

## 15. Trace context and correlation (addendum O-1)

Agreed by both leads; the owner approved the runtime's observability design on
2026-12-17. It adds no field to any signed object and no new refusal.

- **`traceparent` on every boundary call.** Both sides send a W3C
  `traceparent` header on every call across the boundary:
  - Kin to the runtime: `CreateThread`, `UpdateThreadSettings`, `SendMessage`,
    `Approve`, `ApplyAppControl`, `PutConnection`, `ConfirmConnect`, `RunJob`;
  - the runtime to Kin: every call-token call and `LandRun`.
- **A link, never a parent.** The receiver records an inbound `traceparent`
  as a span link, never as the parent of its own span, and it never
  influences the receiver's sampling decision.
- **Bounded.** A malformed `traceparent`, or a `traceparent` or `tracestate`
  over its size limit (`tracestate`: 512 bytes or 32 members), is dropped
  silently: never an error, never logged raw.
- **No `tracestate` across the boundary.** Neither side sends it, and an
  inbound one is dropped.
- **Correlation.** The run's `mjti` is the correlation id on both sides,
  carried as the unprefixed attribute `correlation_id`. Kin keeps its own
  per-request id under a separate key.
- **Causation.** `causation_id` (unprefixed) is the id of the directly
  causing event; for an event caused by an app-signed token or command, it is
  that object's `jti`.
- **No identities in telemetry.** No tenant, thread, run-owner, person or
  organisation id appears in any span attribute, log field or metric label on
  either side, and no pseudonym of one. The runtime may use its derived thread
  key (`at_…`) and run ids. Neither side returns trace data to the other
  beyond the opaque `trace_id` in run events.
- **Development.** Both sides export OTLP to the same OpenObserve instance,
  told apart by `service.name` (the runtime's are `agent-runtime-<binary>`).

## 16. Neutral object names and per-issuer separation

Agreed by both leads; the owner approved the runtime's multi-app design on
2026-12-17. The runtime serves any app, each as its own issuer entry; Kin is one
such app. No claim, rule or refusal of an existing object changes.

- **Neutral names, no aliases.** Each signed object has a neutral `typ`:
  `app-thread-settings+jwt`, `app-message+jwt`, `app-approval+jwt`,
  `app-control+jwt`, `app-watch+jwt`, `app-connect+jwt`,
  `app-connect-confirm+jwt`, `app-connection+jwt` and `app-job+jwt`.
  `runtime-call+jwt` (with its job, sync and connect variants) and
  `runtime-tool-context+jwt` are already neutral. There are **no aliases**: no
  `kin-…` name remains in runtime code, constants, config or tests. A token
  signed with a former `kin-…` `typ` is refused as `unauthenticated`,
  byte-identical to an unknown `typ` (CUT-1). Values an app chooses for itself
  (audiences and endpoints) are exempt (§12.5).
- **One object type per endpoint.** Each endpoint accepts exactly one object
  type. An object of another type (for example `app-control+jwt` at the
  approval endpoint) is refused with the same error as an unknown `typ`.
- **Audiences.** `kin-skills`, `kin-agents`, `kin-memory` and `kin-files` stay
  Kin's own. Another app names its own audiences in its entry.
- **Per-issuer separation (runtime invariant).** The issuer is part of every
  runtime-internal key that holds tenant data: threads, runs, sandboxes,
  workspaces and their keys, events and run ownership, audit records,
  approvals, controls, connections, jobs and the replay store. Two issuers
  using the same tenant id never share any of them.
- **Dev file.** The runtime's issuer file is `deploy/dev/issuers.yaml`; the old
  `deploy/dev/kin-issuers.yaml` is gone, with no alias. Dev data is reset
  (`mise run dev:reset`); no stored data is migrated.

## 17. Run signals and event durability (addendum W-1)

Agreed by both leads; **approved by the owner on 2026-12-18** and merged at
`d9d2fbd`. Applies from runtime phase R3. Principle (owner, via the Kin lead):
an app with the `signals` capability never keeps a stream alive or polls to
learn about asynchronous state. The runtime **pushes** every signal that
matters to that app's API.

- **Reading this section.** "Kin" here means **the app on the receiving
  side**: the issuer of the run's thread. Kin is one such app; its audience
  values (`kin-agents`) are Kin's configuration, not names the runtime knows.
- **Only apps with `signals`.** Signals are pushed **only** to an app whose
  issuer entry has the `signals` capability. An app without it receives no
  signals, even when its endpoint is reachable; it learns of approvals from
  `WatchRun`'s `approval.requested` event (which carries the qualified tool
  name and `action_hash` exactly as the signal does) and from `GetRunStatus`
  (`awaiting_approval`), and reconciles every run through `GetRunStatus`
  (below). Holding a run (§9a) needs both `signals` and `landing`: for an app
  lacking either, a settings document with `approval_hold_seconds > 0` is
  refused (`failed_precondition`, `hold_unavailable`), so such an app never
  has a held run it could miss. When `signals` is **removed** from a live
  app's entry, its held approvals move `held → expired` at once through the
  run's outbox object (author `capability_off`) and its pending signals are
  dropped through the outbox object, counted and audited.
- **Suspension is not removal.** A change of the `signals` (or `landing`)
  capability's `endpoint` or `audience` in the issuer entry **suspends** it for
  live threads (effective capabilities = the thread's snapshot ∩ the current
  entry): delivery **pauses** (no call is made, attempts are rescheduled and
  resume when the capability is effective again), **nothing is dropped** and no
  approval changes state; held runs keep waiting until their own
  `held_until`, where they expire normally. Only the cutoff of §2.9 still
  applies. **Only removal** of the capability (confirmed by the operator) drops
  pending signals or expires held approvals (above). A registry that cannot be
  read is treated like suspension for delivery: no call, retried later.
- **A normal finish pushes no signal.** `run_stopped` covers only the
  outcomes in its closed list below; a run that completes normally emits
  none, and there is no completion signal. An app learns of completion:
  - **with `landing`:** from `LandRun`, which **is** the completion (retried
    until it answers, §12.5);
  - **with `signals` but without `landing`:** from `WatchRun`'s final event or
    from `GetRunStatus`;
  - **with neither:** the same, from `WatchRun` or `GetRunStatus`.

- **Pushed signals.** The runtime delivers run signals from a durable outbox
  (a Restate virtual object keyed by run) to the app's
  `app.agents.v1.RunSignals.ReportRunSignal`:
  - audience: the app's `signals` audience (Kin's: `kin-agents`), `act = runtime`, scope `run.signal`, with a call
    token (§2.5) minted fresh for each attempt, accepted in the window of §2.9;
  - the request carries `signal_id`, the run id, the run's `mjti`, the signal
    `seq`, and one of the bodies below (`ReportRunSignalRequest`, with
    `ApprovalRequestedSignal`, `ApprovalResolvedSignal` or `RunStoppedSignal`;
    the answer is `ReportRunSignalResponse`). `seq` is an integer from 1 to
    2^53 − 1 (9,007,199,254,740,991): it also travels as the token's `sseq`
    JWT number, and the §9.1 profile refuses larger integers. **`signal_id`** is deterministic:
    `"sg_"` + the first 32 hex characters of
    `sha256(run_id ‖ 0x00 ‖ transition)`, where `transition` is
    `approval_requested/<approval_id>`,
    `approval_resolved/<approval_id>/<outcome>` or `run_stopped`. It is
    therefore stable across retries, replays and re-enqueues, and the outbox
    object ignores a second enqueue of the same `signal_id`:
    - `approval_requested`: approval id, tool (the **qualified name**, §12c),
      arguments, `action_hash`, the run's current label, the confirmation
      phrase for a destructive tool, and `expires_at`. **`action_hash` is
      computed (§9.1) over exactly the `tool` string and the `arguments` this
      signal carries**, so Kin's recomputation over them must match.
      **Interim:** until the runtime's phase R2 maps qualified names, `tool`
      carries the runtime's own tool name (not yet the §12c form), and the
      hash is computed over exactly that string. **`tool` matches
      `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`** (change P-1; also
      `PendingAction.tool` in `LandRun`), which admits the interim names
      (`write_file`), §12c names (`mcp/con_<ULID>/…`) and TG-3's
      `<provider>/<tool>`, and nothing but ASCII letters, digits and
      `. _ : / -`: a control, bidi or zero-width character could otherwise make
      a destructive tool read as a harmless one on an approval card.
      `arguments_json` is at most 65,536 characters (§9.1);
    - `approval_resolved`: approval id and outcome `decided`, `held`,
      `cancelled` or `expired`;
    - `run_stopped`: the outcome and a reason from this closed list:
      `stopped_by_app`, `thread_ended`, `stopped_by_operator`, `limit_steps`, `limit_time`,
      `policy`, `controls_unavailable`, `decision_delivery_failed`, `failed`.
      The outcome follows from the reason (Change P-1): `cancelled` for
      `stopped_by_app`, `thread_ended` and `stopped_by_operator`; `failed`
      for `failed`; `stopped` for every other reason. A receiver refuses a
      signal whose outcome does not match its reason (`invalid_argument`).
      A run that ends `cancelled` **does** emit `run_stopped`: reason
      `stopped_by_app` for the app's `cancel_run`, `thread_ended` for its
      `end_thread`, `stopped_by_operator` for an
      operator's or the tenant's own direct cancel of that single run
      (`CancelRun`; Change P-5); Kin treats it as idempotent with
      its own cancel record (the run still does not land, §12.5). An
      operator's kill switch (the `runs` or `model` stop switch) is not a
      cancel: such a run ends with reason `policy` (outcome `stopped`) and
      still lands (Change P-2). The same holds for the app's own kill switch:
      a run ended by an `ApplyAppControl` `stop` (one of its tenant, space,
      thread or run, or of a skill its message token names, whether or not it
      activated it; a `tool` stop withholds the tool
      and ends a run only when it covers a continuation's held action) ends
      with reason `policy` (outcome `stopped`) and lands with `RunOutcome`
      `STOPPED`; `stopped_by_app` is reserved for the app's `cancel_run`
      (Change P-3). A pending approval such a stop covers is resolved first
      with `approval_resolved{cancelled}` (the approval is cancelled, not the
      run); a stop that covers the run then ends it at its next check. In R3
      no `LandRun` follows (landing is R4), so on `run_stopped{policy,
      stopped}` the app treats the run as final. A `run_stopped` with reason
      `controls_unavailable` may belong to a run that was cancelled while the
      runtime could not read its control records, and that therefore will not
      land; the app treats it like a cancelled run (Change P-2). For a **running** run that was
      waiting on an approval, the run itself, **before** it enqueues
      `run_stopped`, resolves that approval through the outbox object
      (`pending → cancelled`, below), which enqueues
      `approval_resolved{cancelled}`. The cancel handler makes the same change;
      whichever comes second finds it done, and the deterministic `signal_id`
      makes it one signal. So `approval_resolved` always precedes
      `run_stopped`, whichever of the run and the cancel handler gets there
      first. The same holds for any other final outcome of a run with a
      pending approval (the approval is resolved first, with outcome
      `cancelled`).
      For a **held** run, the cancel's handler enqueues both, in the same
      order.
- **Who emits, and the seq.** The run's outbox is a Restate virtual object
  keyed by run; it **assigns** seq: each new `signal_id` takes the next value
  of the run's counter, so seq is strictly increasing per run (with gaps: not
  every event is a signal).
  - **Every change of an approval record goes through that run's outbox
    object** (a short, exclusive, journaled handler), whoever makes it: the
    run itself (creating the approval as pending, `pending → held`,
    `pending → expired`), the gateway's `Approve` (`pending → decided`), a
    continuation (`held → decided`), a cancel (`pending → cancelled`,
    `held → cancelled`) and the hold sweeper (`held → expired` at
    `held_until`). Nobody changes an approval record directly. The record
    stores the transition's **author** (the actor and its request or
    invocation id); a retried handler that finds the target state written by
    its own author treats it as won. The same handler enqueues the
    transition's signals, so the object, as the single writer, assigns seq in
    the order the states change: **seq order always matches state order**
    (for example, `held` can never reach Kin after `cancelled` with a higher
    seq).
  - A signal that is not an approval transition (for example `run_stopped`
    from a run's final step) is enqueued by the run as a journaled call to the
    object, made right after the step that records its event (a call cannot be
    made inside the step itself). A replay re-sends it and the deterministic
    `signal_id` makes that idempotent: the event, then its signal, at least
    once, deduplicated. A running run's cancelled approval is resolved through
    the object (above), and its `run_stopped` follows it.
- **Delivery order.** Per run, **at most one signal is in flight**: the next
  is sent only after the previous one is acknowledged or dropped, so an
  earlier signal is never overtaken. **Delivery never blocks the object:**
  the HTTP call to Kin is made **outside** the object's exclusive lock, by a
  separate delivery service: it reads the in-flight signal through a
  **shared** (read-only) handler of the object, sends it once with a 3 s HTTP
  timeout, then calls a short exclusive `Ack` or `Fail` handler that advances
  the pointer or records the attempt. The next attempt is a delayed message
  (1 s doubling to 5 minutes). No caller (`Approve`, a cancel, a
  continuation, the run) ever waits behind a delivery attempt, even when
  Kin's endpoint hangs. Rule: an attempt's timeout is at most a third of any
  caller's budget (attempt 3 s; `Approve`, `ApplyAppControl` and the
  continuation's transition 10 s).
  - **One chain per run:** the in-flight pointer carries a chain id; each
    attempt, `Ack` and `Fail` carry it, and an attempt or answer from a stale
    chain is ignored. **`Ack`, `Fail` and the cutoff drop apply only when the
    chain id, the `signal_id` and the attempt number all match the current
    head**; anything else is ignored and counted (a metric with no ids). So a
    late `Ack` can never pop a signal that was not sent, and a late `Fail`
    can never start a second chain.
  - **End conditions, checked on every attempt:** acknowledged (`ACCEPTED`,
    `DUPLICATE` or `STALE`; the next signal follows); the cutoff
    `max(max life, held_until) + 24 h` of §2.9, read from the run's record at
    each attempt, has passed (the signal and every signal behind it are
    dropped, counted and audited); the run is shredded (pending signals are
    dropped, §12.7). At the 5-minute cap, a run whose signals cannot be
    delivered costs at most about 4,300 attempts over the 15-day maximum
    window. Kin compares `seq` as "greater than the
  last applied" for that run, never "the next one". Kin answers `ACCEPTED`,
  `DUPLICATE` (the same `signal_id` again; Kin deduplicates on (deployment,
  run, `signal_id`), never on the token's `jti`) or `STALE` (a seq not
  greater than one already applied); all three end that signal's delivery.
  **Kin checks `signal_id` before seq:** a known `signal_id` always answers
  `DUPLICATE`, never `STALE`, so a re-send of an applied signal (after a lost
  acknowledgement or a crash) is never mistaken for an anomaly; Kin keeps
  `signal_id`s for the §2.9 window. A `STALE` is counted and recorded in the
  audit stream as an anomaly; with one in flight and `signal_id` checked
  first, it means a runtime fault.
- **Before Kin knows the run.** A signal can arrive before Kin has the
  `SendMessage` response that names the run. Kin keys signals by the call
  token's `mjti`, which it recorded when it signed the message token (§2.9),
  and binds the run id from the first signal it accepts. A body whose `mjti`
  or run id differs from the token's run binding answers 400, counted.
- **The token binds the body** (change P-1). Each attempt's call token
  carries `sig` = the request's `signal_id` and `sseq` = its `seq` (§2.5).
  Before it looks at `signal_id` or `seq` against what it has applied, the
  receiver recomputes `signal_id` from the run id and the body's
  transition, and refuses with `invalid_argument` when the recomputed id,
  the request's `signal_id` and the token's `sig` are not all equal, or the
  request's `seq` differs from the token's `sseq`. So a captured token cannot
  carry another body, and cannot re-post its own signal with a larger `seq`
  (which would make every later signal `STALE`).
- **Retries and drop.** Retries back off from 1 s, doubling to 5 minutes,
  until acknowledged or until `max(the run's maximum life, held_until) + 24
  h` (the §2.9 window); then the signal is dropped, counted on a metric and
  recorded in the audit stream. The signals behind it in that run's queue are
  past the same horizon and are dropped the same way.
- **Confidentiality.** Arguments travel only in the signal's body over the
  service-caller listener. Pending signals are sealed under the run key
  (§12.7); they never appear in logs, spans or metric labels, including the
  outbox's retry and drop records; Kin stores them sealed.
- Landing (held as `AWAITING_APPROVAL`, or final) stays `LandRun` (§12);
  signals carry no transcript.
- **`WatchRun` is for live viewing only** (token streaming to an open screen).
  - **For an app with `signals`,** nothing safety-relevant depends on
    `WatchRun`; the app opens it only while someone is watching.
  - **For an app without `signals`,** approvals are **in-run only**: the app
    learns of one through `WatchRun`'s `approval.requested` or by polling
    `GetRunStatus` (SIG-23), and answers within the run's
    `approval_wait_seconds`. Such an app cannot hold a run (`hold_unavailable`),
    so a missed approval can only end in a **refusal** of the action: never a
    hold, and never a run of the action. There is no heartbeat. The runtime **closes** an open stream
  after the run's final event, at once when the run or its thread is shredded,
  and at the latest at the run's maximum end (§2.9), or at `held_until` for a
  held run; Kin reopens with a fresh watch token if it still needs to.
- **Retention.** The runtime keeps a run's events for at least 604,800 s (the
  `max_run_seconds` ceiling) + 86,400 s (margin) = **8 days** after each
  event, for live viewing and catch-up.
  - `WatchRun` with an `after_seq` older than the oldest retained event of
    that run answers `out_of_range`, code `events_expired`, never an empty or
    silent stream.
  - Retention never outlives an erasure: `ShredRun` or `ShredThread` makes the
    run's retained events unreadable at once (their run key is destroyed,
    §12.7) and purges them.
- **The app's safety net.** An app with `signals` keeps a per-run deadline at
  the run's maximum end (§2.9) plus a margin; past it with no landing, it
  calls the runtime's `RunService.GetRunStatus(run_id)` **once**
  (`GetRunStatusRequest`, `GetRunStatusResponse`). An app
  **without** `signals` has no pushed signals, so `GetRunStatus` is its
  reconciliation: it polls it for each run it started (no more often than
  once per 10 s per run) until `ended`, and
  answers `awaiting_approval` with a signed approval or by letting it expire
  (a missed approval is refused, never run). `GetRunStatus`:
  - it answers `{state, held_until}`: `state` is `running`,
    `awaiting_approval`, `held`, `ended` or `unknown`, and `held_until` is set
    only when held;
  - authentication: Kin's service credential alone, mTLS with Kin's client
    certificate pinned in the issuer's entry (§2.2), with no signed object
    (it returns no content); the run must be owned by that issuer. Another issuer's or
    tenant's run answers `not_found`, **byte-identical** to an absent run; no
    content, no seq, and no ids beyond the run id; POST only, read-only and
    idempotent;
  - Kin's actions (informative): `held` → move the deadline to `held_until`
    plus the margin (the expiry itself is pushed as `approval_resolved`);
    `running` past the run's maximum end (a runtime fault) → `cancel_run`
    (§10a) and mark the run lost; `unknown`, `not_found` (handled exactly
    like `unknown`, e.g. a record that has aged out), or the runtime
    unreachable → `cancel_run` and mark the run lost; `awaiting_approval` or
    `ended` → wait for the landing.
- **Scale.** One `WatchRun` stream per run in v1. A tenant-level or
  multiplexed watch is a non-goal for v1.

## 18. Open: runtime error codes on the wire

**Status: proposal, needs the owner's and the Kin lead's approval.** Nothing
in this section changes behaviour yet; the runtime keeps today's form until
it is approved. Typed SDKs depend on it, so it should be settled before the
SDK phase.

- **The gap.** §3.3 defines the wire form of the app's errors to the runtime
  (a Connect code plus an `app.v1.DomainError` detail whose `code` is the
  lowercase suffix). The **runtime's** reason codes to apps have no defined
  wire form: today the gateway puts the code as a prefix of the Connect error
  message (for example `failed_precondition` with message
  `hold_unavailable: approval holding needs …`), and a client can only match
  on text.
- **Proposal.** Every runtime refusal that has a reason code carries:
  1. the Connect code named in the section that defines the reason;
  2. an `app.v1.DomainError` detail (the §3.3 shape) whose `code` is the
     reason code, the field clients and SDKs match on;
  3. the same `code:` prefix kept in the message, for humans and logs only;
     clients must not parse it.
  The detail never carries a value from the request, a token, a link or a
  key (the same rule as `ValidationError`).
- **Code set** (runtime → app RPC refusals):

  | Code | Connect code | Where |
  |---|---|---|
  | `hold_unavailable` | `failed_precondition` | §9a, §17: `approval_hold_seconds > 0` without `signals` and `landing` |
  | `label_above_ceiling` | `failed_precondition` | §11: a message or input above the thread's ceiling |
  | `approval_not_pending` | `failed_precondition` | §9: an approval that is not pending |
  | `approval_mismatch` | `failed_precondition` | §9a: a continuation whose approval does not match the held one |
  | `continuation_expired` | `failed_precondition` | §9a: a continuation after `held_until` |
  | `thread_ended` | `failed_precondition` | §10: `CreateThread`, `UpdateThreadSettings`, `SendMessage` on an ended thread |
  | `events_expired` | `out_of_range` | §17: `WatchRun` after event retention |
  | `registry_unavailable` | `unavailable` | the issuer registry cannot be read: signed objects are refused (fail closed, one-protocol design §12.2); today the gateway answers plain `unavailable` and a running run stops with this reason |

  `unauthenticated`, `invalid_argument` (with `ValidationError`), `not_found`
  and `already_exists` keep their plain Connect codes and need no detail.
  `approval_unavailable` is not in the set: it is a tool result inside the
  run, not an RPC error (§9).
- **Conformance (once approved):** one case per code that the refusal carries
  a `DomainError` detail with that `code`, and that no detail echoes a
  request value.

## Appendix A. Disposition of Kin's reviews

### Round 1 (draft 1)

Kept as written for draft 2. Rows 21 to 24 were reopened by round 2 (R2-1 to
R2-3), and `rjti` is now `mjti`.

"Moot" means the context-only token model (§2) removes what the comment was
about.

| # | Disposition |
|---|---|
| 1 | Done: Kin-signed objects `ES256` only; `none` and others refused; `jku`/`x5u`/`x5c`/`jwk` ignored (§2.2, §2.3). |
| 2 | Acknowledged. The run-token claims, frozen skill set and three-RPC shape it confirms are replaced by §2 and `ListSuggestedSkills`. |
| 3 | Done (§5): `page_size` rule, page token bound to `iss`, `sub`, `thread`, `rjti`, query and run state, 15-minute life. |
| 4 | Done (§1). The run token's policy no longer exists; all policy comes in Kin's answers. |
| 5 | Moot: no frozen set; every endpoint answers live from one rule (§2.5). |
| 6 | Done: `STATE_ACTIVE`, `STATE_STOPPED`; `buf lint` clean with Kin's settings plus COMMENTS. |
| 7 | Done: all bounds as `buf.validate` rules; names allow no leading, trailing or double hyphen. `max_classification` is a `SensitivityLabel` whose level has an `in:` list. |
| 8 | Done: `SearchSkills` is `IDEMPOTENT`; the listener is POST only (§3.4). |
| 9 | Done: `(kin.field).sensitivity` on every string in the `app.*` packages (formerly `kin.*`; the `kin.field` option and `kin/options.proto` stay, as Kin's generator annotations), comments on every element (lint-enforced), `kin/options.proto` vendored. |
| 10 | Done: `SkillDeliveryError` / `ThreadSettingsError` with `(kin.errors)`, per-RPC `errors`, GET body and status codes (§3.2, §3.3). |
| 11 | Done: `int32 page_size`; above 50 is **refused**, not clamped (Kin's proposal), because comment 7 makes it a validation bound; unknown states fail closed; duplicates answered once, order unspecified; superseded versions stay active (§6). |
| 12 | Done with one change: **simple** folding (C + S), not full (C + F) as Kin proposed (§4.1); key defined without renormalisation; Unicode 16.0.0 pinned; unassigned code points refused; fixtures for ß/ss, Greek iota subscript, final sigma, capital sharp s and U+0378. |
| 13 | Done: directory entries obey every path rule; unpacker creates directories only as parents; fixtures `dir-traversal`, `dir-absolute`. |
| 14 | Done: `file_dir_conflict`; fold check over every directory prefix. |
| 15 | Done: trailing slash on a file refused; only typeflags `0`, `\0`, `5`; duplicates a rule of their own; exactly one leading `./` normalised, plus the `.` root entry. |
| 16 | Done: `invalid_utf8`, never a crash. |
| 17 | Done: 2,000 entries (not 4,000), 108 MiB stream, 64 KiB per extended header, the 20 MiB compressed cap in the reference, `SKILL.md` required, Cc and Cf refused. |
| 18 | Done (§4.2, §4.5, §4.6). |
| 19 | Done (§3.1): `public < internal < confidential < restricted` with compartments and "covers"; unknown level refused; empty `tools` = no tools. |
| 20 | Done: ±60 s leeway (not 30 s); `iat` on the call token; lifetime checked from `iat`. |
| 21 | Moot: no issued-run-token record. Run limits live in the thread settings, are required and bounded (§2.2). |
| 22 | Moot: Kin decides every call live, so revocation is immediate (§2.5). |
| 23 | Done under the new model: one-time `jti` with a store shared by all nodes; cross-deployment replay fails because the thread exists at one runtime and Kin checks `iss` against it; call-token replay within 60 s accepted and stated; `jti` on the call token; `typ` on every object. |
| 24 | Moot: no issued-run-token record or frozen set. Kin's thread record (tenant, space, owner, runtime `iss`) backs the checks in §2.5. |
| 25 | Done: visibility decided before any registry lookup; `no-store` on non-200; status cache per run; last-known only within the same run. |
| 26 | Done (§5), as an outcome requirement on the gateway with the expected LiteLLM settings. |
| 27 | Done (§3.5), per thread and per runtime rather than per `rjti`, which Kin cannot verify. |
| 28 | Done: code points, 800-byte ceiling, Cc refused. |
| 29 | Moot: no `skill_set` digest; `total_available` counts the skills usable now. |
| 30 | Done (§3.2): ETag is the skill hash; literal `sha256:` in the path, `%3A` accepted; 20 MiB body cap. |
| 31 | Moot: tokens carry no skills or tools; ≤ 1 KiB cap. Tool lists in answers are bounded (32 × 64). |
| 32 | Done: `x-request-id`; scopes per endpoint in §3.3; unknown `kid` refetch rule; the Kin-side access mode noted in §3.3. |

### Round 2 (draft 2)

| Item | Disposition |
|---|---|
| R2-1 run binding | Done (§2.9): Kin records each message token (`jti`, `thread`, `sub`, `iat`, `settings_version`); the call token carries `mjti`; unknown, foreign or expired `mjti` → 401. Run life is an explicit `limits.max_run_seconds` with `limits.max_approvals_per_run` (§2.3); Kin's formula is kept as guidance for setting it. Per-run rate limits added (§3.5). |
| R2-2 deployment binding | Done (§2.2): `aud` = deployment id on the settings document, message token and both commands; refused elsewhere; mTLS caller authentication as defence in depth; the A-to-B test is in §14. |
| R2-3 `act` | Done (§2.6): skill claims only after Kin's own `STATE_ACTIVE` in the same run; `kin-skills` accepts `runtime` only, Kin data APIs `skill` or `tool` only; `runtime` tokens never enter a sandbox; tools have no hash and come from Kin's closed registry. |
| R2-4 settings versions | Done: Kin's outbox with retry (§2.8); the message-token checks written out in full (§2.4). |
| R2-5 | No change needed. |
| R2-6 generator | Done: `string.max_bytes` dropped; `enum.not_in` replaced by `required` + `defined_only` (repeated items: `defined_only`, `UNSPECIFIED` refused by the receiver as documented); `ListSuggestedSkills` renamed `GetSuggestedSkills` (a `Get*`, not Kin's suggested `SuggestSkills`); `SearchSkills` back to `NO_SIDE_EFFECTS`, POST-only listener a tested Kin obligation (§3.4, §13). |
| R2-7 | Done: `thread_id` in `GetThreadSettingsRequest` and `CreateThreadResponse`; claim names unchanged. |
| R2-8 | Done: codes compared only on single-violation bundles; PAX `size` outside int64 → `bad_header` (fixture `pax-size-overflow`); library defaults (§4.6). |
| Retraction of #8 | Applied: `SearchSkills` is `NO_SIDE_EFFECTS`. |
| #12 | Accepted by Kin; case-sensitive unpacking sentence added (§4.1). |
| #17 | Accepted by Kin. The root entry is now **not counted**, in both the directory and the tar path, and may appear once (fixtures `08-entry-limit-with-root`, `root-twice`); authoring note added (§4.6). |
| #20 | Accepted by Kin; the exact replay window is stated: ≤ 180 s, 120 s with a correct clock (§2.5). |
| #27 | Accepted by Kin; per-tenant and per-run limits added (§3.5). |
| Unicode answer (a) | Done (§4.1, §13): Cn refused first with a pinned 16.0.0 table; NFC tables ≥ 16.0.0 allowed; Kin's fold table from the vendored file. |
| Service caller answer (b) | Done (§13). |
| §9 (a) approvals | Done (§9): Kin-signed `app-approval+jwt` through `Approve`, action hash v1 by RFC 8785 JCS with a test vector. |
| §9 (b) controls | Done (§10): `app-control+jwt` through `ApplyAppControl`; `artctl` local; most restrictive wins. |
| §9 (c) availability | Kept pending the owner (§8.2), with Kin's limits (§6). |
| §9 (d) other apps | Done (§2.2): per-issuer configuration; dev issuer refused in production. |
| §9 (e) input labels | Done (§11): `inputs` digest over a JCS manifest with a test vector; labels on Kin data raise the run's label by join. |

### Round 3 (draft 3)

| Item | Disposition |
|---|---|
| R3-1 control ordering | Done (§10): `seq` per `(tenant, target)` allocated by Kin at decision time; not greater than the last applied (including the same `seq` with a new `jti`) → not applied, answered `stale`; Kin's stops stored durably in the runtime's NATS KV bucket `controls`; `duration_seconds` from `decided_at`; 300 s confirmed with the outbox re-signing; Kin cuts its own data at once. Conformance tests added (§14). |
| R3-2 approvals | Done (§9): on a Kin thread an `Approve` without `app_approval` is refused, whatever the caller's role; conformance test added (§14). |
| R3-3 approval command | Done (§9): 300 s confirmed and bounded by `approval_wait_seconds`; the approver re-checked before each re-signing; `approval.requested` carries the run's current label and Kin shows the card only to approvers cleared for it. |
| R3-4 precedence | Done (§10): a resume lifts exactly the target it names; `reason` reaches the model only as untrusted text in a delimited system notice. |
| R3-5 run life | Done (§2.9, §13): the smaller of `max_run_seconds` at issue and now. |
| R3-6 JCS | Done (§9.1): the profile written out; vectors in `fixtures/jcs-vectors.json` (RFC 8785 key-order example with non-BMP and UTF-16 ordering, nested non-ASCII keys, escapes, number forms `1.0`, `1e3`, `-0`, `0.30000000000000004`, `1.5`, `1e-7`) checked by `reference/check_jcs.py`. **One deviation:** Kin asked for a `1e21` formatting vector, but the lead's rule refuses every number with a magnitude above 2^53, so `1e21` is a refusal vector (`unsafe_number`) and the exponent form is shown with `1e-7` and `1.5e-7`. |
| Typed views | Confirmed by Kin. Every id member of the views has `required`, `max_len: 128` and the id pattern; `iat`, `exp` and `decided_at` are `required` with `gt: 0`; "unknown members refused" covers all six signed objects (Versioning). |
| `GetSuggestedSkills` | Name kept. |
| §8.2, §12 | Still pending, unchanged. |

### Round 4 (Kin's proposals for §12 and C1 to C7; draft 5)

Kin proposed §12 and the additions C1 to C7 (rust-actor `docs/agent-memory` at
b7407c88: `agent-memory-design.md` §10.2–10.3,
`skills-tools-files-design.md` §10.1). The runtime lead reviewed them; the
Kin lead accepted the review under the product owner's delegation.

| Item | Disposition |
|---|---|
| B1 `GetRunContext` audience | Done (§2.6, §12.1): on `kin-agents` with `act = runtime`, scope `run.context`. `kin-agents` accepts `runtime` for `run.context`, `run.land` and `run.transcript_grant` only; `kin-memory` and `kin-files` stay `skill`/`tool` (plus §12b's `jobs.report`). |
| B2 approval continuation | Done (§9a): in-run wait, then landing as `AWAITING_APPROVAL` with `pending`; continuation by a new `SendMessage` with a fresh message token and `{prev_run_id, app_approval}`; held state sealed for `approval_hold_seconds` (new required setting, ≤ 7 days, ≥ Kin's hold, Kin sets both); `continuation_expired`; `approval_mismatch` (Kin's addition); the held action runs first, exactly as hashed; `max_approvals_per_run` across the chain. |
| B3 shred | Done (§12.7): per-thread key and per-run keys over everything the runtime holds, journal payloads included; `ShredThread`/`ShredRun` answer `shredded` when unreadable, physical removal ≤ 24 h; read-back conformance test (§14). |
| B4 outputs and transcript | Done (§12.5): `LandedArtifact` (≤ 16); the transcript grant comes from `GetRunContext` (and `GetTranscriptGrant` when it expires), so no runtime `act` on `kin-files`; transcript JSON `v: 1`, ≤ 25 MiB (Kin's figure), never secrets, links or tokens. |
| S1 idempotency levels | Done (§12.1): `NO_SIDE_EFFECTS` for `GetRunContext`, the searches and reads, consistently, since the read set is an audit side effect; POST-only listener. Kin confirms against its generator when reviewing this draft. |
| S2 idempotency key | Done (§12.4): a request field `idempotency_key` (`<run_id>/<step_id>`, ≤ 128), not a header. |
| S3 ∩ skill | Done (§12.3): `allowed_tools` is the run-level set; the runtime intersects with `SkillPolicy.tools` at activation. |
| S4 builtins | Done (§12.3): mechanics `activate_skill`, `search_skills`, `update_plan` outside the catalogue; `builtin/bash`, `builtin/python`, `builtin/read_file`, `builtin/write_file`, `builtin/list_files`, `builtin/export_artifact` gated; Kin tools listed. |
| S5 labels | Done (§11.2, §12.2). |
| S6 `agent`, `grant` | Done (§2.4, §2.5, §12.8): verifiers before signers; the 1 KiB cap holds. |
| S7 `SendMessage` | Done (§12.6): only the new message, or a continuation; a history is refused. Since 2026-12-18 the app path is `threads.v1.ThreadService/SendMessage` and the new message is signed by the `messages` digest (§2.4). |
| C1 `GetFileLink` | Done (§12a) with the runtime's rules: the runtime's fetcher, never the sandbox; 5 minutes at request start; sha256 and size; 200 MiB deployment maximum checked first; label joined first; edge host in `INPUT_URL_HOSTS`. |
| C2 `CreateOutputGrant` | Done (§12a): no `space_id` (from the token); bound to the `mjti`. |
| C3 jobs | Done (§12b): `app-job+jwt`; `RunJob` answers `accepted`/`duplicate` by `job_id`; closed job-tool list (`ListJobTools`); inputs fetched at acceptance; separate job pool; `ReportJobResult` with the job call token; embeddings through LiteLLM under `model_class`. |
| C4 `allowed_tools` | Done (§12.3), with S3 and S4. |
| C5 memory and conversation | Done (§12), with B1 to B4, S1 and S2. |
| C6 space on control targets | Done (§10): optional `target.space`, matched against the thread settings' space. |
| C7 qualified names | Done (§12c): Kin's patterns (≤ 128); the name is not in skill hash v1 (fixtures unchanged, confirmed by Kin); the bundle path as one segment with `%2F`; model-facing aliases runtime-internal. |
| OpenBao credentials | Done (§12d) with all conditions: KV v2 mount per tenant, `kin-conn/<tenant>/<connection_id>` (changed 2026-12-18: one mount per app at `conn/<ak>`, entries `<tk>/<connection_id>`, §12d.2); Kin create/update/delete only, cert auth per deployment; path and version in events; egress-only reads; static secrets in v1; runtime-side HA and backup; offboarding. Pending the owner (§8 item 4). |

**Choices made in drafting** (not discussed in round 4; for the Kin lead's
review):

| # | Choice |
|---|---|
| D1 | `RunLanding.GetTranscriptGrant` (scope `run.transcript_grant`) for when the grant from `GetRunContext` expires during a long run. |
| D2 | A separate job call token (`runtime-job-call+jwt`) for `ReportJobResult`, since a job has no `sub`, `thread` or `mjti`. The signed objects become eight. |
| D3 | `ControlCommand.action` gains `cancel_run` (it was in §10a but missing from the proto) and `shred`; the cancel target is `{kind: "thread", id, mjti}` (new `target.mjti`). `ShredThread` and `ShredRun` carry a `shred` control command rather than a new signed type. |
| D4 | `UploadGrant.key_prefix`: the runtime picks the rest of the key, and the full key is the `blob_id` it reports. Grants live ≤ 1 hour. |
| D5 | `app/file_get` as the tool that stages an app file through `GetFileLink`; `builtin/write_file` in the built-in list. |
| D6 | Initial job tools `scan.malware`, `convert.document`, `embed.chunks`; `params` ≤ 16; inputs ≤ 64; `time_limit_seconds` ≤ 3,600; job document ≤ 32 KiB; outcomes `succeeded`, `failed`, `timed_out`, `refused` with a fixed reason code. |
| D7 | Rate limits for the new scopes (§3.5). |
| D8 | Request fields named `run_state` (as in `app.skills.v1`), not `run`. Shapes of `DataTools` messages (`DataHit`, `DocumentReadResponse`), default limits (10 hits, 4,000 tokens). |
| D9 | `LandRunRequest.label` (the final run label) and `PendingAction.held_until`. |
| D10 | Extra error values: `label_above_ceiling` on `GetRunContext`, the memory and data tools; `rate_limited` on every new RPC; `already_reported_differently` on `ReportJobResult`. |
| D11 | §9a: a `reject` also travels as a continuation and the model carries on; the continuation does not call `GetRunContext`; a held run continues at most once; the held label must still be under the ceiling. |

### Round 5 (Kin's review of draft 5 at 3c0e813; draft 6)

Verdict CHANGES, six blocking points; D1 to D11 accepted, some with
conditions. All applied.

| Item | Disposition |
|---|---|
| R5-1 (a) command responses | Done: `GetTranscriptGrant` and the output grant are `NO_SIDE_EFFECTS`; `CreateOutputGrant` renamed `GetOutputGrant` (Kin's suggestion); `WriteMemoryResponse.stored_label` removed (field 2 reserved) (§12.1, §12.4, §12a). |
| R5-1 (b) `max_len` | Done: the eleven `pattern` rules now have `max_len` (`sha256` 64, `action_hash` 71, `memory_id` 30, `document_id` and `section_id` 31). |
| R5-1 (c) `map` rules | Done: `UploadGrant.fields` is `repeated FormField {name, value}` (≤ 32, `SENSITIVITY_SECRET`); `JobClaims.params` is `repeated JobParam {name, value}` (≤ 16). |
| R5-1 (d) `_at` fields | Done as Kin's rule states it: the claim `decided_at` is renamed `decided`, a NumericDate like `iat` and `exp`. Every RPC field ending in `_at` is already a `Timestamp`. §2.7 states the mapping: signed-object time claims are NumericDate (`int64` in the views), RPC `_at` fields are `Timestamp`. |
| R5-2 grants (D4) | Done (§12.5, §13, §14): unique prefix bound to the `mjti` or `job_id` with `starts-with`; suffix `^[A-Za-z0-9._-]{1,128}$`, not `.` or `..`, full key ≤ 512 bytes; `409` on an existing key; `max_objects` (16 output, 1 transcript) and `max_bytes` on bytes received; blob checks on `LandRun` and `ReportJobResult` with an identical `blob_not_found`. |
| R5-3 continuation (D11) | Done (§9a, §12.2): `GetRunContext` resume mode (`resume = {prev_run_id}`, `act = runtime`, scope `run.context`) returns no items, the current `allowed_tools` and a fresh transcript grant after a live re-check, or `context_revoked`; the held tool is re-checked against the new `allowed_tools` and, for a skill, a fresh `GetStatus`, else `tool_not_allowed`; the person is told either way; on erasure Kin sends `ShredRun` and withdraws the card. Replaces "the continuation does not call `GetRunContext`". |
| R5-4 landing window | Done (§2.9, §12.5, §14): `run.land` and `run.transcript_grant` only, until the run's maximum life plus 24 hours; cancelled or shredded runs still 401. |
| R5-5 job token (D2) | Done (§12b, §13, §14): Kin checks the issuing tenant and target deployment, that the job is not cancelled, and the reporting window (first document's `iat` + `time_limit_seconds` + 24 hours); replays idempotent or `already_reported_differently`; outputs checked as R5-2 (e). |
| R5-6 shred | Done (§12.7, §12d): per-run content sealed under the run key, the thread key sealing only thread-level state; the landing and job outboxes sealed (per-job key for jobs), a shredded run's pending landing dropped and refused by Kin; event payloads **sealed** under the run key (the stream is durable), metadata readable; job sandboxes and inputs deleted at job end; tenant offboarding destroys the tenant key. |
| D3 | Done (§12.7): a `shred` is irreversible; no `resume` lifts it. |
| D6 | Done (§12b, §14): an embed job's `model_class` must clear the join of its inputs' labels, else `refused` (`model_class_not_cleared`). |
| D9 | Done (§13): Kin stores `max(reported label, join of the read set's labels)`. |
| Read set and live decisions | Added to §13 as Kin obligations (Kin-side, not blocking). |

**Choices made in drafting round 5:** the error code `tool_not_allowed`
(Kin offered it or `approval_mismatch`); `Resume` as a message carrying
`prev_run_id`; `UploadGrant.max_objects` as a field; a per-job key for the
job outbox; `model_class_not_cleared` as the refusal reason; `FormField`
values ≤ 8,192 characters; `key_prefix` ≤ 383 characters, so a 128-character
suffix stays within 512 bytes.

**Round 5 acceptance:** Kin accepted draft 6 (25a58ca) and asked for one
defence-in-depth line in §13: resume mode is served only for the previous
run recorded at the continuation's token issue. Added.

### Round 6 (the owner's decisions of 2026-12-16 and Kin's conditions; draft 7)

The product owner decided first-hand (relayed by the coordinator, 2026-12-16):
§8 item 5 confirmed; §8 item 4 changed to "the person's own access first";
context to tools both per thread and per message. Kin accepted these with
conditions; draft 7 writes them.

| Item | Disposition |
|---|---|
| §8 item 5 | Confirmed: approval hold up to 7 days (§8, §9a). |
| §8 item 4 | Decided in the new form (§8, §12d): per-person refresh tokens for outside and inside services in the runtime's OpenBao. |
| `auth_mode` order | Done (§12d.1): `token_exchange`, `person_consent`, `id_jag`, `static_key` (labelled shared identity); the inbound token never passes through. |
| Vault paths and rules | Done (§12d.2): `kin-conn/<tenant>/<connection_id>/<person>` (changed 2026-12-18 to `conn/<ak>` entry `<tk>/<connection_id>/<pk>`) and the static path; per-person transit key; minimal scopes shown to the administrator; 90-day idle default; every mint audited without token material; the broker reads and writes, Kin is write-only for static secrets and never touches per-person tokens. |
| Disconnect and erasure | Done (§12d.5): delete and revoke (RFC 7009), retried best-effort and audited; `erase_subject` (`app-control+jwt`, target `{kind: person, person}`, §10 rules) answered `applied` only once the person's key is destroyed; added to the action list. |
| Consent flow | Done (§12d.4) as a numbered sequence; `app-connect+jwt` with `nonce`, single-use `jti`, `exp` ≤ 10 minutes; `/callback` only with a valid unused intent whose nonce is the OAuth `state`; the broker redeems with its verifier; `ReportConnectCompleted` with `act` runtime and scope `connect.report`. Kin never sees a code or a token. |
| `connect.report` audience | `kin-files` (§2.6, §12d.4): the audience that already accepts run-less `runtime` tokens bound to a Kin-issued object; `kin-agents` binds through the `mjti`. |
| Inside services | Done (§12d.1): the same consent flow captures the person's IdP refresh token (`offline_access`); Kin keeps no sign-in IdP token. |
| Context (§12e) | Done: `ctx` in the settings document and the message token, both from Kin, run values from focus refs only, message wins; bounds; `runtime-tool-context+jwt` with `aud` the connection's qualified name and `ctx` filtered by `context_keys`, sent as `Agent-Context`; never seen or set by the model; outside services opt in; a hint, never authorisation; not logged with person ids. |
| Token cap | Raised to 2 KiB (§2.1), with the computation: a realistic message token with six `ctx` keys is 1,172 bytes. |
| Protos | `ThreadSettings.ctx`, `ContextEntry`, `MessageTokenClaims.ctx`, `ToolContextClaims`, `ConnectCallTokenClaims`, `ControlTarget.person` and kind `person`, action `erase_subject`, `app.connections.v1` (intent, descriptor, `ReportConnectCompleted`), `laenenai.agentruntime.connections.v1.PutConnection`. |
| §13, §14 | Obligations and tests added for each point. |

**Choices made in drafting round 6** (for the Kin lead's review):

| # | Choice |
|---|---|
| E1 | **PKCE.** The broker generates the pair at `/connect/start` and keeps the verifier; the intent carries **no** `code_challenge`, and the broker binds its pair to the intent's `nonce` (used as OAuth `state`). This differs from Kin's wording, where the intent carried the challenge. That would need Kin to fetch a challenge from the broker before signing, so the broker would hold a verifier for an intent that does not exist yet. |
| E2 | **Same-browser binding.** The broker sets a host-only `Secure` `HttpOnly` `SameSite=Lax` cookie at `/connect/start` and requires it at `/callback`, so an attacker cannot complete their own intent with a victim's consent. The intent reaches the broker by form POST, never in a URL. The return URL is fixed per issuer in configuration. |
| E3 | **Connection descriptors** (§12d.3): a new signed object `app-connection+jwt` and the runtime's `PutConnection`. The broker needs `auth_mode`, endpoints, scopes, `context_keys` and `max_idle_days`, and nothing in the contract delivered them. |
| E4 | **The static path holds the connection's own secret**: the static key for `static_key`, or the broker's OAuth client secret at the provider for the other modes. |
| E5 | **The IdP refresh token** is stored under the tenant's IdP connection (`idp_connection_id`), as a person entry like any other. |
| E6 | **Erasure order:** revoke at the providers best-effort for at most 5 minutes, then delete the entries and destroy the key, then answer `applied`. Revocation needs the token, so it cannot run after the key is gone. Disconnect retries revocation for up to 24 hours from a sealed queue. |
| E7 | **`ReportConnectCompleted`** is sent only on success; a refused or failed consent stores nothing and returns to Kin with an error code. `expires_at` is the sooner of the provider's refresh-token expiry and the idle horizon. |
| E8 | **The connect call token** (`runtime-connect-call+jwt`), with `intent` = the intent's `jti`, mirrors the job call token. Kin accepts it until the intent's `exp` plus 24 hours. |
| E9 | **`ToolContextClaims`** also carries `agent` and `grant` when set, beside the claims Kin listed. |
| E10 | **`ctx` ≤ 768 bytes** as compact JSON, and the **2 KiB cap for every token** (the call token was already 1,052 bytes). The settings document stays at 8 KiB. |
| E11 | A `ctx` change in the settings applies from the next run (it is not a restriction). |

### Round 7 (Kin's review of draft 7 at cd44318; draft 8)

Verdict CHANGES, four blocking points; E1, E4 to E8, E10 and E11 accepted,
some with conditions. All applied.

| Item | Disposition |
|---|---|
| R7-1 connect CSRF | Done (§12d.4): `Origin` check at `/connect/start` (403 otherwise); the token stays **pending** (sealed, unusable, deleted and revoked after 10 minutes) until Kin's return page confirms its session is the one that asked for the intent and belongs to `person`, then `ConfirmConnect` with a Kin-signed `app-connect-confirm+jwt` (`confirm` or `discard`) over mTLS; `response_mode=query` required, `form_post` refused; mix-up defence by both a redirect URI per connection (`/callback/<connection_id>`) and the RFC 9207 `iss` check against the new descriptor field `issuer`. |
| E1 PKCE | Accepted with conditions (§12d.1, §12d.4): S256 only; providers without PKCE cannot use the flow; the verifier is deleted when the code is redeemed. |
| R7-2 descriptors | Done (§12d.3): provider endpoints, `issuer`, `idp_connection_id` (and `operator`) and the `endpoint` host are immutable, a change is `invalid_argument`; `scopes` only shrink; private, loopback, link-local and unspecified addresses refused at `PutConnection` and at every use after DNS resolution, connecting to the checked address. |
| R7-3 erasure vs backups | Done (§12d.6, §12d.2): backups ≤ 30 days; the post-restore sweep through `app.threads.v1.DestructionLog.ListDestructions(since)` with a sync call token (`aud` `kin-files`, `act` runtime, scope `erase.sync`), before serving anything; `seq` makes the replay safe; live copies sealed under or flushed with the person's key; Kin's OpenBao identity has no transit policy; restore drill in §14. |
| R7-4 tool context token | Done (§12e): pairwise `sub` for outside services, `"pw_" + base64url(HMAC-SHA256(K_tenant, connection_id ‖ 0x00 ‖ person))`; `tenant`, `space`, `thread`, `mjti`, `agent`, `grant` omitted for outside services unless listed in `context_keys`; full set for runtime- and Kin-operated tools; Kin never accepts the token as authorisation. |
| E4 | Accepted; `private_key_jwt` (RFC 7523) preferred where the provider supports it (§12d.1, §12d.2). |
| E5 | Accepted with care (§12d.1): minimal IdP scopes; sender-constrained (DPoP or mTLS) where supported; IdP connection idle default 30 days; revoked at the IdP on disconnect and erasure. |
| E6 | Accepted (§12d.5): a revocation still failing at 5 minutes is abandoned and audited, never retried after the key is gone; the answer is asynchronous to the command's 300 s life. |
| E7, E8 | Accepted; the report follows `ConfirmConnect`; idempotent by the intent's `jti` (§12d.4). |
| E10 | Accepted, with the header-limit rationale (nginx 8 KiB per line, Node.js 16 KiB total, Envoy 60 KiB) (§12e). |
| E11 | Accepted. |

**Choices made in drafting round 7** (for the Kin lead's review):

| # | Choice |
|---|---|
| F1 | **`ConfirmConnect` form:** a Kin-signed `app-connect-confirm+jwt` carried on the runtime's `ConnectionService.ConfirmConnect` over mTLS, the same form as every other Kin-to-runtime command (settings, approvals, controls, descriptors). One object carries both `confirm` and `discard` (no separate `DiscardConnect`), with `person` = Kin's session person, checked by the broker against the intent. |
| F2 | **Mix-up defence: both**, a redirect URI per connection and the RFC 9207 `iss` check where the provider sends it, because many providers do not send `iss` yet. |
| F3 | **`operator`** (`outside` / `runtime` / `kin`, immutable) on the descriptor decides the tool context token's claims. The full claim set stays for runtime- and Kin-operated tools, as Kin's review allowed. |
| F4 | **Pairwise encoding:** HMAC-SHA256 with a per-tenant transit HMAC key (never exported, destroyed with the tenant), message `UTF-8(connection_id) ‖ 0x00 ‖ UTF-8(person)`, encoded as `pw_` + 43 base64url characters. |
| F5 | **Reserved `ctx` keys:** `tenant`, `space`, `thread`, `mjti`, `agent`, `grant` cannot be `ctx` keys, so `context_keys` can name them without ambiguity. |
| F6 | **`erase.sync` on `kin-files`**, consistent with E8, through a new **sync call token** (`runtime-sync-call+jwt`) that names no tenant: Kin answers for every tenant it holds at the deployment named by `iss`. `since` = the backup's time minus one hour. Kin keeps destructions for at least 31 days (backups ≤ 30). |
| F7 | **`offboard_tenant`** as a Kin-signed control action, so tenant destruction is in Kin's destruction log and replayed by the sweep. The runtime's own operator destructions are replayed from its audit log kept outside the restored stores. |
| F8 | **The return to Kin** carries the intent's `jti` (not a separate pending id); the pending token lives 10 minutes. |
| F9 | `ListDestructions` is a `List*` RPC with `page_size` and `page_token`, `NO_SIDE_EFFECTS`; Kin confirms it against its generator's rules for `List*` methods. |

### Round 8 (Kin's review of draft 8 at d37707b; draft 9)

Verdict CHANGES, one point; R7-1 to R7-4 closed; F1, F2, F5, F7, F8 and F9
accepted, F3, F4 and F6 accepted with conditions. All applied.

| Item | Disposition |
|---|---|
| R8-1 sweep scope | Done (§12d.6): `ListDestructions` becomes `app.threads.v1.CommandLog.ListCommandsSince(since)` (file `command_log.proto`), returning every control command (`stop`, `resume`, `cancel_run`, `shred`, `erase_subject`, `disconnect`, `offboard_tenant`), the latest descriptor per connection and the latest settings document per thread, re-signed, oldest first; applied by the usual `seq`, `version` and `settings_version` rules (idempotent, older ignored); the runtime stays closed until the last page is applied; scope renamed `erase.sync` → `commands.sync`; the §14 drill covers a disconnect, a removed connection, a scope shrink, a stop and resume, and a tightened ceiling. |
| Disconnect as a command | Done (§12d.5, §10): `app-control+jwt` `action: disconnect`, `target: {kind: "person", person, connection_id}` (new `target.connection_id`); a whole connection is removed by a `removed` descriptor. |
| R7-1 note | Done (§12d.4): a second confirm or discard for an intent answers `stale` (new `ConfirmConnect` state); the return URL never carries the `nonce`; Kin keeps its session cookie `SameSite=Lax` (§13). |
| F3 condition | Done (§12d.3): `operator: runtime` or `kin` only for hosts on the runtime's configured lists, else `invalid_argument` at `PutConnection`; a host later removed from the list gets the outside claim set. |
| F4 condition | Done (§12e): `K_tenant` is never rotated (key version 1 for good); a compromise is a tenant re-key event (new key, outside connections recreated under new ids, reconsent, services told). |
| F6 conditions | Done (§12d.6): exactly the commands Kin originally signed with `aud` = the deployment named by `iss`, nothing for other deployments; every `reason` in the list is empty. |

**Choices made in drafting round 8** (for the Kin lead's review):

| # | Choice |
|---|---|
| G1 | The RPC is named `ListCommandsSince` and the service `CommandLog`; the file is renamed `command_log.proto`. It keeps the `List*` shape Kin confirmed for F9; items are up to 8 KiB, so a descriptor or a settings document fits. |
| G2 | **Settings documents are replayed too** (latest per thread), since a ceiling or limit tightened after the backup is a revocation as well; a thread the restored runtime does not hold is skipped. Approval commands, connect confirms and job documents are **not** replayed: the restore lost the state they act on, and each heals on its own (`continuation_expired`, reconnect, Kin's job retries). |
| G3 | **Every** `reason` in the list is empty, not only those of destructive actions: a `stop`'s reason is free text too, and the list is public-sensitivity. A replayed stop shows a generic "stopped by Kin". |
| G4 | **Disconnect as a control action** rather than a descriptor state, because it is per person, while the descriptor is per connection; a whole connection still goes through `removed`. No command lifts a disconnect; reconnecting is a new consent flow. |
| G5 | **F3, both behaviours.** A wrong `operator` is refused at `PutConnection` (Kin's wording), and a host that later leaves the configured list is treated as `outside` at use (the coordinator's wording). Either way, full ids reach only configured hosts. |
| G6 | **The F4 re-key procedure** gives outside connections new `connection_id`s and makes persons reconsent, so no old token or old id survives. |

### Round 9 (Kin's acceptance of draft 9 at a6a5b6e)

Kin accepted draft 9 and G1 to G6, subject to two last items, with no
further review round. Both applied; the contract is **ACCEPTED by both
leads**, and the product owner's decisions are recorded in §8.

| Item | Disposition |
|---|---|
| R9-1 secrets and restore | Done (§12d.3, §12d.6, §13, §14): `secret_version` in the **connection descriptor** (the Kin-signed object the sweep replays), a counter of Kin's own written inside the entry (not the KV version, which a restored store would reuse), the secret written before the descriptor; a connection whose stored secret is older is unusable, the broker sends `ReportSecretOutdated` (sync call token, new scope `connections.report`), Kin shows "re-enter credentials"; covered by the restore drill. |
| R9-2 (a) old signatures | Done (§12d.6): after reopening, a Kin-signed object with `iat` before the reopening is refused (no leeway) unless it came through `ListCommandsSince`; in-flight message tokens are refused and Kin resends with fresh ones. |
| R9-2 (b) pending tokens | Done (§12d.6): on opening, restored pending connect tokens older than 10 minutes are deleted and revoked. |

### Erratum E-1 (after acceptance; from the credentials spike)

The credentials spike (agentgateway OSS v1.8.1, Keycloak 26.8.1) showed that
RFC 8693 with an externally issued subject token needs Keycloak preview and
deprecated features, and that Keycloak then created a user for an unlinked
subject. RFC 7523 worked with default features and refused unlinked
subjects. Kin accepted this erratum with two additions.

| Item | Disposition |
|---|---|
| `exchange_grant` | Done (§12d.1a, proto `ExchangeGrant`, descriptor field 24): `jwt_bearer` (RFC 7523, default and recommended) or `token_exchange` (RFC 8693, only where the IdP refuses unlinked subjects); immutable (§12d.3). |
| Connect-time probe (Kin) | Done (§12d.1a, §14): an assertion for a random unlinked `sub` must be refused, else `idp_links_unknown_subjects`. |
| No preview features (Kin) | Done (§12d.1a): an IdP needing preview or deprecated features is unsupported for that grant. |

### Erratum E-2 (after acceptance; from runtime R1 planning)

| Item | Disposition |
|---|---|
| Replay key space | Done (§13): the runtime keys Kin-signed tokens' and commands' `jti`s as `kin:<iss>:<jti>`, across all such types; Kin's signer uses random 128-bit `jti`s, unique across all types from one issuer — the message token (`app-message+jwt`), a control command (`app-control+jwt`), an approval command (`app-approval+jwt`), the connect intent (`app-connect+jwt`), the connect confirm (`app-connect-confirm+jwt`), the connection descriptor (`app-connection+jwt`) and the job document (`app-job+jwt`) — with a test in Kin's P4 suite. The settings document carries no jti; it is ordered by settings_version (§2.8). Accepted by the Kin lead. |

### Addendum O-1 (after acceptance; observability)

| Item | Disposition |
|---|---|
| Trace context and correlation | Done (§15): `traceparent` on every boundary call, recorded as a link and never a parent, with no effect on sampling; malformed or oversized context dropped silently; no `tracestate` across the boundary; `correlation_id` = `mjti`, `causation_id` = the causing event's id or the Kin object's `jti`; no tenant, thread, person or organisation id (or pseudonym) in telemetry. Agreed by the Kin lead; runtime design approved by the owner 2026-12-17. |

### Addendum N-1 (after acceptance; multi-app)

| Item | Disposition |
|---|---|
| Neutral names, per-issuer aliases, strict types, per-issuer separation | Done (§16). Agreed by the Kin lead with three conditions (aliases per issuer only; one object type per endpoint across aliases; the issuer in every runtime key that holds tenant data); runtime multi-app design approved by the owner 2026-12-17. Conformance NAM-1, NAM-2 and SEP-1. |

### Erratum E-3 (after acceptance; from runtime R3 planning)

| Item | Disposition |
|---|---|
| Approve on a non-pending approval | Done (§9): the same (run, approval, decision, approver) re-signed by Kin's outbox answers the original success (idempotent retries); a different decision or approver, or a held, expired or unknown approval, is `failed_precondition` `approval_not_pending`; the approver is compared exactly as Kin signs it (Kin's per-tenant keyed id; no runtime key) and never logged or used in telemetry. Conformance APNP-1..3. Agreed by the Kin lead. |

### Erratum E-4 (after acceptance; optional space)

| Item | Disposition |
|---|---|
| `space` in the thread settings is optional | Done (§2.3, proto `ThreadSettings.space` with `IGNORE_IF_ZERO_VALUE`): Kin's direct conversations and private assistant threads under them have no space; a non-empty space must be well-formed; an update may set, change or clear it, and stop matching always uses the current settings (Kin lead's ruling, round 3); space-scoped stops never match a thread without a space (§10, Kin lead 2026-12-17). Conformance SPC-2 and SPC-3. Raised by the runtime's R3 plan review (round 2, R2-6). |

### Erratum E-5 (after acceptance; cancelling a held run)

| Item | Disposition |
|---|---|
| Cancel of a landed run | Done (§9a.9): a held (`AWAITING_APPROVAL`) run's cancel moves the hold from held to cancelled atomically and answers `applied`, after which a continuation is refused and the held action never runs; a final run's cancel is `stale`; a continuation claims only after moving held to decided atomically. Kin lead's ruling (R3 plan review round 4). Conformance CAN-7 (cancel first), CAN-9 (continuation first), CAN-8 (final run). |

### Rename N-0 (neutral terms, first step of the one-protocol migration)

| Item | Disposition |
|---|---|
| Neutral runtime terms | `ApplyKinControl` → `ApplyAppControl` (and its request/response messages); `ApproveRequest.kin_approval = 5` and `Continuation.kin_approval = 2` → `app_approval` (**the binary wire format is unchanged; JSON and Connect field names change**); `cancelled {by: kin}` → `cancelled {by: app}`; the runtime's derived thread key named `at_…`. Signed-object `typ` names and the contract's directory name change in the next step (one-protocol design, migration Task 1), with the Kin lead's agreement. |

### Addendum W-1 (run signals and event durability; approved by the owner on 2026-12-18, merged at d9d2fbd)

| Item | Disposition |
|---|---|
| Push, not poll | Done (§17; approved by the owner 2026-12-18, merged at `d9d2fbd`), after the owner's pushback relayed by the Kin lead: the runtime pushes `approval_requested`, `approval_resolved` and `run_stopped` through `ReportRunSignal` from a durable outbox (`ACCEPTED`/`DUPLICATE`/`STALE`); `WatchRun` is live viewing only, no heartbeat; 8-day retention with `events_expired`, never outliving a shred; Kin's deadline timer calls a minimal `GetRunStatus` once, then cancels and marks the run lost. Revised after the runtime's W-1 review (W1-1..W1-8): `run.signal` in the §2.9 window until `max(max life, held_until) + 24 h`; held transitions emitted by their CAS winner through the per-run outbox with a per-run counter; one signal in flight per run, seq "greater than", STALE audited; signals keyed by `mjti` before the run id is known; `action_hash` over the signal's own tool and arguments; pending signals sealed and dropped on shred; `GetRunStatus` authentication and `not_found` = `unknown`; closed `run_stopped` reasons. Kin's decisions afterwards: `WatchRun` on Kin threads requires a Kin-signed watch token (`kin-watch+jwt`, 60 s to open) on top of mTLS, while `GetRunStatus` stays mTLS-only; a cancelled run emits `run_stopped` (`stopped_by_kin` / `stopped_by_operator`). Round 2 of the runtime's review: every held transition (and a running run's pending-approval cancel) changes the approval record inside a journaled handler of the run's outbox object, with the author recorded, and enqueues in that handler; `signal_id` is deterministic per (run, transition) and seq is assigned by the outbox object; the §10a.3 cut keeps `run.signal` open; a running run emits `approval_resolved{cancelled}` then `run_stopped`; the interim tool name until R2 is stated; `WatchRun` streams close at run end, on shred and at the run's maximum end at the latest. Round 3: every approval-record change, the run's own included, goes through the outbox object's handler, so seq order matches state order; delivery is one short attempt per invocation with a 10 s HTTP timeout and a delayed self-message, never holding the object; a run's other signals are enqueued by a journaled call right after their step. Round 4: a run resolves its pending approval through the outbox object before enqueueing `run_stopped`, so the order holds whoever gets there first; delivery's HTTP call runs outside the object's lock (a shared read, then a short `Ack`/`Fail`), with a 3 s attempt timeout (≤ a third of callers' 10 s), one chain per run, and the cutoff re-read on every attempt; Kin checks `signal_id` before seq. Rebased onto the neutral rename (N-0) and the one-protocol design: `stopped_by_app`, `thread_ended`, `app.agents.v1.RunSignals` (Kin's audience is Kin's configuration), `app-watch+jwt` for every app's `WatchRun`, `ApplyAppControl`, `app_approval`, `at_`, `cancelled {by: app}`; "Kin" in §17 reads as the app on the receiving side; signals only for apps with `signals`, with `GetRunStatus` as the reconciliation for apps without; the §2.6 `act` table keyed by scope. Kin lead's review of 15a7583: `WatchRun` safety-relevant only as the in-run approval channel of apps without `signals` (a missed approval is refused, never held or run); suspension pauses and drops nothing; the scope-keyed `act` table pinned by AUD-5. Conformance SIG-1..25, WAT-1..2, WAT-5..10, AUD-5. |

### Change M-1 (2026-12-18, approved by the owner): every app signs its messages; an app start-run call

| Item | Disposition |
|---|---|
| `messages` digest | §2.4: the optional `history` claim becomes the required `messages` claim for every app, over exactly the request's messages (one new message with `context`, the full history without, the empty list for a continuation). A token carrying `history` is refused as an unknown member (HIS-8). Vectors: `conformance/messages-vectors.json` (adds `single-new-message`). |
| App start-run call | §2.4: `laenenai.agentruntime.threads.v1.ThreadService/SendMessage` with `thread_id`, `messages`, `input_files`, `continuation`, `output_grant`; bearer `app-message+jwt`; the output grant is bound by the new `outputs` claim (HIS-10). The legacy v1 `SendMessage` is not an app path and is refused for apps from R3 Task 12 (SND-2). |

### Change T-1 (2026-12-18, approved by the owner): app name and model key

| Item | Disposition |
|---|---|
| Issuer `name` | §2.2: every issuer entry has a required `name` (`^[a-z][a-z0-9-]{1,30}$`, unique, not id-shaped, never derived from a tenant, person or organisation). It is the `app` label on metrics and an attribute on spans and logs, and the only app identity in telemetry (TEL-1 revised; MET-1, MET-2). |
| Per-app model key | §2.2: optional `litellm_key_ref`, exactly `model-keys/<name>`; an unreadable key refuses the model call (`model_key_unavailable`), no fallback (MET-3, MET-5). |
| Model-call metadata | §2.2: `{app, tenancy}` with a keyed, versioned tenancy tag (`tm<v>_…`, HMAC under the runtime-only secret `runtime/telemetry/tenancy-tag`), never the `tn_` key; fails closed (MET-4, MET-6, MET-7). LiteLLM is inside the trust boundary; no callback sends metadata out. |
| What apps sign or send | Unchanged. |

### Change TG-1..TG-3 (2026-12-18, approved by the owner; reviewed by the Kin lead): tool tokens and app-hosted tools

| Item | Disposition |
|---|---|
| TG-1 `tools` capability | §2.2 (capability row), §2.6 (the `tools` audience: unique across all capabilities; the narrowed exceptions to AUD-5 and to "`act = runtime` tokens stay inside the runtime"). |
| TG-2 tool tokens | §12f: the call token `runtime-tool+jwt` (§12f.1) and the list token `runtime-tool-list+jwt` (§12f.2) on the §2.5 call-token model; what the app checks (§12f.3) and what toolgw forwards (§12f.4); both `typ`s in §2.7. Conformance TGW-1..TGW-24. |
| TG-3 qualified names | §12c: `<provider>/<tool>` for operator-configured providers. |
| Source | toolgw design `docs/specs/2026-12-18-toolgw-design.md` §7.5 at `f57fea2`, carried over word for word except for headings, cross-references to the design, the §2.2 row and §2.6 placement of TG-1, the written-out provider-name rule of TG-3, the new §2.7 `typ` table, and phase `TG` (the toolgw plan) for the TGW cases. |

### Change A-1 (2026-12-18, agreed with the Kin lead): one meaning of `app` in every runtime token

| Item | Disposition |
|---|---|
| The gap | The runtime has emitted `app` in `runtime-call+jwt` since `51152f9` (`internal/appauth/calltoken.go`) as the entry's `iss` URL (one-protocol design §12.5, R2-5), but §2.5's claim table had no row; §12f defined `app` as the `ap_` key. |
| The decision | **Unify:** `app` is the issuer's app key `ap_…` (§12d.2) in every runtime-minted token that carries it; §2.5 holds the single definition, and §12f refers to it. The app checks it against its own key, computed once from its `iss`. |
| Which tokens | §2.7's table: `runtime-call+jwt`, `runtime-job-call+jwt`, `runtime-connect-call+jwt`, `runtime-sync-call+jwt`, `runtime-tool+jwt`, `runtime-tool-list+jwt` carry it; `runtime-tool-context+jwt` does not (it goes to connected tools, possibly outside services). |
| Conformance | APP-1 (missing), APP-2 (another app's key), APP-3 (an `iss` URL instead of the key): each refused; side both. |
| Runtime code | The runtime must change its call token from the `iss` URL to the `ap_` key (and add `app` to the job, connect and sync call tokens) before an app enforces APP-3. The pin date is the owner's call. |

### Fix R-1 (2026-12-18, found by the Kin lead's review): reference JCS at Decimal's exponent limits

| Item | Disposition |
|---|---|
| The bug | `reference/jcs.py` raised an uncaught `decimal.Overflow` (a crash, not a refusal) for numbers with an exponent from about `1e1000000` to `1e999999999999999999`: `abs()` applied Python's default decimal context (`Emax` 999999). |
| The fix | the magnitude check uses `copy_abs()`, which applies no context, and a `decimal.Overflow` is caught as `unsafe_number`. Such a number is valid JSON outside I-JSON's safe range, so `unsafe_number`; an exponent beyond `decimal.MAX_EMAX` (about 10^18) stays `invalid_json` (not readable). Tiny magnitudes (large negative exponents): `decimal` does not trap underflow, so they read as the double 0 and canonicalise to `0`, as before; beyond the smallest exponent `decimal` can read, `invalid_json`. |
| Vectors | `fixtures/jcs-vectors.json` gains 12 boundary vectors (`exp-*`: ±999998, ±999999, ±1000000, ±1000001, ±(10^18 − 1), ±10^20), their expectations computed by the fixed `jcs.py`. |
| Rules | **No rule change** (§9.1 is unchanged): a reference-implementation fix only. |

### Change P-1 (2026-12-18): protos for GetRunStatus and ReportRunSignal

| Item | Disposition |
|---|---|
| The gap | §2.2 and §17 define `RunService.GetRunStatus` and `app.agents.v1.RunSignals.ReportRunSignal` in prose, but no proto defined either, so neither side could generate a client or server for them. |
| The change | `laenenai/agentruntime/v1/runtime.proto`: `RunService.GetRunStatus` (`NO_SIDE_EFFECTS`) with `GetRunStatusRequest {tenant, run_id}` and `GetRunStatusResponse {state, held_until}`, `state` a closed enum (`running`, `awaiting_approval`, `held`, `ended`, `unknown`). `tenant` is a field because the call carries no signed object and another tenant's run must answer `not_found`; it is named as the watch token's `tenant` claim. `app/agents/v1/agents.proto`: service `RunSignals.ReportRunSignal` (`IDEMPOTENT`; errors `UNAUTHENTICATED`, `INVALID_ARGUMENT`, `RATE_LIMITED`, `UNAVAILABLE`, no new `AgentsError` value) with `ReportRunSignalRequest {signal_id, run_id, mjti, seq, oneof body}`, the bodies `ApprovalRequestedSignal`, `ApprovalResolvedSignal` and `RunStoppedSignal`, the enums `ApprovalOutcome`, `RunStopOutcome` and `RunStopReason`, and `ReportRunSignalResponse.Result` (`ACCEPTED`, `DUPLICATE`, `STALE`). The arguments travel as `arguments_json`, the JCS text of the arguments object (§9.1), so the app recomputes `action_hash` over exactly what the runtime hashed; the label is `app.threads.v1.SensitivityLabel`. |
| Wire | Additive: one new method on the runtime's `RunService`, one new service in `app.agents.v1`, and the claims `sig` (15) and `sseq` (16) in `CallTokenClaims`; no existing field, number or name changes. Bounds tightened on existing fields: `PendingAction.tool` (the pattern below, which widens it to interim and TG-3 names and narrows nothing a qualified name used), and `ApproveRequest.confirmation` and `ApprovalCommand.confirmation` (printable ASCII). |
| Conformance | SIG-1..25, CAP-9 and the §17 prose cover both calls (SIG-5 and SIG-23 read `GetRunStatusResponse`, SIG-1 and SIG-11 read `ApprovalRequestedSignal`). New after Kin's review: SIG-26 (oversize arguments), SIG-27 (depth over 64), SIG-28 (a tool with a control, bidi or zero-width character), SIG-29 (a confirmation outside printable ASCII), SIG-30 (`sig` mismatch), SIG-31 (`sseq` mismatch), SIG-32 (`seq` and `sseq` bounds), SIG-33 (a body whose recomputed `signal_id` differs). APR-1 covers the new depth vectors in `fixtures/jcs-vectors.json`. |
| Rules | **One rule added:** §17 named `run_stopped`'s outcome without its values. The outcome is now the closed set `cancelled`, `stopped`, `failed`, fixed by the reason (`cancelled` for `stopped_by_app`, `thread_ended`, `stopped_by_operator`; `failed` for `failed`; `stopped` otherwise), and a mismatched pair is `invalid_argument`. `RunOutcome` is not reused: it has no `cancelled` (a cancelled run does not land) and has values `run_stopped` never sends. **Rules added after Kin's review:** (1) §9.1: arrays and objects nested deeper than 64 are refused (`too_deep`), counted before parsing (`reference/jcs.py` and the Go, Python and Rust SDKs enforce it); an action whose arguments' JCS form exceeds 65,536 characters cannot be approved (`arguments_too_large`), the bound of `arguments_json`. (2) §17: `ApprovalRequestedSignal.tool` and `PendingAction.tool` match `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`, because a control, bidi or zero-width character could disguise a destructive tool on an approval card. (3) §9: every confirmation phrase field is printable ASCII, `^[\x20-\x7E]{0,200}$`, and the runtime falls back to a random code rather than generate another. (4) §2.5, §17: a `run.signal` call token carries `sig` (the `signal_id`) and `sseq` (the `seq`); the receiver recomputes `signal_id` from the run id and the body's transition and refuses (`invalid_argument`) unless the recomputed id, `signal_id` and `sig` agree and `seq` equals `sseq`. Kin asked for `sig`; `sseq` is added because a captured token could otherwise re-post its signal with the largest `seq` and make every later signal `STALE`. (5) `seq` is bounded to 1..2^53 − 1, because it travels as a JWT number and §9.1 refuses larger integers. |

### Change P-2 (2026-12-19): run_stopped reasons for operator stops and unreadable controls

| Item | Disposition |
|---|---|
| The gap | §17 said `stopped_by_operator` for "an operator kill", which read as covering the operator's kill switches too. With P-1's outcome rule that made a kill-switched run `cancelled`, which means "does not land", while such a run does land (`RunOutcome` `STOPPED`). §17 also did not say what an app should make of `controls_unavailable` on a run that may have been cancelled. |
| The change | §17: `stopped_by_operator` is an operator's cancel of a single run; an operator's kill switch (the `runs` or `model` stop switch) ends a run with reason `policy` (outcome `stopped`), and the run lands. A `run_stopped` with reason `controls_unavailable` may belong to a run that was cancelled while the runtime could not read its control records and will not land; the app treats it like a cancelled run. |
| Wire | None: no field, value or rule of the wire changes; the reason list and the outcome-by-reason rule of P-1 are unchanged. |
| Conformance | SIG-14 (unchanged text) is read with this clarification. |

### Change P-3 (2026-12-19): run_stopped reason for the app's own stops

| Item | Disposition |
|---|---|
| The gap | §17 did not say which reason a running run ended by an `ApplyAppControl` `stop` uses. Read as `stopped_by_app`, P-1's outcome rule made such a run `cancelled`, which means "does not land" (§12.5), while a stopped run lands (`RunOutcome` `STOPPED`), exactly the contradiction P-2 resolved for the operator's kill switch. |
| The change | §10, §17: an `ApplyAppControl` `stop` is the app's kill switch, not a cancel. A stop ends a run when it covers the run itself: its tenant, space, thread or run, or a skill the run's message token names (whether or not it activated it). A `tool` stop withholds that tool and the run goes on; it ends a run only when it covers a continuation's held action. A run so ended ends with reason `policy`, outcome `stopped`, and lands with `RunOutcome` `STOPPED`. A pending approval the stop covers is resolved first with `approval_resolved{cancelled}`: the approval is cancelled, not the run; a stop that covers the run then ends it with `policy` at its next check. In R3 no `LandRun` follows (LND-4 is R4), so on `run_stopped{policy, stopped}` the app treats the run as final. `stopped_by_app` stays reserved for the app's `cancel_run` (§10a), outcome `cancelled`, no landing. §17 also now says that a pending approval resolved before any final `run_stopped` resolves with outcome `cancelled` (it said "the matching outcome"). |
| Wire | None: no field, value or rule of the wire changes; P-1's reason list and outcome-by-reason table are unchanged. |
| Conformance | SIG-14 (unchanged text) is read with this clarification: `stopped_by_app` is `cancel_run` only. New SIG-34 (R3): a run ended by an app control `stop` (of its thread, or of the tool of a continuation's held action) emits `run_stopped` with reason `policy` and outcome `stopped`, and `cancel_run` still emits `stopped_by_app`, outcome `cancelled`. New LND-4 (R4): such a run lands with `RunOutcome` `STOPPED`; it is asserted when `LandRun` exists (R4), since the runtime does not land runs in R3. |

### Change P-4 (2026-12-20): a re-signed control finishes its command; equal-seq `stale` is success

| Item | Disposition |
|---|---|
| The gap | §10 said a command with the same `seq` and a new `jti` "is not applied and is answered `stale`". It did not say what happens when the first attempt wrote its `seq` and then failed before its remaining steps (for a `cancel_run`: cancelling the run's record, its pending or held approval, or a running run's cancel promise): a re-signed copy answered `stale` could leave the command half done, and an app reading `stale` as "superseded" would stop re-signing a command that never took full effect. |
| The change | §10 Lifetime and retries: a re-signed copy (same seq) also makes the runtime finish any step of that command a failed first attempt left undone, and the runtime answers only after those steps are done or durably scheduled. Its answer follows the Ordering rule: for an equal seq, `stale` means this command is already in effect (including any steps the retry finished); Kin stops re-signing it and ends that outbox entry as success, not as superseded. §10 Ordering, §13 (Kin's controls) and §14 (control ordering, run cancel) say the same. |
| Wire | None: no field, value or rule of the wire changes; `ApplyAppControl` still answers `applied` or `stale`. |
| Conformance | New CAN-10 (§10a, runtime, R3): kill `AppControl/Cancel` after the seq write; a re-signed copy (same seq, new jti) answers `stale` only after the run is cancelled: its record cancelled, any pending or held approval cancelled, or, for a running run, its cancel promise resolved. |

### Change P-5 (2026-12-20, Kin accepted 2026-12-21): run_stopped reason for a tenant's direct cancel

| Item | Disposition |
|---|---|
| The gap | §17 named `stopped_by_operator` only for "an operator's cancel of that single run". A run can also be cancelled by its own tenant directly, through the runtime's `CancelRun` RPC (a user's `/cancel`), which is neither the app's `cancel_run` (§10a, `stopped_by_app`) nor an operator's. §17 did not say which reason such a run's `run_stopped` carries. |
| The change | §17: `stopped_by_operator` is an operator's or the tenant's own direct cancel of that single run (`CancelRun`), outcome `cancelled`; the run does not land. This is what the runtime already sends. `stopped_by_app` stays reserved for the app's `cancel_run` (P-3) and an operator's kill switch stays `policy` (P-2). |
| Wire | None: no field, value or rule of the wire changes; P-1's reason list and outcome-by-reason table are unchanged. |
| Conformance | SIG-14 (unchanged text) is read with this clarification. New SIG-35 (R3): a running run cancelled through `CancelRun` emits `run_stopped` with reason `stopped_by_operator` and outcome `cancelled`. |
