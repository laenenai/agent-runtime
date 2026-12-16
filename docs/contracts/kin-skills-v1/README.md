# Contract kin-skills-v1: threads, context tokens and skill delivery between Kin and the agent runtime

- **Status:** AGREED BASE, accepted by both leads on 2026-12-16 at commit
  0fc4ad8 (plus the `seq`-source note in §13). §12 (memory) is PENDING the
  product owner. §8.2 (fail behaviour) and §10a (run cancel) were decided by
  the product owner on 2026-12-16.
  History: DRAFT 4. Agreed between the agent-runtime lead and the Kin lead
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
  - `kin.skills.v1` and `kin.threads.v1` (Kin is the server or the signer): Kin.
  - `laenenai.agentruntime.threads.v1` (the runtime is the server): agent-runtime.
- **Versioning:**
  - A breaking change means `kin-skills-v2`, with a new path, packages and
    hash version.
  - Additive proto fields are allowed within v1, except in the **six signed
    objects**: the settings document, message token, call token, approval
    command, control command and input manifest. Their receivers refuse
    unknown members, so adding a claim later needs every verifier updated
    first, then the signer.
- **Files:**
  - [`kin/skills/v1/skills.proto`](kin/skills/v1/skills.proto): `SkillDelivery`.
  - [`kin/threads/v1/thread_settings.proto`](kin/threads/v1/thread_settings.proto):
    the settings document, `SensitivityLabel`, `RunState`, `GetThreadSettings`.
  - [`kin/threads/v1/signed_documents.proto`](kin/threads/v1/signed_documents.proto):
    the claims of the message token, call token, approval command, control
    command and input manifest.
  - [`laenenai/agentruntime/threads/v1/threads.proto`](laenenai/agentruntime/threads/v1/threads.proto):
    the runtime's `CreateThread` and `UpdateThreadSettings`.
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
  - it keeps its own independent kill switch (`artctl kill skill`).
- A skill must pass both kill switches (§10).
- **Policy comes from the approved record.** Everywhere Kin states a skill's
  policy (`SkillHit.policy` in `GetSuggestedSkills` and `SearchSkills`, and
  `SkillState.policy` in `GetStatus`), the hash, `tools`, `max_classification`
  and `requires_local_model` come from the approved version's record in Kin,
  never from the bundle's own front matter at serve time. The runtime may only
  **narrow** `tools`, by intersecting them with the bundle's `allowed-tools`;
  it never widens them.

## 2. Threads, settings and tokens

### 2.1 The model

- **Settings are set once per thread** in a Kin-signed document (§2.3) that
  Kin hands to the runtime with `CreateThread`, and changes with
  `UpdateThreadSettings` (§2.8).
- **Tokens carry context only:** who (person), where (tenant, space, thread),
  which run (`mjti`) and, for call tokens, through what (`act`). No
  permissions, roles, skills or limits. Target size: about 300 to 400 bytes;
  a token over 1 KiB encoded is refused.
- **Kin decides every call live** (§2.10), and binds each call to the message
  that started its run (§2.9).

### 2.2 Deployments and issuers

- **A runtime deployment** is one runtime installation with one replay store,
  named by a configured **deployment id** (for example
  `agent-runtime:prod-eu-1`; `^[A-Za-z0-9._:-]{1,128}$`).
  - Every Kin-signed object (settings document, message token, approval
    command, control command) has `aud` = the deployment id of the runtime
    that holds the thread, and `iss` = Kin's issuer id.
  - The runtime refuses any of them whose `aud` is not its own deployment id.
    So a settings document or token leaked from one deployment cannot create
    or drive a thread at another.
  - The runtime's call tokens have `iss` = its deployment id. Kin records, per
    thread, the deployment it created the thread at, and refuses call tokens
    from any other.
- **Per-issuer configuration in the runtime:** each accepted issuer `iss` maps
  to a pinned JWKS URL, the allowed `typ` values and the deployment id it must
  use as `aud`. Kin is one such issuer; another app, or the development
  issuer, uses the same model with its own entry. Production configuration
  refuses the development issuer. The v1 `typ` names stay as written; generic
  names are a v2 matter.
- **Caller authentication, as defence in depth:** `CreateThread`,
  `UpdateThreadSettings`, `Approve` with a Kin command and `ApplyKinControl`
  also require Kin's service credential (mTLS with Kin's client certificate,
  pinned in the issuer's entry). The signature stays the authority.

### 2.3 Thread settings document

- **Shape:** a compact JWS, header `typ: "kin-thread-settings+jwt"`,
  `alg: "ES256"`, with a `kid` from Kin's JWKS
  (`{KIN_ISSUER}/.well-known/jwks.json`). The payload is a JSON object with the
  fields of `kin.threads.v1.ThreadSettings`, by proto name, integers as JSON
  numbers:

  | Member | Meaning |
  |---|---|
  | `iss` | Kin's issuer id |
  | `aud` | the deployment id of the runtime that holds the thread (§2.2) |
  | `iat` | when Kin signed this version |
  | `thread` | Kin's opaque thread id; the runtime creates the thread under it |
  | `tenant`, `space`, `owner` | opaque ids; `owner` is the person who created the thread |
  | `settings_version` | 1, then strictly increasing; ≤ 2^53 − 1 |
  | `ceiling` | `{level, compartments}`: the highest label any run in the thread may reach (§3.1) |
  | `limits` | per run, all required: `model_calls` (1 to 1,000), `seconds` (1 to 7,200, approval waits excluded), `max_approvals_per_run` (0 to 100, e.g. 10), `max_run_seconds` (60 to 604,800, ≥ `seconds`; the run's maximum age from the message token's `iat`, approval waits included). No cost limit until the runtime meters cost; a document carrying one is refused |
  | `approval_wait_seconds` | 0 to 86,400 per approval; 0 refuses approvals at once |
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
  - on update, `thread`, `tenant`, `space` and `owner` equal the stored ones.

### 2.4 Message token

Kin signs it; the runtime verifies it at `SendMessage`. Claims
(`MessageTokenClaims`):

| Claim | Meaning |
|---|---|
| header `typ` | `kin-message+jwt` |
| `iss` | Kin's issuer id |
| `aud` | the deployment id of the runtime that holds the thread |
| `sub` | opaque id of the person sending the message |
| `tenant` | Kin's opaque organisation id |
| `thread` | the thread id |
| `settings_version` | the thread's settings version when Kin issued the token |
| `inputs` | `sha256:<hex>` of the canonical input manifest (§11.1); present exactly when the message carries input or dev files |
| `jti` | one-time; it becomes the run's `mjti` |
| `iat`, `exp` | `exp − iat` ≤ 15 minutes |

**The runtime checks, in full:**

- header: `alg` is `ES256`, the §2.3 header rules, and `typ` is
  `kin-message+jwt`, so a settings document, command or call token is refused;
- the signature, against the JWKS pinned for `iss`;
- `aud` is its own deployment id;
- the lifetime from `iat` (§2.7);
- `jti` is unused across **every node of the deployment** (a shared replay
  store keeps it until `exp` plus the leeway), then records it;
- `thread` equals `SendMessage.thread_id`, the thread exists here, and its
  stored `tenant` equals `tenant`;
- `sub` is present and `settings_version` ≥ 1 (§2.8 for a newer version);
- `inputs` matches the message's input manifest (§11.1).

**No names, emails, titles, roles, skills, labels or limits** go in the token.

### 2.5 Runtime call token

The runtime signs it; Kin verifies it on every call in §3. Claims
(`CallTokenClaims`):

| Claim | Meaning |
|---|---|
| header `typ` | `runtime-call+jwt` |
| `iss` | the runtime's deployment id |
| `aud` | `kin-skills` for this contract; a Kin data API uses its own audience (§2.6) |
| `sub`, `tenant`, `thread` | copied from the run's message token |
| `space` | copied from the thread settings |
| `mjti` | the `jti` of the message token that started the run |
| `act` | `{"kind", "name", "hash"}`: the acting party (§2.6) |
| `scope` | `skills.fetch`, `skills.status`, `skills.search` or `threads.settings`, matching the endpoint |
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

### 2.6 What `act` may claim

| Audience | Accepted `act.kind` | Notes |
|---|---|---|
| `kin-skills` (this contract) | `runtime` only | `name` is `agent-runtime`, `hash` empty |
| Kin data APIs (e.g. `kin-memory`) | `skill` or `tool`, never `runtime` | see below |

- **`act.kind = skill`** carries `name` and `hash`. Kin accepts it only if
  Kin itself answered `STATE_ACTIVE` for that exact ref to a `GetStatus` in
  the same run (same `iss`, `thread` and `mjti`; Kin records it, §2.9), and the
  skill is still visible to the person and not stopped.
- **`act.kind = tool`** carries `name` and no hash: tools have no version.
  Tool names come from Kin's closed tool registry, and a tool's approval for
  Kin data lives there, per space.
- **`act = runtime` tokens stay inside the runtime.** They never enter a skill
  or tool sandbox. Each sandboxed actor receives only tokens minted with its
  own `act`.

### 2.7 Rules for all signed objects

- **Clock skew:** a leeway of **±60 s** applies to every `iat`, `nbf` and
  `exp` check.
- **Lifetimes are checked from `iat`:** the verifier refuses an object whose
  `iat` is more than the leeway in the future, whose `exp − iat` exceeds its
  maximum, or whose `exp` is more than the maximum plus the leeway after now.
  A bug that mints long-lived tokens then fails at once.
- **Maximum lifetimes:** message token 900 s, call token 60 s, approval and
  control commands 300 s; the settings document has no `exp`.
- **`typ` is checked everywhere**, so no object can stand in for another.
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
  - each `limits` member and `approval_wait_seconds`: tighter when smaller;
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

- `{hash}` appears literally as `sha256:<64 hex>`. `%3A` for the colon is also
  accepted, because the path is percent-decoded before matching.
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

- **`kin.skills.v1.SkillDelivery`**, in [`skills.proto`](kin/skills/v1/skills.proto):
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
- **`kin.threads.v1.ThreadSettingsDelivery.GetThreadSettings`**
  (scope `threads.settings`): the thread's current signed document.
- **Errors** are declared as `SkillDeliveryError` and `ThreadSettingsError`,
  each value marked with `(kin.error)`. A refusal travels as the value's
  Connect code, with a `kin.v1.DomainError` detail whose `code` is the
  lowercase suffix; `invalid_argument` carries `kin.v1.ValidationError`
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

- **Run start:** the runtime calls `GetSuggestedSkills` with the run state and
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
  - first activations and every Kin-data call fail closed;
  - a message that needs newer settings is refused (§2.8);
  - the runtime emits a metric and raises an alert.

## 7. Out of scope

- The authoring and approval UI (inside Kin).
- RAG collections (they stay in Kin).
- The runtime's generic skill sources (`dir`, `signed-url`), which stay for
  development and other apps, subject to §8.3. Kin recommends dropping them in
  production, so there is one path.

## 8. Decisions pending the product owner (first-hand)

1. The skill registry lives in Kin, as relayed by the Kin lead.
2. **Fail behaviour** when Kin is unreachable: **DECIDED** by the product
   owner (relayed by the Kin lead, 2026-12-16). The runtime uses the last
   known answer for at most 5 minutes, then fails closed, with the limits in
   §6. The runtime operators' own `artctl` stop always works immediately,
   whatever Kin's reachability.
3. Whether the runtime serves only Kin, or other apps too. This decides
   whether the generic sources stay supported in production. The per-issuer
   model (§2.2) supports other apps either way.

## 9. Approvals

- **Kin decides who may approve, live** (for example a space permission
  `agents.approve`). Approvals appear as cards in the person's Kin inbox.
- **Kin learns of a pending approval** from the run's `approval.requested`
  event (`WatchRun`), which carries the run id, the approval id, the tool
  name, the arguments, the action hash, the **run's current label** and, for
  a destructive tool, the confirmation phrase.
- **Kin shows the card only to approvers cleared for that label**: the
  arguments may carry data at the run's label, so a person whose access does
  not cover it never sees them.
- **The decision reaches the runtime as a Kin-signed approval command**
  through the runtime's `Approve` RPC (a new field
  `ApproveRequest.kin_approval = 5`, the compact JWS; `run_id`, `approval_id`
  and `approved` must then match the command). Claims (`ApprovalCommand`):

  | Claim | Meaning |
  |---|---|
  | header `typ` | `kin-approval+jwt`, `alg` `ES256` |
  | `iss`, `aud` | Kin's issuer id; the deployment id that holds the thread |
  | `tenant`, `thread`, `mjti` | the run's context and run binding |
  | `run`, `approval` | the run id and pending approval id from the event |
  | `action_hash` | §9.1, of the pending action |
  | `approver` | the opaque id of the person who decided |
  | `decision` | `approve` or `reject` |
  | `confirmation` | the typed phrase, for a destructive tool's `approve`; else empty |
  | `jti` | one-time |
  | `iat`, `exp` | `exp − iat` ≤ 300 s |

- **The runtime checks** the §2.7 rules, the signature against Kin's JWKS,
  `typ`, `aud` = its deployment id, `jti` unused (shared replay store), that
  the thread, `mjti`, run and approval name a pending approval of a Kin thread
  in that tenant, that `action_hash` equals the pending action's, and the
  confirmation phrase for a destructive tool. It then **drops its own
  approver-role check** for Kin threads: the signature is the authority.
- **On a Kin thread, an `Approve` without `kin_approval` is refused**, whatever
  role the caller has, so the role-based path cannot go around Kin's live
  decision. The runtime records the approver from Kin's signature.
- **Lifetime and retries:** 300 s is confirmed by Kin. The command is also
  bounded by the pending approval's `approval_wait_seconds`. Kin's outbox
  re-signs the same decision (new `jti`, `iat`, `exp`) until the runtime
  acknowledges it, and **checks the approver's permission again** before each
  re-signing. After the first decision the approval is no longer pending, so
  a later copy is refused.
- **Limits:** each approval waits at most `approval_wait_seconds`; a run may
  request at most `max_approvals_per_run`, and the next request ends the run.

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
  - keys sort by UTF-16 code units (so U+1F600 sorts before U+FB33), strings
    keep every character literally except `"`, `\`, `\b`, `\f`, `\n`, `\r`,
    `\t` and `\u00xx` below U+0020, and numbers use ECMAScript's form
    (`1.0` → `1`, `1e3` → `1000`, `-0` → `0`, `1e-7` → `1e-7`).
- An action that the profile refuses cannot be approved: the runtime refuses
  the approval request itself and ends the tool call with that reason code.
- The runtime puts its own `action_hash` in the event, and Kin recomputes it
  before showing the card; a mismatch is not shown.
- **Test vectors** are in [`fixtures/jcs-vectors.json`](fixtures/jcs-vectors.json):
  RFC 8785's key-order example, nested and non-ASCII keys, string escapes and
  non-BMP characters, number forms, each refusal, and action hashes. The
  expected strings were written by hand from RFC 8785;
  `python3 -I reference/check_jcs.py` checks the reference profile
  ([`reference/jcs.py`](reference/jcs.py)) against them, and
  `check_fixtures.py` runs it too. The simplest one: tool `write_file`,
  arguments `{"path":"report.md","overwrite":true,"lines":3}` canonicalise to
  `{"arguments":{"lines":3,"overwrite":true,"path":"report.md"},"tool":"write_file","v":1}`,
  whose hash is
  `sha256:101089334341e13f0be543f69d8de49edfd5f0c3ce4bd1e6473529e8ff1c8843`.

## 10. Controls and the kill switch

- **Two switches by design, and the most restrictive wins:** a thing is
  stopped when either Kin or the runtime's operator has stopped it.
  - **Kin-signed control commands** stop or resume Kin-owned things: a thread,
    a run, a skill (optionally one version), a tool, a space's agents or a
    tenant's agents.
  - **`artctl`** (the runtime's `ControlService`, operator credentials) stays
    runtime-local and independent.
  - A Kin `resume` lifts only Kin's own stop; it never lifts an operator stop,
    and an operator resume never lifts Kin's.
  - **A resume lifts the stop on exactly the target it names.** Resuming a
    skill does not lift a space-level or tenant-level stop, and resuming a
    tenant does not lift a skill, tool, space, thread or run stop.
- **Delivery:** a new `ControlService.ApplyKinControl` RPC carrying the
  compact JWS (`ApplyKinControlRequest.command`), POST only, with Kin's
  service credential (§2.2). Claims (`ControlCommand`):

  | Claim | Meaning |
  |---|---|
  | header `typ` | `kin-control+jwt`, `alg` `ES256` |
  | `iss`, `aud` | Kin's issuer id; the runtime's deployment id |
  | `tenant` | confines the command to that tenant's threads and runs |
  | `action` | `stop` or `resume` |
  | `target` | `{kind, id, name, hash}`: `thread`/`run`/`space` by `id`; `skill` by `name` (and optional `hash`); `tool` by `name`; `tenant` alone |
  | `reason` | required for `stop`, ≤ 200 chars, shown to the person, and to the model only as untrusted text inside a delimited system notice, never mixed into instructions |
  | `seq` | strictly increasing per `(tenant, target)`; Kin allocates it when the decision is made |
  | `decided_at` | when Kin made the decision |
  | `duration_seconds` | 0 (until resumed) to 30 days, counted from `decided_at` |
  | `jti` | one-time |
  | `iat`, `exp` | `exp − iat` ≤ 300 s |

- **The runtime checks** the §2.7 rules, the signature, `typ`, `aud`, `jti`,
  and that a `thread`, `run` or `space` target belongs to `tenant`.
- **Ordering:** the runtime applies a command only when its `seq` is greater
  than the last `seq` it applied to that exact target. Any other command,
  including the same `seq` with a different `jti`, is **not applied** and is
  answered `stale`, so Kin's outbox stops retrying it. `ApplyKinControl`
  answers `applied` or `stale`. A late or re-signed old stop can therefore
  never undo a newer resume.
- **Durability:** Kin's stops, with the last applied `seq` per target, are
  stored in the runtime's NATS KV bucket **`controls`** (file storage,
  replicated; the kill-switch design §4) under a key space of their own,
  separate from operator switches. They survive restarts, and every runtime
  process sees them through its controls watcher.
- **Timed stops** end at `decided_at + duration_seconds`, whatever the delivery
  delay, so a late delivery cannot lengthen a stop. A stop that has already
  ended on arrival still records its `seq`.
- A stop applies from the next step of every affected run.
- **Lifetime and retries:** 300 s is confirmed by Kin. Kin's outbox re-signs
  the same decision (same `seq` and `decided_at`; new `jti`, `iat` and `exp`)
  until the runtime acknowledges it; an expired command is never resent
  unchanged.
- **Kin enforces its own stops at once**, whatever the delivery: a stopped
  thread, run, space or tenant answers 401 to every call token, and a stopped
  skill answers `STATE_STOPPED` and 403. So Kin data is cut even while the
  push lags.
- **Kin's skill kill switch** also keeps acting through `GetStatus` and the
  403 on the bundle GET; a `skill` control command only cuts the 30 s status
  cache.

## 10a. Run cancel

Decided by the product owner (relayed by the Kin lead, 2026-12-16). Additive
to §10.

1. **Run ids.** `SendMessage`'s response returns the runtime's `run_id` (it
   does today). Kin records `(message jti ↔ run_id)` for audit and display.
2. **The command** is a Kin-signed `kin-control+jwt` (§10) with
   `action: cancel_run` and `target: {thread, mjti}`, under the same `seq`,
   `decided_at`, 300 s life and outbox re-signing rules. `ApplyKinControl`
   answers `applied | stale`. Kin's door decides who may cancel (the asker or
   a space manager); the runtime performs no role check.
3. **Kin cuts first.** From the decision on, Kin refuses every call token
   carrying that `mjti` (401, recorded as `run_cancelled` in Kin's audit), so
   the run is cut off from Kin data before the runtime acts.
4. **The runtime stops the run** at the next step boundary, cancels a pending
   approval (Kin withdraws its inbox card), and ends the run with status
   `cancelled {by: kin}` and no partial `LandRun` (§12). Content already
   landed stays.
5. **Edge cases:** a cancel for a finished run is answered `stale`; a cancel
   that arrives before the run starts makes the runtime refuse to start it
   (it keeps the cancelled `mjti` until that message token's maximum life
   has passed).

## 11. Input and data labels

### 11.1 Input manifest digest

- **SendMessage entries carry a label:** `InputFile` and `DevFile` gain
  `level` and `compartments` (runtime proto change). For Kin threads,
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

- Every item Kin returns to a run (a conversation summary, a file, a memory)
  carries a `SensitivityLabel`.
- **The runtime raises the run's label** by the join (§3.1) as it reads each
  item, before the item reaches a model. An item the ceiling does not cover is
  not read, and the call is reported as `label_above_ceiling`. Kin should
  already filter by the `RunState` it receives.

## 12. Memory and conversation (pending owner approval of Kin's design)

Coming, not designed here: `GetConversationSummary`, `SearchMemory`,
`WriteMemory`, `ForgetMemory` and `LandRun`. They will use the call token of
§2.5 with their own audience and `act.kind` `skill` or `tool` (§2.6), and the
labels of §11.2.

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
- **Signing** of settings documents, message tokens, approval and control
  commands with deployment-bound `aud` (§2.2); the approval inbox, shown only
  to approvers cleared for the run's label, and the live approver decision,
  checked again before every re-signing (§9).
- **Controls** (§10): a `seq` per `(tenant, target)` allocated at decision
  time, `decided_at`, an outbox that re-signs until acknowledged, and Kin's
  own stops enforced at once on its side. `seq` comes from a database
  counter per `(tenant, target)`, written in the same transaction as the
  decision and its outbox entry; never a per-node counter, a clock or an
  in-memory value. Kin counts `stale` answers as a metric so reordering is
  visible.
- **Unicode** (§4.1): a 16.0.0 general-category table (for example
  `unicode-general-category = "=1.1.0"` as a named, audited dependency, or a
  generated table); a simple-fold table generated from the vendored
  `CaseFolding-16.0.0.txt` (C + S), checked in and covered by the drift check;
  a test asserting each Unicode crate's `UNICODE_VERSION`; and
  `fixtures/expected.json` with all fixtures in Kin's test suite.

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
  a Kin thread, an `Approve` without `kin_approval` is refused**, even from a
  caller with the approver role.
- **Control ordering:** an old `stop` (lower `seq`) arriving after a newer
  `resume` for the same target is answered `stale` and changes nothing; a
  re-signed copy of an applied command (same `seq`, new `jti`) is `stale`.
- **Control durability:** after a runtime restart, Kin's stops are still in
  force, and a timed stop still ends at `decided_at + duration_seconds`.
- **Control precedence:** resuming a skill leaves a tenant-level stop in force,
  and resuming the tenant leaves the skill stop in force.
- **Run cancel (§10a):** a cancel during a step stops the run at the next step
  boundary; a call token after the cancel is refused by Kin; a cancel while
  awaiting approval ends the run and the approval; a cancel after the run
  finished answers `stale`; a cancel before the run starts prevents it; a
  duplicate re-signed cancel answers `stale`.
- **Fail behaviour (§8.2):** with Kin unreachable, an activation within 5
  minutes of the last known answer uses it; after 5 minutes it fails closed;
  `artctl` stops apply immediately in both cases.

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
| 9 | Done: `(kin.field).sensitivity` on every string in the `kin.*` packages, comments on every element (lint-enforced), `kin/options.proto` vendored. |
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
| §9 (a) approvals | Done (§9): Kin-signed `kin-approval+jwt` through `Approve`, action hash v1 by RFC 8785 JCS with a test vector. |
| §9 (b) controls | Done (§10): `kin-control+jwt` through `ApplyKinControl`; `artctl` local; most restrictive wins. |
| §9 (c) availability | Kept pending the owner (§8.2), with Kin's limits (§6). |
| §9 (d) other apps | Done (§2.2): per-issuer configuration; dev issuer refused in production. |
| §9 (e) input labels | Done (§11): `inputs` digest over a JCS manifest with a test vector; labels on Kin data raise the run's label by join. |

### Round 3 (draft 3)

| Item | Disposition |
|---|---|
| R3-1 control ordering | Done (§10): `seq` per `(tenant, target)` allocated by Kin at decision time; not greater than the last applied (including the same `seq` with a new `jti`) → not applied, answered `stale`; Kin's stops stored durably in the runtime's NATS KV bucket `controls`; `duration_seconds` from `decided_at`; 300 s confirmed with the outbox re-signing; Kin cuts its own data at once. Conformance tests added (§14). |
| R3-2 approvals | Done (§9): on a Kin thread an `Approve` without `kin_approval` is refused, whatever the caller's role; conformance test added (§14). |
| R3-3 approval command | Done (§9): 300 s confirmed and bounded by `approval_wait_seconds`; the approver re-checked before each re-signing; `approval.requested` carries the run's current label and Kin shows the card only to approvers cleared for it. |
| R3-4 precedence | Done (§10): a resume lifts exactly the target it names; `reason` reaches the model only as untrusted text in a delimited system notice. |
| R3-5 run life | Done (§2.9, §13): the smaller of `max_run_seconds` at issue and now. |
| R3-6 JCS | Done (§9.1): the profile written out; vectors in `fixtures/jcs-vectors.json` (RFC 8785 key-order example with non-BMP and UTF-16 ordering, nested non-ASCII keys, escapes, number forms `1.0`, `1e3`, `-0`, `0.30000000000000004`, `1.5`, `1e-7`) checked by `reference/check_jcs.py`. **One deviation:** Kin asked for a `1e21` formatting vector, but the lead's rule refuses every number with a magnitude above 2^53, so `1e21` is a refusal vector (`unsafe_number`) and the exponent form is shown with `1e-7` and `1.5e-7`. |
| Typed views | Confirmed by Kin. Every id member of the views has `required`, `max_len: 128` and the id pattern; `iat`, `exp` and `decided_at` are `required` with `gt: 0`; "unknown members refused" covers all six signed objects (Versioning). |
| `GetSuggestedSkills` | Name kept. |
| §8.2, §12 | Still pending, unchanged. |
