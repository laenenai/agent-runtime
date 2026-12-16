# Contract kin-skills-v1: threads, context tokens and skill delivery between Kin and the agent runtime

- **Status:** DRAFT. Agreed between the agent-runtime lead and the Kin lead
  on 2026-12-16. Revised the same day to apply Kin's review
  (`skills-contract-review.md`, 32 comments; disposition in Appendix A) and the
  context-only token model agreed by the product owner and the Kin lead
  (§2). It becomes binding when the product owner confirms the decisions in §8
  first-hand and both leads approve this document. Kin's ADR 0021 references
  it pinned by commit.
- **Owners:**
  - This document, the reference implementation and the fixtures: agent-runtime.
  - `kin.skills.v1` and `kin.threads.v1` (Kin is the server): Kin.
  - `laenenai.agentruntime.threads.v1` (the runtime is the server): agent-runtime.
- **Versioning:**
  - A breaking change means `kin-skills-v2`, with a new path, packages and
    hash version.
  - Additive proto fields are allowed within v1, except in the signed
    settings document (§2.2), whose unknown members the runtime refuses.
- **Files:**
  - [`kin/skills/v1/skills.proto`](kin/skills/v1/skills.proto): `SkillDelivery`.
  - [`kin/threads/v1/thread_settings.proto`](kin/threads/v1/thread_settings.proto):
    the settings document, `SensitivityLabel`, `RunState`, `GetThreadSettings`.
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
- **Kin owns people and access.** It decides every call live (§2.5); no token
  carries a permission or a skill.
- **Bundles** are stored in Kin's encrypted store.
- **The agent runtime executes skills:**
  - it verifies each bundle against its hash;
  - it enforces tools, classification and the thread's settings;
  - it keeps its own independent kill switch (`artctl kill skill`).
- A skill must pass both kill switches.
- **Policy comes from the approved record.** Everywhere Kin states a skill's
  policy (`SkillHit.policy` in `ListSuggestedSkills` and `SearchSkills`, and
  `SkillState.policy` in `GetStatus`), the hash, `tools`, `max_classification`
  and `requires_local_model` come from the approved version's record in Kin,
  never from the bundle's own front matter at serve time. The runtime may only
  **narrow** `tools`, by intersecting them with the bundle's `allowed-tools`;
  it never widens them.

## 2. Threads, settings and tokens

### 2.1 The model

- **Settings are set once per thread** in a Kin-signed document (§2.2) that
  Kin hands to the runtime with `CreateThread`, and changes with
  `UpdateThreadSettings` (§2.4).
- **Tokens carry context only:** who (person), where (tenant, space, thread)
  and, for call tokens, through what (the acting skill or tool). No
  permissions, roles, skills or limits. Target size: about 300 to 400 bytes;
  a token over 1 KiB encoded is refused.
- **Kin decides every call live** (§2.5).

### 2.2 Thread settings document

- **Shape:** a compact JWS, header `typ: "kin-thread-settings+jwt"`,
  `alg: "ES256"`, with a `kid` from Kin's JWKS
  (`{KIN_ISSUER}/.well-known/jwks.json`). The payload is a JSON object with the
  fields of `kin.threads.v1.ThreadSettings`, by proto name, integers as JSON
  numbers:

  | Member | Meaning |
  |---|---|
  | `iss` | Kin's issuer id |
  | `aud` | `agent-runtime` |
  | `iat` | when Kin signed this version |
  | `thread` | Kin's opaque thread id; the runtime creates the thread under it |
  | `tenant`, `space`, `owner` | opaque ids; `owner` is the person who created the thread |
  | `settings_version` | 1, then strictly increasing; ≤ 2^53 − 1 |
  | `ceiling` | `{level, compartments}`: the highest label any run in the thread may reach (§3.1) |
  | `limits` | per run: `model_calls` (1 to 1,000) and `seconds` (1 to 7,200), both required. No cost limit until the runtime meters cost; a document carrying one is refused |
  | `approval_wait_seconds` | 0 to 86,400; 0 refuses approvals at once; not counted in `limits.seconds` |
  | `model_policy` | `allowed_classes` (`MODEL_CLASS_LOCAL`, `MODEL_CLASS_PUBLIC`; at least one) and optional `allowed_models` (aliases; empty means every alias of those classes) |

  The bounds above are initial values. The document is at most 8 KiB.
- **`CreateThread`** (runtime API, `laenenai.agentruntime.threads.v1`):
  Kin sends the document; the runtime verifies it, creates the thread and
  stores the settings with it. Kin keeps the master copy and records which
  runtime (`iss` of its call tokens) holds each thread.
- **The runtime verifies:**
  - `alg` is `ES256`; every other `alg`, `none` included, is refused;
    `jku`, `x5u`, `x5c` and `jwk` headers are ignored (RFC 8725 §3.1);
  - the signature, against Kin's JWKS pinned in the runtime's configuration;
  - `typ`, `iss`, `aud`; `iat` is not more than 60 s in the future;
  - every member is valid against the proto's rules, and no unknown member is
    present. Unknown members are refused, not ignored: a setting the runtime
    does not understand may be a restriction it would fail to enforce;
  - on update, `thread`, `tenant`, `space` and `owner` equal the stored ones.

### 2.3 Tokens

**Message token** (Kin signs; the runtime verifies at `SendMessage`):

| Claim | Meaning |
|---|---|
| header `typ` | `kin-message+jwt` |
| `iss` | Kin's issuer id |
| `aud` | `agent-runtime` |
| `sub` | opaque id of the person sending the message |
| `tenant` | Kin's opaque organisation id |
| `thread` | must equal `SendMessage`'s `thread_id` and an existing thread of that tenant |
| `settings_version` | the thread's settings version when Kin issued the token |
| `jti` | one-time |
| `iat`, `exp` | `exp − iat` ≤ 15 minutes |

- Signed `ES256` only, with the same header rules as §2.2.
- `jti` is one-time across **every node of the runtime deployment**: the
  replay store is shared, and keeps a `jti` until its `exp` plus the leeway.
  A token presented to another runtime deployment fails there, because the
  thread exists only at the runtime Kin created it at.
- **No names, emails, titles, roles, skills, labels or limits** go in the token.

**Runtime call token** (the runtime signs; Kin verifies on every call in §3):

| Claim | Meaning |
|---|---|
| header `typ` | `runtime-call+jwt` |
| `iss` | the runtime instance or cluster id |
| `aud` | `kin-skills` for this contract; a Kin data API uses its own audience |
| `sub`, `tenant`, `space`, `thread` | the run's context: `sub` from the message token, `space` from the thread settings |
| `rjti` | the `jti` of the message token that started the run |
| `act` | the acting party: `{"kind": "skill" \| "tool" \| "runtime", "name": ..., "hash": ...}`; `hash` is required for a skill. `runtime` is the runtime itself, for the calls in this contract |
| `scope` | one of `skills.fetch`, `skills.status`, `skills.search`, `threads.settings`, matching the endpoint |
| `jti` | unique per token, for audit correlation; not checked for replay |
| `iat`, `exp` | `exp − iat` ≤ 60 seconds |

- Signed `EdDSA` only, from the runtime's JWKS. Kin pins the JWKS URL per
  runtime `iss` from its own configuration, never from the token.
- **Replay:** a call token may be replayed within its ≤ 60 s life. That is
  accepted: the calls are read-only and bound to one thread, scope and actor.
- **The same call token shape** serves skills and tools that work with Kin
  data; only `aud` and `scope` differ.

**Rules for all three signed objects:**

- **Clock skew:** a leeway of **±60 s** applies to every `iat`, `nbf` and
  `exp` check.
- **Lifetimes are checked from `iat`:** the verifier refuses a token whose
  `exp − iat` exceeds its maximum, and one whose `exp` is more than the
  maximum plus the leeway after now. A bug that mints long-lived tokens then
  fails at once.
- **Unknown `kid`:** the verifier refetches the issuer's JWKS once, at most
  once per 60 s per issuer, then refuses.

### 2.4 Settings changes

- **Kin pushes `UpdateThreadSettings`** with the next signed version. The
  runtime refuses a version at or below its stored one (an identical repeat
  is a no-op).
- **Tightening applies from the next step**, even in a running run;
  **loosening applies from the next run.** Each member is judged on its own:
  - `ceiling`: tighter when the new ceiling is covered by the old one;
  - `limits.*` and `approval_wait_seconds`: tighter when smaller;
  - `model_policy`: tighter when it allows a subset.

  So a running run uses, member by member, the stricter of the settings it
  started with and the newest. When a tightened setting is already exceeded
  (the run's label is above the new ceiling, or it has used more model calls),
  the runtime stops the run before its next step.
- **A message token with a newer `settings_version`** than the runtime's copy
  makes the runtime call Kin's `GetThreadSettings` (scope `threads.settings`)
  before the run starts. If Kin's answer is still older than the token's
  version, or Kin is unreachable, the runtime refuses the message. An older
  `settings_version` is fine; the runtime uses its newest verified copy.

### 2.5 Kin decides every call live

- **What is allowed** = the person's rights ∩ what agents may do in that space
  ∩ what the acting skill or tool is approved for.
- **Kin checks on every call:**
  - the signature, `typ`, `aud`, the times (§2.3), and that `scope` matches
    the endpoint;
  - that `thread` is a thread Kin created with this `tenant` and `space`, at
    the runtime named by `iss`, and that it has not ended;
  - the live decision above, for `sub` in `space` through `act`.
- **Kin decides visibility before any registry lookup**, so neither the
  timing nor the error of an answer depends on whether a skill the person may
  not see exists.
- **Revocation is immediate:** removing the person from the space, suspending
  the tenant, ending the thread or withdrawing an approval changes Kin's next
  answer. An ended thread answers `GetThreadSettings` with `not_found` and
  every call token for it with 401.
- **Audit:** "agent acting for `<sub>` through `<act>`", with `iss`, `thread`,
  `rjti`, the call token's `jti`, `scope`, the ref and the outcome; never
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
- **An empty `tools` list means no tools**, never all tools.

### 3.2 Bundle download

`GET {KIN_SKILLS_ENDPOINT}/skills/v1/bundles/{name}/{hash}` with
`Authorization: Bearer <runtime call token, scope skills.fetch>`.

- `{hash}` appears literally as `sha256:<64 hex>`. `%3A` for the colon is also
  accepted, because the path is percent-decoded before matching.

| Answer | Meaning |
|---|---|
| **200** | `application/gzip` (tar.gz ≤ 20 MiB), streamed, with `ETag: "<skill hash>"` (the skill hash v1, not a digest of the gzip bytes) and `Cache-Control: private, immutable` |
| **400 `invalid_argument`** | malformed name or hash; it does not depend on whether a skill exists |
| **401 `unauthenticated`** | bad or expired token, wrong scope, or an unknown or ended thread |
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
  - `ListSuggestedSkills` (scope `skills.status`): ≤ 16 suggested skills
    usable under the run state, and `total_available`.
  - `GetStatus` (scope `skills.status`): 1 to 64 refs; duplicates answered
    once; refs the person may not see are omitted; entries in no particular
    order, matched by ref.
  - `SearchSkills` (scope `skills.search`): §5.
  - All three take a `RunState {label, model}`. Kin filters on it, and refuses
    a label the thread's ceiling does not cover (`label_above_ceiling`).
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

- **Kin-side note (no contract change):** `(kin.method).access` offers only
  permission, authenticated_only or public; Kin's generator needs a "service
  caller" access mode for this listener, which Kin tracks. The RPCs therefore
  declare only their errors for now.

### 3.4 Transport

- TLS 1.3 only.
- A Kin listener for service callers only: never the browser edge, no cookies,
  and **POST only**. It does not accept Connect GET on any of these services,
  so no request (and no query text) ever appears in a URL.
- Every answer carries an `x-request-id` header.

### 3.5 Rate limits (initial values)

Kin limits per **thread** (`iss` + `thread`, which Kin can verify, unlike
`rjti`) and per **runtime** (`iss`), over a sliding 60 s window:

| Scope | Per thread | Per runtime |
|---|---|---|
| `skills.status` | 60/min | 6,000/min |
| `skills.search` | 30/min (each search costs a gateway call) | 1,200/min |
| `skills.fetch` | 120/min | 6,000/min |
| `threads.settings` | 30/min | 600/min |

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
| Entries | ≤ 2,000, files and directories together, the `.` root entry included |
| One extended header | ≤ 64 KiB (65,536 bytes) per PAX `x`, PAX `g` or GNU `L` record |
| Path | ≤ 255 UTF-8 bytes, ≤ 16 segments |

- **Simple, not full, folding.** Kin proposed full folding (C + F). Simple
  folding maps one code point to one code point, so the key is a plain table
  lookup in Go and Rust. Under it `straße.md` and `strasse.md` are distinct,
  and so are U+1F80 and U+1F00 U+03B9; fixture 06 pins that.
- **Implementations carry their own 16.0.0 tables.** Go's and Rust's standard
  libraries may ship another Unicode version; both generate NFC, general
  category and folding data from UCD 16.0.0. The reference refuses to run on
  a Python whose `unicodedata` is not 16.0.0 (Python 3.14 is).

### 4.2 Reading the bundle

1. **gzip:** exactly one gzip member. A bundle over 20 MiB, a corrupt or
   truncated stream (`bad_gzip`), or any byte after the member
   (`gzip_trailing_data`) is refused. The decompressed stream stops at
   108 MiB (`stream_too_large`).
2. **tar headers:** ustar (`ustar\0` `00`, with the `prefix` field), PAX
   (ustar plus `x` records) or GNU (`ustar  \0`, no prefix field). Any other
   magic, a wrong checksum (unsigned or signed sum), a non-octal or base-256
   number, a directory with data, or truncation is `bad_header`.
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
2. A directory entry named `.` or `./` is the **root entry**: it counts towards
   the 2,000 entries and is otherwise skipped.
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
reference. Unpacking stops at the first refusal.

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
  use in this space, through `act` (§2.5), whose policy admits the request's
  `RunState`.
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
  - 1 to 200 **code points** (protovalidate counts code points), at most 800
    UTF-8 bytes, no control characters (Cc), plain text, no query language;
  - sent in a POST body only, never in a URL;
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
    token's `iss`, `sub`, `thread` and `rjti`, the query and the run state. It
    expires after 15 minutes.
- **Policy, tags and descriptions** come from the approved version's record (§1).

## 6. Runtime behaviour

- **Run start:** the runtime calls `ListSuggestedSkills` with the run state and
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
    at most 30 s, and never shared across runs.
  - If Kin is unreachable, the runtime follows the fail behaviour in §8. A
    last-known state applies only to a ref that was `STATE_ACTIVE` earlier in
    **the same run**; a first activation without a status fails closed.

## 7. Out of scope

- The authoring and approval UI (inside Kin).
- RAG collections (they stay in Kin).
- The runtime's generic skill sources (`dir`, `signed-url`), which stay for
  development and other apps (see §9 d).

## 8. Decisions pending the product owner (first-hand)

1. The skill registry lives in Kin, as relayed by the Kin lead.
2. **Fail behaviour** when Kin is unreachable at activation. Both leads
   recommend: last-known state for at most 5 minutes, then fail closed. The
   alternative is fail closed after 30 s.
3. Whether the runtime serves only Kin, or other apps too. This affects which
   generic sources stay supported in production.

## 9. Open points (runtime)

The context-only model does not cover these yet. They are listed, not resolved.

- **(a) Approvals.** Today the runtime checks the `approver` role from the
  token. Under this model, who may approve must be decided live by Kin.
  Options: the runtime calls a Kin `CheckApproval(person, run, tool)` before
  accepting an approval, or approvals are taken in Kin and relayed to the
  runtime.
- **(b) Controls and the kill switch.** Today the runtime checks the `admin`
  role from the token. Decide whether Kin-initiated kills go through Kin's own
  authority with a Kin service credential, and whether operator kills stay
  runtime-local.
- **(c) Availability.** Every skill and Kin-data call depends on Kin being
  reachable. The fail behaviour is still pending the owner (§8.2); the leads
  recommend last-known state for at most 5 minutes, then fail closed.
- **(d) Other apps.** `CreateThread` and the settings document as a generic,
  app-signed mechanism, so non-Kin apps (and the dev issuer) use the same flow.
- **(e) Input classification labels.** The agent-runtime design spec has the
  app put the classification of input files in the run token; tokens no longer
  carry labels. Where an input's label comes from is undefined: options are a
  label per entry in `SendMessage.input_files` signed by Kin (e.g. inside the
  message token as a digest of the input list, or a Kin-signed input manifest),
  or Kin raising the thread's label with `UpdateThreadSettings` before the
  message. Until decided, the runtime treats every input as the thread's
  ceiling.

## Appendix A. Disposition of Kin's review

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
