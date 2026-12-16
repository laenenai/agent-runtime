# Contract kin-skills-v1: skill delivery from Kin to the agent runtime

- **Status:** DRAFT. Agreed between the agent-runtime lead and the Kin lead
  on 2026-12-16. It becomes binding when the product owner confirms the
  decisions in §8 first-hand and both leads approve this document. Kin's ADR
  0021 references it pinned by commit.
- **Owners:**
  - This document and the fixtures: agent-runtime.
  - `kin.skills.v1` (the server side): Kin.
- **Versioning:**
  - A breaking change means `kin-skills-v2`, with a new path, package and
    hash version.
  - Additive proto fields are allowed within v1.

## 1. Roles

- **Kin owns skills:**
  - authoring and review;
  - approval and versions;
  - enablement per space;
  - its own kill switch;
  - semantic search.
- **Bundles** are stored in Kin's encrypted store.
- **The agent runtime executes skills:**
  - it verifies each bundle against its hash;
  - it enforces tools and classification;
  - it keeps its own independent kill switch (`artctl kill skill`).
- A skill must pass both kill switches.

## 2. Tokens

### 2.1 Run token (Kin signs, the runtime verifies at SendMessage)

The token is a JWT signed with EdDSA, ES256 or RS256. Kin's JWKS is at
`{KIN_ISSUER}/.well-known/jwks.json`, with rotating `kid`.

| Claim | Meaning |
|---|---|
| `iss` | Kin's issuer id |
| `aud` | `agent-runtime` |
| `sub` | opaque principal id |
| `tenant` | Kin's opaque organisation id |
| `space` | opaque space id |
| `thread` | must equal SendMessage's `thread_id` |
| `jti` | one-time; the runtime refuses reuse |
| `iat`, `exp` | lifetime ≤ 15 minutes |
| `label` | the run's classification; drives model routing |
| `roles` | the runtime enforces `approver` (approvals) and `admin` (controls) |
| `skill_set` | `sha256:<digest>` of the run's frozen allowed set |
| `skills` | ≤ 16 pinned refs, each `{name, hash, max_classification, tools}` |
| `limits` | optional: `model_calls` (step budget), `seconds` (run deadline) |
| `approval_wait` | optional: approval timeout in seconds |

- **No names, emails or titles** go in the token.
- **No `cost` claim:** the runtime refuses a token that carries `cost` until
  it meters cost, and Kin does not send it.
- **The skill set is frozen at issue.**
  - Skills enabled later do not join an in-flight run.
  - Skills stopped later drop out through `GetStatus`.

### 2.2 Runtime call token (the runtime signs; Kin verifies on every call below)

- A JWT signed with **EdDSA**, from the runtime's JWKS. Kin pins the JWKS URL
  per runtime `iss` from its own configuration and never from the token.
- **Claims:**
  - `iss`: the runtime instance or cluster id;
  - `aud`: `kin-skills`;
  - `scope`: `skills.fetch`, `skills.status` or `skills.search`, matching the
    endpoint;
  - `exp`: ≤ 60 seconds;
  - `tenant`, `space`, `sub` and `thread`, copied from the run token;
  - `rjti`: the run token's `jti`.
- **Kin checks:**
  - the signature;
  - `aud`, and that `scope` matches the endpoint;
  - `exp`;
  - that `rjti` names a run token Kin issued, still within its run budget;
  - that `tenant`, `space`, `sub` and `thread` match that token's record;
  - for skill-specific calls, that the ref is in that token's frozen set.
- **Kin keeps an issued-run-token record**: `jti`, `tenant`, `thread`,
  `skill_set`, `issued_at` and budget expiry. It lives until the budget
  expires, plus a margin.
- **Errors:**
  - unknown or expired `rjti`: **401**;
  - a skill not in the set: **404**, identical to absent.
- Calls are rate-limited per `rjti`.

## 3. Endpoints

- **Bundle download, plain HTTPS:**
  `GET {KIN_SKILLS_ENDPOINT}/skills/v1/bundles/{name}/{hash}` with
  `Authorization: Bearer <runtime call token, scope skills.fetch>`.

  | Answer | Meaning |
  |---|---|
  | **200** | `application/gzip` (tar.gz ≤ 20 MiB), streamed, with `ETag: "sha256:<hex>"` and `Cache-Control: private, immutable` |
  | **401** | bad or expired token |
  | **403 `skill_stopped`** | only for a skill **in the run's set** that has since been stopped |
  | **404 `not_found`** | **identical** for absent, not in the set, or another tenant's skill |

  The runtime unpacks the bundle, recomputes the hash (§4) and refuses any
  mismatch.
- **Connect API** `kin.skills.v1.SkillDelivery`, defined in
  [`kin/skills/v1/skills.proto`](kin/skills/v1/skills.proto):
  - `GetSkillSet`: the count and digest of the run's own set (no oracle).
  - `GetStatus`: up to 64 refs. Refs outside the set are omitted. Active
    entries carry `policy` (`max_classification`, `tools`).
  - `SearchSkills`: see §5.
- **Transport:**
  - TLS 1.3 only.
  - A Kin listener for service callers only; never the browser edge, and no
    cookies.
  - Every answer carries a request id.
  - Kin audits `rjti`, `scope`, the ref and the outcome; never payloads or
    query text.

## 4. Skill hash v1

The runtime and Kin must produce identical results. The reference
implementation is [`reference/skillhash.py`](reference/skillhash.py), standard
library only.

**1. The bundle is refused, before any hashing, when:**
- any path is absolute, contains `\`, NUL, CR or LF, or has an empty, `.` or
  `..` segment;
- any path is longer than 255 bytes or has more than 16 segments;
- any path is not Unicode **NFC**;
- two paths are equal after NFC and case folding;
- an entry is anything other than a regular file or a directory;
- there are more than 2,000 files;
- the files total more than 100 MiB uncompressed. The 20 MiB compressed cap
  also applies.

Unpacking stops at the first excess.

**2. The manifest** is UTF-8. Its first line is the version line,
`skillhash v1\n`. Then comes one line per regular file, in byte-wise
lexical order of the path:

```
<mode> <size> <sha256 hex of content> <path>\n
```

- `mode` is `755` when any execute bit is set, otherwise `644`.
- `size` is decimal bytes.
- Directories are not listed, so empty directories do not count.

**3. The hash** is `"sha256:" + hex(sha256(manifest bytes))`.

**4. Transport:** any tar.gz writer may be used. On unpack, the tar must
contain exactly the manifest's files, plus optional directory entries.

### Fixtures

These are in [`fixtures/`](fixtures/). Both sides' tests must reproduce them.

| Fixture | Expected |
|---|---|
| `01-minimal/` | `fixtures/01-minimal.expected-hash.txt` (manifest in `01-minimal.manifest.txt`) |
| `02-scripts/` (an executable script and a non-executable file) | `02-scripts.expected-hash.txt` |
| `03-nested/` (nested directories, non-ASCII NFC name) | `03-nested.expected-hash.txt` |
| `refused/case-collision.tar.gz` | refused (case collision) |
| `refused/nfd-name.tar.gz` | refused (path not NFC) |

## 5. Skill search

- **Scope:** only the run's own frozen set, intersected with Kin's skill-access
  projection for that person and space.
  - Stopped skills never appear.
  - No hit, count or score reveals another skill.
  - An empty result looks the same whether nothing matched or nothing is
    allowed.
- **Matching:** semantic search, combining vector similarity with full text
  over name, description, tags and the approved SKILL.md body.
  - Embeddings are made at approval time.
  - Kin embeds directly through the model gateway (LiteLLM, a local embedding
    model by default) with a Kin-scoped key; it does not go through an agent
    run.
  - `score` is relative within one response.
- **Queries are untrusted:** 1 to 200 characters, plain text, no query
  language.
  - Query text is never logged or audited; only the hit count is.
- **Policy, tags and descriptions** come from the approved version's record,
  never from the bundle's own front matter at serve time.

## 6. Runtime behaviour

- **System prompt:** lists the pinned skills. When `GetSkillSet.total_allowed`
  is greater than the number pinned, it adds "N more available — use
  `search_skills`". The `search_skills` tool exists only when `skill_set` is
  present.
- **Activation:**
  - The ref must be pinned or come from a `SearchSkills` hit in this run. That
    record is journaled, as defence in depth; Kin remains the authority.
  - The runtime then calls `GetStatus`, fetches the bundle (or uses its cache
    by hash) and verifies the hash.
  - It enforces `policy`: the tool intersection, and refusal when the run's
    label is above `max_classification`.
- **Cache:** bundles are cached by hash. Kill-switch freshness comes from
  `GetStatus`.
  - The status answer is cached for at most 30 s.
  - If Kin is unreachable, the runtime follows the fail behaviour in §8.

## 7. Out of scope

- The authoring and approval UI (inside Kin).
- RAG collections (they stay in Kin).
- The runtime's generic skill sources (`dir`, `signed-url`), which stay for
  development and other apps.

## 8. Decisions pending the product owner (first-hand)

1. The skill registry lives in Kin, as relayed by the Kin lead.
2. **Fail behaviour** when Kin is unreachable at activation. Both leads
   recommend: last-known state for at most 5 minutes, then fail closed. The
   alternative is fail closed after 30 s.
3. Whether the runtime serves only Kin, or other apps too. This affects which
   generic sources stay supported in production.
