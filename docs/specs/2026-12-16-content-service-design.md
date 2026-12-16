# Content service (CAS) and skill registry — design

- **Date:** 2026-12-16
- **Status:** DRAFT for review — product owner, agent-runtime lead, kin lead. Open decisions are marked **[OPEN]**.
- **Kin review (2026-12-16):** kin stays out of the content service; see §6. Its improvements to §3.2 are folded in.
- **Related:** agent-runtime design §9 (skills), §13a (inputs/outputs), §17a (tokens); input-files design (2026-12-16); security plan (envelope encryption of temporary storage).

## 1. Why

We keep rebuilding the same four things in every system:

| Capability | agent-runtime today | skill registry (planned) | kin (Rust) | RAG / memory (planned) |
|---|---|---|---|---|
| Blob storage | NATS object store (temporary), app's SeaweedFS via grants | bundles | own store | documents |
| Per-tenant encryption | keyring + seal + OpenBao (temporary storage) | needed | own scheme | needed |
| Metadata + ACLs | — (tokens) | needed | own | needed |
| Indexing / search | — | skill search | ? | chunks + vectors |

One **content service** provides these once, with one security model, for the agent-runtime platform (runtime, skill registry, RAG/memory) and for other apps that want it, through an API. **Kin is a deliberate exception** (§6): it keeps its own store because it promises per-item erasure and has a single access authority.

## 2. Goals, non-goals, anti-goals

**Goals**
- Store immutable content addressed by hash; deduplicate within a tenant.
- Per-tenant envelope encryption at rest, keys in OpenBao, crypto-shredding of a tenant, a user's personal content, or one object.
- Metadata, classification labels and ACLs in Postgres with row-level security (fail closed).
- Short-lived capability URLs for get/put, so callers like the runtime need no storage credentials (fits `input_files` and `output_grant` unchanged).
- Optional indexing (extract → chunk → embed → pgvector) and ACL-filtered search, exposed to agents as an MCP tool.
- One Connect API (gRPC + JSON) with generated Go and Rust clients.

**Non-goals**
- Not a document-management product (no folders UI, no collaborative editing, no workflow).
- Not the place for temporary run storage: sandbox workspaces stay in NATS (short-lived, latency-sensitive, TTL).
- Not an identity provider: users, memberships and roles stay in the apps.

**Anti-goals** (failure even if it works)
- Cross-tenant leakage of any kind, including "tenant B can tell tenant A holds this file".
- Clients holding or handling encryption keys.
- Content, URLs, keys or PII in logs, events, audit records or errors.
- A central service that takes every app down with it: it needs HA from day one.

## 3. Architecture

```
 agent-runtime (Go) · skill registry (Go) · kin (Rust) · apps
                 └── Connect API, mTLS + caller token ──┘
                                  │
                ┌─────────────────┴─────────────────┐
                │ content service (cmd/cas)          │
                │  objects · metadata · ACL · labels │
                │  keyring+seal · capability URLs    │
                │  index pipeline · search           │
                └────┬────────────┬────────────┬─────┘
                 SeaweedFS   Postgres+pgvector  OpenBao (transit, per tenant)
```

### 3.1 Identity and authorization
- **Callers** are registered services (agent-runtime, registry, kin backend, apps) authenticated with mTLS (or a client JWT) and an allowed-tenants list.
- **On behalf of a user**, a caller passes a short-lived signed context token (tenant, space, sub, roles, label) — the same model as run tokens. The CAS trusts the caller's JWKS; it never stores users or memberships.
- **ACL model:** every object has `tenant`, `scope` (personal | space | tenant | platform), `owner`, `space_id`, `label`, and grants (role- or subject-based: read, write, share, delete). Postgres RLS restricts every query to the caller's tenant; the service checks scope and grants on top.
- **Platform content** (e.g. reviewed platform skills) lives in a platform tenant and is visible to a tenant only after it enables it.

### 3.2 Content addressing and encryption
- **Identity:** `plain_hash = sha256(plaintext)`. Externally objects are addressed by `cid = HMAC(tenant_cid_key, plain_hash)` — a per-tenant keyed ID, so a hash cannot be used to confirm guessable content across tenants or from outside. `plain_hash` is stored only inside sealed metadata and used for integrity checks.
- **Dedup:** within a tenant only (same `cid` → one blob), never across tenants, and only where it cannot conflict with erasure:
  - **Off** for personal scope and for any label or scope that promises per-object erasure; those objects get their own DEK even when their plaintext is identical.
  - **Per-object shredding does not apply to a deduplicated object**: it is shredded only when its last reference goes, or with the tenant. The spec says so to callers explicitly.
  - **Dedup must be invisible**: a put of existing content takes the same time and returns the same response as a new put (store-then-collapse asynchronously), so dedup is never an in-tenant "does this file exist" oracle.
- **IDs are non-enumerable** and errors are identical for "absent" and "not yours".
- **Key rotation:** rotating `tenant_cid_key` does not change existing ids (the key version is part of the id); new content uses the new key, so the same plaintext may then have two ids. Documented, not hidden.
- **Blast radius:** the CAS holds no keys itself; it calls OpenBao transit per tenant with a narrowly scoped policy (wrap/unwrap only, no export, no delete), so a CAS compromise cannot exfiltrate KEKs, and crypto-shredding stays an OpenBao operator action.
- **Encryption:** each blob has a DEK (keyring), wrapped by the tenant KEK in OpenBao transit; sealed with `seal`, AAD bound to (tenant, cid). Personal content additionally binds the owner, so deleting a user destroys their DEKs (crypto-shred).
- **Sensitive metadata** (names, descriptions, extracted text, review notes) is sealed in columns; identifiers, hashes, states and labels stay queryable.
- **End-to-end:** when a caller needs it (e.g. `age` to an app), it encrypts before upload and the CAS stores opaque ciphertext (no indexing).

### 3.3 Access paths
- **API streams** for services (Put/Get/Stat/Delete/List with ACL).
- **Capability URLs:** short-lived, single-purpose signed URLs (GET or PUT/POST, one object or one key prefix, size limit, expiry) for callers without credentials — the runtime's `input_files` and `output_grant` take these as-is.

### 3.4 Indexing and search (phase 2 **[OPEN]**)
- Objects marked `index: true` go through extract (pandoc / pdftotext / OCR, in a sandbox-like worker, never in the CAS process) → chunk → embed (local model via LiteLLM) → pgvector, all sealed per tenant where text is stored.
- Search applies the same ACL as reads (RLS + grants + label vs. caller's clearance).
- Agents reach it as an MCP tool (`content_search`, `content_get`) through agentgateway with per-call tool tokens.
- Deletion and ACL changes propagate to the index.

### 3.5 Lifecycle and governance
- Retention per label/scope, legal hold, tenant offboarding (shred KEK), user deletion (shred personal DEKs), GDPR export.
- Audit: every put/get/share/delete/search on `audit.<tenant>.content` (who, what cid, label; no content).

## 4. Skill registry on top
- A thin service (or module) storing **skill metadata and states** in Postgres: skill, version (by hash), scope, tier (unreviewed | checked | reviewed), status (draft | submitted | approved | rejected | retired), label, enablements, check reports.
- **Bundles live in the CAS** (scope + ACL + encryption from §3).
- Flow: app uploads a version (editor, or an agent-exported bundle) → automated checks (format, size, script scan: network/installs/secrets, instruction-injection patterns, PII scan, allowed-tools ⊆ author's permissions) → promotion by state change with review → `GetRunSkills(tenant, space, user)` returns approved refs with CAS capability URLs → the app signs the run token.
- **Runtime changes:** tier and label per skill in the token; tier limits on tools (unreviewed: sandbox only; checked: MCP writes need approval; reviewed: as declared); skill cache sealed or memory-only for label ≥ confidential.

## 5. Repository layout **[OPEN]**
- **A (recommended): one platform monorepo** — agent-runtime becomes the platform repo: `cmd/runtime`, `cmd/apigw`, `cmd/cas`, `cmd/registry`; `laenenai/keyring` and `laenenai/seal` move into `internal/` (one copy, one gate; now `internal/keyring` and `internal/seal`). kin stays a separate repo using the generated Rust client.
- **B: separate repos** — keyring and seal stay shared Go modules; the CAS gets its own repo.

## 6. Kin — decided: kin stays out (kin lead review, 2026-12-16)
Assessment: `~/.claude/projects/-Users-plaenen-Documents-github-rust-actor/lead/cas-assessment.md`. Summary:
- **Kin promises per-item erasure inside an organisation** (destroying one item key erases it everywhere, copies and vectors included) and has **one access authority** (kin's door, ADR 0016; hidden equals missing; nested sub-spaces without inheritance, document-level roles, teams and guests with expiry, qualifications evaluated at decision time). A CAS ACL would be a second decider that drifts; managed-mode tenant keys and in-tenant dedup cannot meet per-item erasure.
- **Delegated mode** (kin-held keys, opaque ciphertext, kin-minted links) fixes the security conflict but does not pay for itself: two systems to commit, back up, restore and fail over in step, a kin signing key the CAS must trust, and a service beside kin's single binary — for availability any S3-compatible bucket kin owns already gives. Not pursued.
- **Kin uses the runtime's sandbox for processing** (Docling, conversions, embedding) through kin-edge signed links and upload grants (kin ADR 0021). The runtime's `input_files` and `output_grant` already support this: kin's edge host goes into `INPUT_URL_HOSTS` / `OUTPUT_URL_HOSTS`. Vectors stay in kin, erased with their source and searched only through kin's door.
- **What we share instead of a service: a short written contract** (to draft next, reviewed by both leads): the envelope header format (recording the key chain), the keyed-id rule, and the signed-link claim set — so kin, the CAS and the runtime interoperate without sharing code or authority.

## 7. Phasing (proposal)
1. **CAS v1:** objects, metadata, ACL, encryption, capability URLs, audit, Go client (Rust client only when a Rust consumer needs it), HA deployment. The runtime's inputs/outputs move onto it.
2. **Skill registry** on the CAS; runtime tier/label enforcement.
3. **Index + search** (pgvector), MCP tools for agents (RAG and memory).

## 8. Open decisions (summary)
1. Repository layout: A (monorepo) or B. 
2. v1 scope: search in phase 2, or needed from the start?
3. ~~kin's answers to §6~~ — answered: kin stays out (§6); next: the shared written contract.
4. Shared registry (one, platform-owned) — assumed here per the product owner's direction; confirm.
