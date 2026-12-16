# Content service (CAS) and skill registry — design

- **Date:** 2026-12-16
- **Status:** DRAFT for review — product owner, agent-runtime lead, kin lead. Open decisions are marked **[OPEN]**.
- **Related:** agent-runtime design §9 (skills), §13a (inputs/outputs), §17a (tokens); input-files design (2026-12-16); security plan (envelope encryption of temporary storage).

## 1. Why

We keep rebuilding the same four things in every system:

| Capability | agent-runtime today | skill registry (planned) | kin (Rust) | RAG / memory (planned) |
|---|---|---|---|---|
| Blob storage | NATS object store (temporary), app's SeaweedFS via grants | bundles | own store | documents |
| Per-tenant encryption | keyring + seal + OpenBao (temporary storage) | needed | own scheme | needed |
| Metadata + ACLs | — (tokens) | needed | own | needed |
| Indexing / search | — | skill search | ? | chunks + vectors |

One **content service** provides these once, with one security model, for Go (agent-runtime, registry) and Rust (kin) alike, through an API.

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
- **Dedup:** within a tenant only (same `cid` → one blob). Never across tenants.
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
- **A (recommended): one platform monorepo** — agent-runtime becomes the platform repo: `cmd/runtime`, `cmd/apigw`, `cmd/cas`, `cmd/registry`; `laenenai/keyring` and `laenenai/seal` move into `internal/` (one copy, one gate). kin stays a separate repo using the generated Rust client.
- **B: separate repos** — keyring and seal stay shared Go modules; the CAS gets its own repo.

## 6. kin integration **[OPEN — kin lead]**
Questions for the kin lead:
1. What does kin store today (types, volumes, sizes), where, and how is it encrypted and access-controlled?
2. Does kin's model (tenants/spaces/users/roles, OIDC via Dex) map onto §3.1, or what is missing?
3. Would kin use the CAS through a generated Rust Connect client, and is server-side encryption acceptable for kin's data, or does kin need client-side (E2E) for some of it?
4. Does kin need search/indexing (phase 2) early?
5. Migration: can kin's existing content be moved, or must the CAS read kin's current store during a transition?

## 7. Phasing (proposal)
1. **CAS v1:** objects, metadata, ACL, encryption, capability URLs, audit, Go + Rust clients, HA deployment. Runtime inputs/outputs and kin move onto it.
2. **Skill registry** on the CAS; runtime tier/label enforcement.
3. **Index + search** (pgvector), MCP tools for agents (RAG and memory).

## 8. Open decisions (summary)
1. Repository layout: A (monorepo) or B. 
2. v1 scope: search in phase 2, or needed from the start?
3. kin's answers to §6.
4. Shared registry (one, platform-owned) — assumed here per the product owner's direction; confirm.
