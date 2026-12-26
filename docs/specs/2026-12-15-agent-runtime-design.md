# Agent Runtime — Design

- **Date:** 2026-12-15
- **Status:** Draft for review
- **Language:** Go (all platform services). Python exists only inside sandbox VM images.

---

## 1. Intent

Build an internal, on-premise, multi-tenant **agent runtime**: a single-agent system that loads **skills** (the [agentskills.io](https://agentskills.io) standard), calls **tools** (MCP and built-ins), and executes **LLM-generated and user-authored code** safely in network-isolated microVMs.

The industry is converging on *one capable agent + a library of skills* rather than multi-agent graphs. We want that model, but on our own hardware, with local LLMs for sensitive data, public LLMs where allowed, and the durability, streaming and human oversight needed for real multi-step work.

**Who uses it:** internal tenants (business units / teams) sharing one installation. Users in each tenant author their own skills. Skill authors are colleagues but their skills are treated as **untrusted** (careless, malicious, or hijacked by prompt injection).

**Primary workload:** multi-step actions on systems, grounded with RAG. Concretely:
- web search and page fetching
- document transformations using LLM-written code (PDF/Office/Markdown/HTML conversion)
- analytics on files (e.g. DuckDB over Parquet)
- HTML page / report generation
- calling internal systems through MCP tools

## 1a. Scope: a stateless runtime and tool-calling engine

*Decided with the user, 2026-12-15.* The runtime executes runs and calls tools. It does not own data that outlives a run.

| State | Owner | Lifetime |
|---|---|---|
| In-flight execution (journal, approvals, retries) | Restate | The run, plus short retention |
| Thread coordination (active run, sandbox binding, settings) | Restate `Thread` object, no transcript | Bounded, expires with the thread |
| Sandbox workspace | Sandbox + archive | Thread idle timeout / 8 h; archive TTL |
| Event stream | NATS | Hours (reconnect) |
| **Conversation history** | **The caller**, AG-UI style: sent with each run, new messages returned in `RUN_FINISHED` | The caller's choice |
| **Memory** | **An external memory tool** (MCP behind agentgateway) | That tool's choice |
| Audit | Emitted as events to an external sink | The sink's retention |

What the runtime owns instead:
- **Trusted context propagation to every tool:** tenant, user, thread, run, model context window and tokens used, data label. Headers now; token-exchange claims later; never model-supplied arguments.
- **Fitting a run into the window:** trimming or summarising what the caller sent, within the run only.
- **Treating submitted history as untrusted input:** unlabelled history counts at the tenant's default classification level.

This supersedes the earlier persistence decision in §16a for history and artifacts (callers and external services own them) and makes Postgres + pgvector (§13b) a concern of external memory and retrieval services, not of the runtime.

*Amended 2026-12-16 by the Kin contract (§1b).* For Kin threads the caller still owns history and memory, but the runtime **fetches** them instead of receiving them: `SendMessage` carries only the new message, and each run starts with `GetRunContext` ([contract §12.2, §12.6](../contracts/kin-skills-v1/README.md)). Memory is reached through Kin's memory and data tools (§12.4), not an MCP memory service. Whatever a Kin run holds (journal payloads, events, held state, workspace) is sealed under a run key that Kin can have destroyed (§12.7).

## 1b. Kin as the first caller *(decided with the user, 2026-12-16)*

The runtime serves **Kin** first; other apps may follow. The interface between them is the contract [`docs/contracts/kin-skills-v1`](../contracts/kin-skills-v1/README.md), accepted by both leads (main `f517ca2`); this design links to it instead of repeating it. Kin-specific details stay behind one interface in the runtime (issuer, skill source, memory tools, approvals and controls), so a second app can be added later without reworking the runtime.

| Concern | Who owns it | Contract |
|---|---|---|
| People, spaces, roles, live access decisions | Kin ("the door") | §1, §2.10 |
| **Thread settings**: ceiling, limits, model policy, approval hold, thread context | Kin signs (`kin-thread-settings+jwt`); the runtime stores and enforces | §2.3, §2.8 |
| Who sent a message and which run it starts | Kin signs a **message token** (`kin-message+jwt`, ≤ 15 min, ≤ 2 KiB, `jti` = the run's `mjti`, `ctx`) | §2.1, §2.4, §2.9 |
| Calls back into Kin | The runtime signs a **call token** (`runtime-call+jwt`, ≤ 60 s, `mjti`, `act`); Kin decides each call live | §2.5, §2.6 |
| Skill registry, search, review, stops | Kin (`SkillDelivery`, bundle GET, skill hash v1) | §3–§6, §12c |
| Conversation, summaries, memory | Kin (**GetRunContext**, memory and data tools, **LandRun**) | §12 |
| Approvals | Kin decides and signs (`kin-approval+jwt`); the runtime holds a waiting run up to 7 days for the **approval continuation** | §9, §9a |
| Stops, cancel, shred, erasure, disconnect, offboarding | Kin signs **kin-control** (`stop`, `resume`, `cancel_run`, `shred`, `erase_subject`, `disconnect`, `offboard_tenant`); the operator's switch stays independent; most restrictive wins | §10, §10a, §12.7, §12d.5 |
| Labels | Kin labels inputs and data; the runtime joins them and enforces the thread's ceiling | §11 |
| Files and outputs | Kin's edge issues short links and upload grants; the runtime fetches, never the sandbox | §12a, §12.5 |
| System jobs (scan, convert, embed) | Kin signs `kin-job+jwt`; the runtime runs them in a separate pool | §12b |
| Tool connections and credentials | Kin pushes signed connection descriptors; the runtime's credential broker and OpenBao hold each person's tokens; Kin writes only connection secrets, never reads | §12d.1–12d.5 |
| Restore from backup | The restored runtime replays Kin's command log (`ListCommandsSince`) before serving, then refuses older Kin signatures | §12d.6 |
| Context for tools (tenant, space, app ids) | Kin signs `ctx`; the runtime passes it in a per-call **context token**, with a pairwise person id for outside tools | §12e |

If Kin is unreachable, the runtime uses the last known skill status for at most 5 minutes, then fails closed; memory, data and file calls fail closed at once (§6). The dev issuer (`cmd/devissuer`) and the run token of §17a remain the built path until the Kin integration lands.

## 2. Goals, non-goals, anti-goals

### Goals
1. Durable agent runs: a crash or deploy never loses a run or repeats a completed side effect or LLM call.
2. Token streaming plus live intermediate updates (plan, progress, tool calls, sandbox stdout) to the UI.
3. ReAct-style tool loops and RAG in one execution model.
4. agentskills.io-compliant skills with per-skill tool access levels.
5. Safe execution of untrusted code in network-isolated Firecracker microVMs.
6. Human-in-the-loop (approvals, declassification) and human-on-the-loop (watch, pause, steer, cancel).
7. Data-classification enforcement so sensitive data never reaches a model or destination not cleared for it.
8. Hard logical isolation between tenants; full audit trail.

### Non-goals (v1)
- Multi-agent orchestration / agent-to-agent protocols.
- Offering the platform to external customers as SaaS.
- A public, cross-organisation skill marketplace (an org-wide curated catalog is in scope later).
- Kubernetes.
- Designing LLM inference hosting (we consume OpenAI-compatible endpoints; where they run is outside this doc).
- Model training / fine-tuning.

### Anti-goals (failure even if it "works")
- Data above a model's clearance is sent to that model (especially a public LLM).
- Any data, file, vector, secret or event crosses tenants.
- A sandbox escape gives access to core services, Restate state, or the corporate network.
- A skill grants itself tools, egress or a classification level an admin didn't approve.
- A completed step re-executes after recovery (double email, double charge, double LLM bill).
- LLM-generated HTML is served from the application's own origin.

## 3. Constraints (decided)

| Area | Decision |
|---|---|
| Language | Go for all platform services, the sandbox node daemon and the in-VM agent |
| Durable execution | Restate (self-hosted cluster; internal use, BSL licence is fine) |
| Messaging / streaming / temp files | NATS with JetStream, KV and Object Store |
| Sandbox | Firecracker microVMs on bare metal, no Kubernetes |
| Sandbox hardware | 12 × ASRock 1U servers, dedicated to sandboxes only |
| Deployment | On-premise; single installation, multi-tenant |
| Models | Local LLMs (OpenAI-compatible: vLLM / Ollama / TGI) plus some public LLM APIs |
| Skills | agentskills.io standard; runtime extensions only via `metadata` |
| Authorization | App-issued run token + runtime-issued tool tokens (§17a); no policy engine (Cedar dropped 2026-12-15) |
| UI event protocol | AG-UI event types |
| LLM access | **LiteLLM** (already in use) behind our Model Gateway |
| MCP tools gateway | **agentgateway** (agentgateway.dev) with an authorization plugin backed by our policy service |
| Secrets / PKI | **OpenBao** |
| File inputs | The app supplies **presigned S3 URLs** (see §13a) |
| UIs | We build the end-user app **and** the control-plane UIs/tools (see §19a) |
| Team | 5 FTE |
| Scale | ~300-person company; tenants and concurrency TBD (sized below as an assumption) |

## 4. Approaches considered

| Decision | Options considered | Chosen | Why |
|---|---|---|---|
| Durable execution | Restate; Temporal; DBOS/Inngest; build our own | **Restate** | Single binary, journaled steps, Virtual Objects fit agent sessions (single writer per key), awakeables fit HITL, good Go SDK, simple to self-host. Temporal is heavier to operate; DBOS/Inngest are weaker fits for Go and self-hosting. |
| Sandbox isolation | Kata Containers on Talos/K8s; gVisor; Firecracker on bare metal | **Firecracker on bare metal** | No NIC at all (vsock only) gives network isolation by construction; millisecond snapshot restore; no K8s/CNI layer to operate or misconfigure. Kata needed K8s + CNI policy and starts in 1–3 s. |
| Sandbox dispatch | Restate service endpoints on nodes behind a load balancer; core→node gRPC push; **NATS with node daemons pulling work** | **NATS** | Nodes pull only when they have capacity; nodes make outbound connections only (no listening ports); session→node affinity through per-node subjects; per-node credentials limit blast radius; same bus carries stdout and token streams. Restate stays off the exposed machines. |
| Language | Rust; Rust + Python service; **Go** | **Go** | Go is native for NATS, has the official Firecracker SDK, plus Restate and MCP SDKs. The workload is I/O-bound orchestration; Rust's advantages don't pay off here. |
| Document parsing for RAG | Python service in the core; **parse jobs in the sandbox** | **Sandbox** | Parsing untrusted documents is itself an attack surface; Python tooling (Docling etc.) is already in the sandbox image; keeps the core single-language. |

## 5. Architecture overview

```
                         ┌──────────────────────────── CORE ZONE ────────────────────────────┐
 Browser / local app ───►│ API Gateway (OIDC, REST + SSE/WebSocket)                           │
                         │    │                         ▲ AG-UI events (from NATS)             │
                         │    ▼                         │                                      │
                         │ Restate cluster (x3) ◄──► Agent Runtime services (Go)               │
                         │                            ├─ Thread   (Virtual Object)             │
                         │                            ├─ Run      (workflow: the agent loop)   │
                         │                            ├─ SandboxSession (Virtual Object)       │
                         │                            └─ Ingestion (workflow)                  │
                         │ Model Gateway ──► local LLMs / public LLMs (via egress proxy)       │
                         │ Tool Router ──► built-ins │ MCP servers │ sandbox tools              │
                         │ Authorization (tokens) · Controls (kill switch) · Retrieval (ext.)   │
                         │ Postgres (Patroni x3) · Audit store · Egress proxy · Preview origin │
                         │ NATS cluster (x3, JetStream/KV/Object Store) ◄── Sandbox Bridge     │
                         └──────────────────────────────▲─────────────────────────────────────┘
                                                        │ outbound-only NATS connections
                         ┌──────────── SANDBOX ZONE (own VLAN, 12 nodes) ────────────┐
                         │ sandboxd (Go) ─ firecracker + jailer ─► microVMs           │
                         │                    vsock ◄──► envd (Go) inside each VM     │
                         └────────────────────────────────────────────────────────────┘
```

### Components

| Component | Responsibility |
|---|---|
| **API Gateway** | OIDC authentication, tenant resolution, run submission, approval endpoints, HOTL controls, SSE/WebSocket event stream (reads from NATS). The only path to Restate ingress. |
| **Agent Runtime** | Restate services implementing threads, runs (agent loop), sandbox session lifecycle and ingestion. |
| **Model Gateway** | Provider adapters, streaming + tool-call normalisation, classification-aware routing, budgets, metering. |
| **Tool Router** | Resolves a tool call to its tier, enforces policy, executes, labels output with a classification. |
| **Authorization** | Verifies the app-issued run token, enforces tenant, skills, approver role and kill switches, and mints per-tool tokens (§17a). No separate policy engine. |
| **Skill Registry** | Stores, versions, scans, approves and serves skills. |
| **Retrieval and memory** | Postgres + pgvector with row-level security (tenant isolation enforced by the database), embeddings from a local model via LiteLLM, `search_knowledge` and `recall` tools. |
| **Sandbox Bridge** | Trusted core service: consumes sandbox results from NATS, verifies origin, completes Restate awakeables. |
| **Egress Proxy** | The only route to the internet for public LLMs, web search/fetch and optional sandbox egress; per-tenant/per-session domain allowlists; injects credentials so secrets never reach the sandbox. |
| **Preview Origin** | Separate domain serving generated HTML/artifacts with strict CSP and sandboxed iframes. |
| **sandboxd** | Per-node daemon: claims sessions from NATS, manages Firecracker VMs, moves files, streams output. |
| **envd** | Tiny static Go binary inside each VM: exec with streamed output, file read/write/list, signals. Listens on vsock only. |

## 6. The agent loop (Run workflow)

One run = one Restate workflow invocation, triggered via the `Thread` Virtual Object (keyed `tenant/thread_id`; single writer per conversation).

1. **Prepare** (journaled): load tenant policy, user grants, the run's skill catalogue (name + description only — progressive disclosure), model selection, initial run classification level (from conversation inputs).
2. **Loop** until final answer, step/budget limit, or cancellation:
   1. **Model call** — a journaled step. Tokens are streamed to NATS as they arrive; only the final assistant message is journaled. On replay, the journaled result is returned and nothing is re-streamed or re-billed.
   2. **Tool calls** — for each call: policy check → if approval needed, HITL wait (§8) → execute through the Tool Router as a journaled step → label the output's classification → raise the run's level if needed.
   3. **Context management** — when near the context window, a journaled compaction step summarises older turns.
3. **Finish** — emit final events, release the sandbox session, write audit record.

**ReAct and RAG are the same loop.** RAG is the `search_knowledge` tool, plus an optional pre-retrieval step a skill or tenant can enable.

**Built-in tools (tier 0):**
- `activate_skill(name)` — after a policy check, loads the full SKILL.md body into context
- `read_skill_file(name, path)` — loads a skill resource on demand
- `update_plan(items)` — the agent's todo list; drives plan/progress events
- `search_knowledge(query, filters)` — RAG
- `web_search(query)`, `fetch_url(url)` — via the egress proxy; output labelled public, marked untrusted
- `ask_user(question)` — HITL question

**Side effects interrupted by a crash** *(Claude's call)*: Restate gives exactly-once for *completed* journaled steps, but a crash after a side effect was sent and before its journal entry was written re-runs that step. Rules:
- Every tool call carries a deterministic **idempotency key** (`run_id/step_id`). Tools that accept one (including all MCP servers we write) must honour it.
- `write`/`destructive` tools whose target system has no idempotency support are registered as `non_idempotent`. When such a step is retried, the Tool Router does not call it again. It emits an "unknown outcome" HITL request, and a person confirms whether it happened before the run continues.
- An interrupted model call is simply re-issued: a possible double charge for one call is accepted.

**Large payloads never go in the journal.** Tool outputs above a size threshold are stored in the NATS Object Store; the journal holds a reference; the model receives a truncated view plus the reference.

## 7. Streaming and events

- Every run publishes to `run.<run_id>.events`, using AG-UI event types: `RUN_STARTED/FINISHED/ERROR`, `TEXT_MESSAGE_START/CONTENT/END`, `TOOL_CALL_START/ARGS/END`, `STATE_SNAPSHOT/DELTA` (plan, progress, run classification), plus custom events for sandbox stdout, approval requests and checkpoints.
- **Envelope:** `{tenant, run_id, seq, step_id, attempt, type, payload, ts}`.
- **Retries:** if a step retries after a crash, its new events carry a higher `attempt`. The runtime emits a `STEP_RESET{step_id, attempt}` event, and the UI discards partial output from earlier attempts.
- **Reconnect:** events are kept in a JetStream stream `RUN_EVENTS` (retention by age, e.g. 24 h), so a client can reconnect and replay from `seq`. The Restate journal is the source of truth for final state; the event stream is for live display.
- The API Gateway subscribes on behalf of authenticated clients and enforces tenant/run access before relaying.

## 8. Human-in-the-loop and human-on-the-loop

### HITL (the run waits for a person)
Triggers:
- a tool or tool access level marked `requires_approval`
- a tool marked as a write (no `readOnlyHint`) or listed as requiring approval for the tenant
- a declassification request (§11)
- `ask_user`

Mechanism: the run creates a Restate awakeable, emits an approval-request event, and suspends. The API Gateway resolves the awakeable when an authorised approver (run owner or tenant admin, per policy) answers. Every approval has a timeout; timeout means **deny**. While waiting, the run's sandbox VM is paused to a snapshot (§14).

*Kin threads (amended 2026-12-16):* Kin decides who may approve and sends a signed `kin-approval+jwt` bound to the pending action's hash; the runtime drops its own role check for those threads ([contract §9](../contracts/kin-skills-v1/README.md)). A run that is not answered within `approval_wait_seconds` lands as `AWAITING_APPROVAL`, its state sealed under its run key for up to `approval_hold_seconds` (at most 7 days). Kin's decision then starts a **continuation**, which re-checks access with Kin (`GetRunContext` resume mode) before the held action runs, exactly as hashed (§9a).

### HOTL (the run continues while a person watches)
Shared handlers on the `Thread` Virtual Object:
- `pause` / `resume` — honoured at the next loop iteration
- `steer(message)` — injected as a user message at the next iteration
- `cancel` — cancels the Restate invocation; cleanup destroys the sandbox session

## 9. Skills

### Format
Standard agentskills.io skill folders (`SKILL.md` with YAML frontmatter + optional `scripts/`, `references/`, `assets/`). Standard fields are honoured: `name`, `description`, `license`, `compatibility`, `allowed-tools`, `metadata`.

Runtime-specific requests go in `metadata` (string → string) with an `x-runtime.` prefix, so skills stay spec-compliant and portable:

```yaml
---
name: contract-review
description: Reviews contracts against our standard clauses and drafts a redline.
allowed-tools: search_knowledge crm.get_account python bash
metadata:
  x-runtime.tool-access: "crm=read"
  x-runtime.data.max-classification: confidential
  x-runtime.model.requires: local
  x-runtime.sandbox.image: docs
  x-runtime.egress: ""
---
```

| Key | Meaning |
|---|---|
| `x-runtime.tool-access` | Access level per MCP server/tool family: `read`, `write`, `destructive` |
| `x-runtime.data.max-classification` | Highest classification this skill may work with |
| `x-runtime.model.requires` | `local` or `any` |
| `x-runtime.sandbox.image` | Sandbox image variant; enforced against the runtime's `SANDBOX_IMAGES` allowlist |
| `x-runtime.egress` | Comma-separated domains the sandbox may reach (empty = none) |

All of these are **requests**. They take effect only when a tenant admin approves them.

*Kin threads (amended 2026-12-16):* Kin owns the skill registry. A run names up to 16 suggested skills from `GetSuggestedSkills`, finds others with `search_skills`, checks `GetStatus` before activation and downloads bundles by qualified name and hash; skill hash v1 (a manifest hash, with fixtures) replaces the tar hash below ([contract §3–§5, §12c](../contracts/kin-skills-v1/README.md)). The skill's approved `SkillPolicy.tools` narrows the run's allowed tools. The sources below remain for development and non-Kin callers.

### Lifecycle and ownership *(updated 2026-12-15: the runtime does not own a skill registry)*
`draft → submitted → automated checks → approval for a space → published → deprecated`

- **Authoring, review and approval live outside the runtime:** in the user's app (next to spaces and memberships) or a dedicated skill service. The runtime keeps no registry.
- **Automated checks** (outside the runtime): frontmatter validation, size limits, secret scanning, static analysis of scripts, a diff of requested permissions against the previous version.
- **Published versions are immutable and content-addressed.** A skill version *is* its hash: SHA-256 over a canonical tar of the skill folder (files sorted by path, normalised mode and mtime, no owner info). Approving a skill approves the tools it declares, pinned to that hash.

### Skill sources *(decided with the user, 2026-12-15)*
How a run gets the bundles of the skills it may use:

| Source | Request | Use |
|---|---|---|
| **`signed-url` (default)** | `skills: [{name, hash, url}]`: the app sends a presigned URL per skill | Production. Same pattern as file inputs (§13a); the runtime needs no credentials for it |
| `endpoint` | `skills: [{name, hash}]`; the runtime calls `GET {SKILLS_ENDPOINT}/skills/{name}/{hash}` with its service token | If a central skill service appears later |
| `dir` | Nothing; skills come from `SKILLS_DIR` and the runtime computes the hashes | Local development and tests |

All three sit behind one `SkillSource` interface; switching is configuration, not code.

**Rules (every source):**
1. **The hash comes from the app-signed run token** (`skills: [{name, hash, url}]`, §17a), never from the URL, the endpoint or an unsigned request body. Until run tokens are in place, the request's hash is used and marked unverified in the audit record.
2. **Fetch, then verify:** the bundle's computed hash must equal the token's. A mismatch refuses that skill (`skill bundle does not match its approved version`) and is logged as a security event.
3. **Signed URLs are bearer secrets:** never logged, never shown to the model, never in events or audit records. The file-input rules apply: allowlisted hosts (`SKILL_URL_HOSTS`), no redirects, ≤ 20 MiB per bundle, tar.gz only, and extraction through `os.Root`, rejecting links, absolute paths and `..`.
4. **Cache by hash:** a verified bundle is cached on local disk under its hash (a disposable cache, not state), so later runs and turns skip the download and an expired URL doesn't matter once cached. The cache is bounded (LRU, `SKILL_CACHE_MB`, default 512).
5. **Catalogue for the model:** the names and descriptions come from the verified bundles, only for skills in the token. Activation (`activate_skill`) still requires the skill to be in the token (enforced since the kill-switch work).
6. **Kill switch:** a stopped skill (`artctl control stop skill`) is refused regardless of its source.

### Effective permissions
A skill may run only if it is in the run token for the space (approved version, matching hash), and it is not stopped. Its tools are the ones it declares, intersected with the tenant baseline and the kill switches. agentgateway re-checks every MCP call against the per-tool token (§17a). Skills are activated only when the run's classification level is within the skill's approved maximum.

### Skill scripts
Verified skill bundles are copied into the thread's sandbox at `/workspace/.skills/<name>/` on activation (today), and will move to a read-only mount at `/skills/<name>` with the image work. Skill scripts only ever run in the sandbox.

### Knowledge (RAG) in skills
Knowledge collections are defined by tenant admins outside skills (sources, chunking, embedding model, classification, permissions). A skill only references them via `metadata`, and its body says *how* to use them:

```yaml
allowed-tools: search_knowledge
metadata:
  x-runtime.knowledge.collections: "clause-library,signed-contracts"
  x-runtime.knowledge.mode: agentic      # agentic | pre-retrieve | both
  x-runtime.knowledge.top-k: "8"
```

Searchable collections = user permissions ∩ skill's approved collections ∩ tenant collections. Small reference material stays in the skill's `references/` folder (no RAG). A large corpus bundled in `assets/knowledge/` may optionally be ingested into a skill-scoped collection at publish time, through the normal ingestion pipeline.

## 9a. Deterministic workflows

For processes that must run in a fixed order with explicit branching, a skill can ship **declarative workflows**: `workflows/<name>.yaml`, referenced from `metadata` (`x-runtime.workflows: "workflows/invoice-intake.yaml"`).

### DSL
- Versioned (`dsl: 1`), defined by a published JSON Schema.
- **All expressions are CEL** (`cel-go`), with cost limits. CEL has no clock or randomness except values taken from the journal, so replays make the same decisions.
- **Step types:** `tool`, `sandbox`, `llm` (single call, structured output), `retrieve`, `agent` (bounded ReAct: tool subset, `max_steps`, `output_schema`), `approval`, `switch` (CEL conditions), `map` (fan-out with concurrency limit), `wait`, `return`.
- Loops only via `map` or an explicit bounded `goto` with a maximum iteration count.
- The DSL is kept deliberately small: fewer constructs means better LLM drafts and easier review.

```yaml
dsl: 1
name: invoice-intake
inputs: { file: file }
steps:
  - id: extract
    type: sandbox
    run: python /skills/invoice-intake/scripts/extract.py
    files: [inputs.file]
  - id: vendor
    type: tool
    tool: erp.find_vendor
    args: { vat_id: steps.extract.output.vat_id }
  - id: route
    type: switch
    cases:
      - when: "!has(steps.vendor.output.id)"
        goto: new_vendor
      - when: "steps.extract.output.total > 10000.0"
        goto: approval
    default: book
  - id: new_vendor
    type: agent
    instructions: Find or create the vendor from the extracted data.
    tools: [erp.find_vendor, erp.create_vendor, web_search]
    max_steps: 8
    output_schema: { id: string }
    next: book
  - id: approval
    type: approval
    approvers: "tenant.role('finance-approver')"
    message: "'Book invoice of ' + string(steps.extract.output.total) + '?'"
    next: book
  - id: book
    type: tool
    tool: erp.book_invoice
    args: { vendor_id: "steps.vendor.output.id", amount: "steps.extract.output.total" }
```

### Execution
- A Go interpreter runs each workflow as a Restate workflow; every step is a journaled step.
- Every step goes through the Tool Router, the token and kill-switch checks, and the classification rules. A workflow can never bypass them.
- Each step emits started/finished events: the workflow *is* the plan shown in the UI.
- The workflow definition is part of the pinned skill version. The journal records its hash, so in-flight runs finish on the version they started with.
- **Triggers:** the agent (an activated skill exposes its workflows as `run_workflow` tools), the API, a schedule, or an event.

### Authoring: the LLM drafts, a person reviews
Authoring is itself a built-in skill (`workflow-author`). The agent drafts the YAML against the JSON Schema using structured output, then loops on the validator and a dry run until both pass, then submits for review.

**Validator** (deterministic, in Go):
1. JSON Schema validation.
2. **CEL type-checking** against declared inputs and each step's output schema. This requires every tool used in a workflow to declare an output schema; MCP tools without one can't be used in workflows.
3. Graph checks: every step reachable, every `goto` target exists, loops are bounded, a `return` is reachable.
4. Permission check: the tools, collections and egress used ⊆ what the skill requests.
5. **Static data-flow check:** computes the highest classification each step can see, and flags any write to a sink with a lower clearance or any model step below the required clearance. These are reported before the workflow ever runs.

**Dry run:** executes the workflow with tool outputs mocked from fixtures. Test cases live in `workflows/tests/*.yaml` (the LLM drafts these too). An optional **shadow run** executes read-only steps against real systems and stubs all write and destructive steps.

**Review screen** (for the human reviewer). It is generated by the validator, never by the LLM, because the drafting LLM may have read untrusted content:
- a rendered flow diagram
- a diff against the previous version
- a deterministic risk summary: write and destructive tools, approval points, egress, classifications read and written, `agent` steps and their tool sets
- dry-run results

After the reviewer accepts, the workflow follows the normal skill lifecycle (admin approval of permissions → published, immutable version). Optional tenant setting: for workflows containing destructive tools, the person who requested the draft can't be its only approver.

## 10. Tools

| Tier | What | Runs where | Examples |
|---|---|---|---|
| 0 | Built-in Go tools | Core, in-process | `activate_skill`, `update_plan`, `search_knowledge`, `web_search`, `fetch_url`, `ask_user` |
| 1 | MCP servers operated by the platform team or admins (trusted code, untrusted output) | Core zone, reached via the official Go MCP SDK over streamable HTTP | CRM, ticketing, file shares |
| 2 | Sandbox tools | Firecracker VM | `bash`, `python`, `read_file`, `write_file`, `list_files`, `export_artifact` |

Every tier-1 tool registration declares:
- its **access level** (`read` / `write` / `destructive`)
- its **output classification** (what it returns)
- for write tools, its **sink classification** (the highest level it may receive)
- whether it `requires_approval`

MCP connections use **per-user OAuth** (MCP auth spec) with tokens held in OpenBao, never shared service accounts, wherever the target system supports it.

### agentgateway as the tier-1 tools gateway
- **All tier-1 MCP traffic goes through agentgateway.** The network allows MCP servers to be reached *only* from agentgateway, so a bug in the Tool Router can't bypass it.
- **Two enforcement points (defence in depth):**
  - The **Tool Router** (Go) makes the decisions that need run state: classification and compartment rules, approvals, budgets, idempotency.
  - **agentgateway** enforces authorization on every call through its authorization plugin, which checks the runtime-issued tool token (signature, `aud`, CEL `scope`). That is the single policy source.
- **Passing run context:** agentgateway doesn't know about runs. For each tool call, the Tool Router mints a short-lived signed token (JWT, signing key in OpenBao Transit). The token holds: tenant, user, run ID, skill and version, approved access level, run label, and approval ID if one applies. agentgateway validates the token and passes its claims to the authorization plugin.
- **Downstream credentials:** agentgateway (or a small credential plugin) fetches the user's OAuth token from OpenBao and injects it. Neither the Router nor the LLM ever sees it.
- **Output labelling** stays in the Tool Router, based on the tool registry. agentgateway's policy language is CEL, which matches the workflow DSL.
- **Not used for:** LLM traffic (LiteLLM handles that) or sandbox egress (the egress proxy handles that). One job per gateway.

Web search: self-hosted SearXNG or a search API (provider is the builder's choice), always through the egress proxy.

## 11. Data classification

Levels come from the organisation's existing classification scheme. This doc uses `public < internal < confidential < restricted` as placeholders.

**Labels have compartments.** The organisation uses need-to-know compartments (e.g. HR, Legal, M&A), so a label is a pair `(level, {compartments})`, not a single value:
- **Dominance:** label A ≤ label B iff `A.level ≤ B.level` **and** `A.compartments ⊆ B.compartments`. Every "≤" below means dominance.
- **Raising a run's label** = the higher level and the **union** of compartments.
- **Users** hold a clearance label, derived from IdP groups. A run may only read data whose label the *user* dominates, regardless of skill or tool grants.
- **Models and sinks** declare a clearance label. Example: local models `(restricted, all)`; a public LLM `(internal, {})`; the Legal team's chat channel `(confidential, {Legal})`.
- **Declassification** may lower the level and/or remove compartments; removing a compartment requires an approver who holds that compartment.
- The runtime evaluates dominance in Go: `level` compared as a number, `compartments` as a subset check.

| Entity | Declares | Set by |
|---|---|---|
| Data sources (tools, MCP servers, knowledge collections, uploads) | Output classification; actual label = max(declared, DLP classifier result if enabled) | Admin |
| Models | Maximum classification they may receive | Admin |
| Sinks (write tools, exports, email, chat) | Maximum classification they may receive | Admin |
| Skills | Maximum classification; optionally requires a local model | Author requests, admin approves |
| Runs | High-water mark of everything read; only goes up | Runtime |

**Enforced rules:**
1. **Model clearance:** a model call is allowed only if `run level ≤ model clearance`. Otherwise the gateway routes to a cleared (local) model or fails the step.
2. **No write-down:** a write to a sink is allowed only if `run level ≤ sink clearance`.
3. **Skill ceiling:** a skill can be activated only if `run level ≤ skill max`; once active, if the run level rises above it, the skill's further tool calls are refused.

**Declassification** (lowering the run level) only happens through a HITL approval by an authorised person, and is audited.

Sandbox outputs inherit the run level at the time they were produced. Content from the web, documents and sandbox output is additionally flagged **untrusted** in the model context (prompt-injection hygiene).

## 12. Model Gateway

- **LiteLLM does provider translation.** Our Go Model Gateway talks only to LiteLLM, using the OpenAI-compatible API. LiteLLM handles provider adapters, provider keys, rate limits and per-tenant spend (one virtual key per tenant, for chargeback).
- **Our Model Gateway makes the security decisions.** LiteLLM doesn't know run labels. The Go gateway chooses the LiteLLM model alias from the run label, the skill's requirements and the tenant allowlist, and enforces budgets.
- **Clearance is attached to LiteLLM aliases**, so the alias → deployment mapping is security-relevant. Changing it (e.g. pointing a "local" alias at a public provider) goes through change control and is audited.
- **Only the Model Gateway can reach LiteLLM** (network policy). LiteLLM's calls to public providers go out through the egress proxy. LiteLLM's own MCP and agent features are not used.
- **LiteLLM is pinned** to reviewed versions (supply-chain caution).
- **Normalisation:** one internal streaming + tool-call format. For local models, structured output / constrained decoding is used for tool calls where the server supports it; malformed tool calls get one automatic repair round trip.
- **Routing:** filter candidate models by classification clearance, skill requirement (`local`), and tenant allowlist; then choose by configured preference with a fallback chain.
- **Budgets and metering:** per tenant and per run (tokens, cost); usage recorded in Postgres for chargeback. Exceeding a run budget ends the run gracefully.
- **Public LLM calls** always leave through the egress proxy.
- **Prompt/response logging** follows tenant policy and classification (e.g. never log `restricted` content in clear).

## 13. RAG

- **Ingestion workflow** (Restate): upload → NATS Object Store → **parse job in the sandbox** (Docling, pdfplumber, tesseract, LibreOffice) → chunks + metadata → embeddings from a local embedding model (via LiteLLM) → Postgres + pgvector.
- **Tenant isolation:** chunks live in Postgres + pgvector; every row carries its tenant and **row-level security** limits every query to the transaction's tenant (see §13b).
- **Labels on every chunk:** classification, source, document ACL.
- **Retrieval:** `search_knowledge` filters by user ACL and classification; results are labelled, and raise the run level accordingly.

## 13b. Vectors and short-term memory: Postgres + pgvector with RLS

*Decided with the user, 2026-12-15: no Qdrant. pgvector in Postgres, with row-level security.*

- **One store for state and vectors.** Thread history, short-term memory and RAG chunks live in the same Postgres (image `pgvector/pgvector:pg18`, per `CONVENTIONS.md`). Memory and history can be written in one transaction, and there is one system less to run, back up and secure.
- **Tenant isolation by the database (fail-closed):**
  - every table has `tenant_id`, `ENABLE` + `FORCE ROW LEVEL SECURITY`, and a policy `tenant_id = current_setting('app.tenant', true)`;
  - the runtime's role has no `BYPASSRLS` and does not own the tables;
  - every transaction starts with `SET LOCAL app.tenant = $1`. An unset tenant matches no rows, so a missing scope returns nothing instead of everything;
  - tests prove it against a real Postgres (testcontainers), as the conventions require for RLS.
- **Short-term memory (scope to confirm):** facts and results from earlier runs that no longer fit the model's context. Each item stores the text, its embedding, the source (thread, run, tool call), the classification label, and an expiry. Retrieval is a `recall(query)` tool plus automatic recall during context compaction.
- **RAG collections** use the same pattern: chunk rows with the embedding, document ACL and classification as columns. Permissions and labels are filtered in SQL, inside RLS.
- **Indexes:** HNSW per embedding column (`vector_cosine_ops`). One embedding model per column, because the dimension is fixed; changing models means a new column or table plus a backfill.
- **Embeddings:** a local embedding model through LiteLLM's embeddings endpoint, so sensitive text never leaves the premises.

## 13a. File inputs from the app (presigned S3 URLs)

The app owns document storage and its permissions, and hands the runtime **presigned S3 URLs**. This is good least privilege: the runtime holds no broad S3 credentials. Rules:

1. **URLs are bearer secrets.** They never enter the LLM context, logs or events. The agent sees only a file ID, name and type.
2. **Bare presigned URLs, no separate manifest** *(amended 2026-12-16, input design §5 decision 4)*. Each input is `{name, url, sha256?}` on `SendMessage`. Classification labels and compartments travel in the run token (§17a), which the app signs; the presigned URL is itself signed by the app's storage, so a per-file signed manifest would add a second signature with nothing new to protect. Labels in an unsigned request are still not trusted.
3. **Copy at intake.** The core fetches each file immediately into the tenant's NATS Object Store and records its hash. That handles URL expiry during long runs and approvals, makes the input immutable for the whole run, and gives the audit trail an exact record.
4. **Only the core fetches.** Sandbox nodes never reach S3; their only connection stays NATS.
5. **SSRF protection.** URLs are accepted only for the app's configured S3 endpoints and buckets. Redirects are refused. Size limits apply.
6. **Outputs go to the app's storage through a prefix grant** *(decided with the user, 2026-12-15)*. The agent decides during the run which files it creates, so the app sends one **S3 presigned POST policy** per run: `output_grant {url, fields (key = "<app prefix>/${filename}", policy, signature, …), max_bytes, expires}`. S3 itself enforces the prefix, size and expiry.
   - `export_artifact` → sandboxd copies the file into the run's temporary store (the sandbox never touches S3) → **the runtime core uploads it to the app's bucket under the grant** → `RUN_FINISHED` and an `artifact.exported` event list `artifacts: [{name, key, size, sha256}]`.
   - The grant is a bearer secret: never logged, never shown to the model, never in events or audit records.
   - **Without an `output_grant`** (CLI, development), exports stay in temporary storage and are downloaded with `GetArtifact` / `/get`, as today.
   - **End-to-end encryption of outputs, on by default** *(decided with the user, 2026-12-15)*. The grant carries a **recipient public key** (`age` X25519) from the app. The runtime encrypts each export **while uploading** (streaming, still directly to the app's storage), so only the app's private key can read it. The runtime **refuses a grant without a recipient** (`REQUIRE_OUTPUT_ENCRYPTION=true`, the default), unless the tenant is explicitly listed in `OUTPUT_PLAINTEXT_TENANTS` (recorded in audit records). The runtime never streams files through its own API.
   - **The app's storage is also encrypted at rest** (SeaweedFS volume-data encryption; S3 server-side encryption with a KMS where the version supports it). This is the baseline under the end-to-end layer.
   - **Inputs, optionally end to end:** the app may encrypt input files to the runtime's public `age` recipient (`/.well-known/age-recipient`). The runtime decrypts once at intake and re-encrypts into temporary storage (envelope encryption). Plain TLS plus at-rest encryption is also accepted.
7. **Temporary storage is the NATS object store, with expiry** *(decided with the user)*. One bucket per tenant (`ws-<tenant>`) holds uploads, thread workspace archives, full tool outputs and exports without a grant. Every object expires after `WORKSPACE_TTL` (default `24h`; the bucket's max age). Consequences:
   - the runtime never keeps files beyond that window;
   - **a thread resumed after `WORKSPACE_TTL` starts with an empty workspace**: anything that must last belongs in the app's storage, through the output grant;
   - `WORKSPACE_TTL` must be at least the sandbox maximum lifetime (8 h) so an archive outlives the sandbox it came from.
8. **Kin files** *(amended 2026-12-16)*: Kin's edge issues links of at most 5 minutes (`GetFileLink`) and upload grants (`GetOutputGrant`, unique prefix, no overwrite, an object limit); the same rules apply: the runtime fetches, never the sandbox, and checks hash and size ([contract §12a, §12.5](../contracts/kin-skills-v1/README.md)). Each input carries a label; the run starts at their join (§11.1).
9. **Knowledge collections fed by the app:** the app also sends events for document deletions and permission/label changes, so ingestion can update or remove chunks in pgvector.

## 14. Sandbox fleet

### Network
- Dedicated VLAN for the 12 nodes.
- **No inbound connections.** Outbound only to the NATS cluster, and to the egress proxy for sessions that have egress allowed.
- No route to the corporate network or other core services.

### sandboxd (per node, Go)
- Connects to NATS with **per-node credentials** (NATS JWT); subject permissions limit it to its own subjects.
- Claims new sessions from the `SANDBOX_SESSIONS` work-queue stream **only when it has free capacity**.
- Manages Firecracker through `firecracker-go-sdk`, always via the **jailer** (per-VM chroot, unprivileged UID, cgroups, seccomp).
- Publishes heartbeat, capacity and image versions to the `sandbox_nodes` KV bucket.

### The VM
- **No network device by default.** Communicates with sandboxd over vsock only.
- `envd` inside provides: exec (streaming stdout/stderr, exit code), read/write/list files, signals.
- Disks: read-only root filesystem (the image), a per-session read-write `/workspace` disk, read-only `/skills`.
- **Optional egress** (only if the session's approved allowlist is non-empty): a tap device whose only route, enforced by host nftables, is the egress proxy.

### Images
- Built as OCI images, converted to ext4 root filesystems, versioned.
- **Base image contents:** Python with pandas, polars, duckdb, pyarrow, matplotlib, openpyxl, python-docx, pypdf, pdfplumber, Docling; LibreOffice (headless), pandoc, poppler-utils, tesseract, ImageMagick, ffmpeg, headless Chromium, Node.
- Variants allowed (e.g. `docs`, `data`), selected per skill.
- A warmed snapshot per image (Python started, heavy libraries imported) for fast restore. On restore: reseed randomness and regenerate per-VM identifiers, per Firecracker's snapshot guidance.
- No package installs from the internet at runtime. If installs are needed, the only allowed destination is a local PyPI mirror.

### Interpreter model *(Claude's call)*
- `python` is a **persistent interpreter per sandbox session**, like a notebook kernel run by envd: variables and imports survive between calls. This is what the warmed snapshot pre-loads.
- `bash` runs a fresh process per call, in `/workspace`.
- On node loss the interpreter's in-memory state is lost. The restore message to the agent says so explicitly ("variables lost, files restored").

### Session lifecycle
`create → active ⇄ paused → destroyed`

- **Threads and runs** *(decided with the user, 2026-12-15)*: a **thread** is the multi-turn unit of work (AG-UI `threadId`); a **run** is one turn in it.
- **One sandbox per thread**, never shared across threads or tenants. Files and the Python kernel persist between the thread's runs.
- **Idle timeout 15 min, maximum lifetime 8 h** (configurable). On expiry the workspace is archived (excluding `.skills/`) and the sandbox destroyed. The workspace is also archived at the end of every run, so a node failure loses at most the current run. The next run restores the files into a fresh sandbox and the agent is told Python variables were reset.
- **Fleet stage:** idle sandboxes are paused to a Firecracker snapshot (RAM freed, Python state kept, sub-second resume) after about 5 min, and destroyed after about 2 h.
- **Paused** = snapshot to local disk (idle timeout or HITL wait); resumed on the same node.
- **Destroyed** at end of run, on cancel, or when the session's maximum lifetime expires.
- **Node loss (v1):** the session is lost; the `SandboxSession` object creates a fresh VM, restages the inputs and the outputs exported so far, and the agent is told "sandbox restored from checkpoint" so it can redo the last step.

### Files
1. Inputs are placed in the NATS Object Store (per-tenant bucket with TTL).
2. sandboxd copies them onto the VM's `/workspace` disk.
3. On `export_artifact` or end of run, sandboxd collects outputs, checks size and type, uploads them to the Object Store, and returns references plus hashes.

The VM never touches NATS.

### Limits (per session, configurable per tenant)
vCPU, memory, workspace disk size, per-exec timeout, session maximum lifetime, output size, process count.

### Host hardening
- Minimal OS (NixOS), KVM only, no other workloads.
- Follow Firecracker's production host guidance, including **disabling SMT** and applying CPU vulnerability mitigations.
- No interactive access from the sandbox VLAN.
- Optionally reserve a subset of nodes for `restricted` sessions.

## 15. NATS

- **Cluster:** 3 servers in the core zone, JetStream with three replicas.
- **Accounts:** `CORE` (platform services) and `SANDBOX` (nodes, one user per node). Exports and imports between accounts expose only the subjects below.

| Subject / resource | Type | Purpose |
|---|---|---|
| `sandbox.sessions.create` | JetStream work-queue (`SANDBOX_SESSIONS`) | Any node with capacity claims a new session |
| `sandbox.node.<node>.<sid>.cmd` | Request-reply | exec / write / read / pause / resume / destroy |
| `sandbox.node.<node>.<sid>.out` | Core NATS | Streamed stdout/stderr (ephemeral) |
| `sandbox.results.<sid>` | JetStream | Command completions, consumed by the Sandbox Bridge |
| `run.<run_id>.events` | JetStream (`RUN_EVENTS`, retention by age) | UI events |
| `sandbox_nodes` | KV | Heartbeat, capacity, image versions |
| `ws-<tenant>` | Object Store (TTL) | Temporary inputs, outputs and large tool payloads |

- **Idempotency:** job IDs are deterministic (derived from Restate invocation and step); publishes set `Nats-Msg-Id` for JetStream de-duplication; sandboxd also deduplicates by job ID.
- **Sandbox Bridge:** consumes `sandbox.results.>`, checks that the publishing node is the node assigned to that session (from `SandboxSession` state), then completes the corresponding Restate awakeable. Sandbox nodes never talk to Restate.

## 16. Restate

| Service | Type | Key | Role |
|---|---|---|---|
| `Thread` | Virtual Object | `tenant/thread_id` | Conversation state, starts runs, HOTL handlers |
| `Run` | Workflow | `run_id` | The agent loop |
| `SandboxSession` | Virtual Object | `sandbox_session_id` | Node assignment, lifecycle, snapshot location |
| `Ingestion` | Workflow | `document_id` | RAG ingestion pipeline |

- Restate cluster of 3 nodes with replicated log, in the core zone only.
- Request identity (signing) enabled; services verify that calls come from the cluster.
- Ingress is reachable only from the API Gateway.
- Journals are retained for a limited period; anything needed long-term is copied to the audit store.

## 16a. Persistence *(Claude's call)*

| Data | Store | Retention |
|---|---|---|
| Conversation history (messages, tool calls, results references) | Postgres | Per tenant policy |
| Run state while running | Restate | Journals retained briefly, then dropped |
| Run audit records | Audit store (append-only) | Per compliance policy |
| Temporary files, large tool payloads, workspace archives | NATS Object Store | TTL |
| Durable artifacts (exported reports, generated HTML, converted documents) | **The app's own S3 storage** (SeaweedFS in development), through the output grant (§13a); superseded by §1a: the runtime keeps no durable artifacts. Per-tenant buckets | Until deleted / per tenant policy |

The Preview Origin serves generated HTML from the app's storage.

## 17. Identity and tenancy

- Corporate IdP via OIDC; tenant membership derived from IdP groups.
- **Roles:** platform admin, tenant admin, skill author, user, auditor.
- **Tenant scoping everywhere:** Restate keys, Postgres rows including vectors (row-level security), NATS Object Store buckets and subjects, secrets, event streams.

**Tenant separation by issuer** *(2026-12-17):* every address a tenant becomes — Restate keys and sandbox ids, `ws-<tenant key>` workspace buckets and `agent-runtime-<tenant key>` KEKs, audit subjects, controls keys and replay keys — derives from `(issuer, tenant)` through `tenancy.KeyFor`, never from the raw tenant id; the raw id stays only in claims and Kin settings documents. The rules, per-issuer profiles and the dev-reset migration stance (no dual reads) are in the [multi-app design](2026-12-17-multi-app-design.md) §4.

## 17a. Identity, spaces and the run token *(decided with the user, 2026-12-15)*

- **Authentication:** Entra ID proves identity only, federated through **Dex** (dev: Dex directly). Our services validate Dex tokens; the stable user ID is Dex's `sub`, and email is for display only. Entra does not manage groups for us.
- **Tenants, spaces and memberships live in the user's app** (the system of record). A **space** is the boundary for content and context within a tenant. A thread belongs to exactly one space, chosen when it starts.
- **Roles per space:** `member` (runs the space's approved skills), `approver` (answers approvals for others), `admin` (manages the space). Job function is not a claim.
- **Tokens: option B, no STS** *(decided with the user, 2026-12-15; replaces the STS and token exchange)*:
  - **The user's app issues the run token.** After authenticating the user through Dex, the app signs one JWT per run (`iss` = the app, `aud` = `agent-runtime`, short `exp`): `sub`, `tenant`, `space`, `roles`, `skills: [{name, hash, url}]`, `label` and `thread`. The app publishes its public keys at a JWKS URL (`APP_JWKS_URL`); its private key stays in its own secret store.
  - **The runtime verifies it** (signature against the app's JWKS, `iss`, `aud`, `exp`, and a `jti` it hasn't seen before within the token's lifetime) and adds `act: {sub: "agent-runtime", run, thread}` to what it passes on.
  - **The runtime issues tool tokens itself**, locally, with no network call: per tool call, the same identity claims plus `aud` = the target and `scope` = the one tool, 60 s, signed with the runtime's key (held in OpenBao Transit, or in memory and rotated) and published at the runtime's JWKS URL. The runtime only ever derives *narrower* tokens from a valid run token: never a tool outside the run's skills and baseline, never another tenant, space or user.
  - **agentgateway and tool servers trust the runtime's JWKS.** agentgateway validates each tool token and checks `jwt.scope == mcp.tool.name` and `aud` with CEL.
  - **Why no STS:** with one issuing app and one runtime, a separate token service adds a hop per tool call and a service to run, without adding a check the app or the runtime can't make. If many apps or runtimes appear later, an STS can take over the issuer role without tools noticing, because they only ever see tool tokens.
- **Tools receive a token, never the run token itself.** Each tool call gets a token derived from the run token: the same identity claims (`sub`, `tenant`, `space`, `roles`, `label`, `act`), plus `aud` = that tool, `scope` = that tool's name, and a 60 s expiry. Forwarding the run token ("token passthrough") is forbidden by the MCP specification and would let one tool replay it against every other. Sandbox tools get no token, and downstream systems get their own credentials (an OpenBao per-user OAuth token, or that system's token exchange), never ours.
- **What the runtime does with the run token:**
  - **enforces:** `tenant` (audit subject `audit.<tenant>.<kind>`, file bucket, sandbox scope, event access, model allowlist); `skills` (refuses to activate a skill the token doesn't list); `roles` (only `approver`s may answer approvals);
  - **carries, without deciding:** `space`, `sub`, `label`. The memory, RAG and tool services enforce space boundaries (for example RLS on tenant + space).
- **Skill approvals per space:** reviewed config for now; may move into the app later.
- **Alpha stand-in:** grants YAML listing user IDs and the `X-AR-*` context headers, shaped so that the run token replaces both without changing what tools receive.

*Kin threads (amended 2026-12-16):* the run token above stays the built path for the dev issuer. With Kin, tokens carry **context only** (no roles, skills or limits): Kin signs the thread settings once and a message token per message; the runtime signs call tokens back to Kin and, per tool call, a tool token plus a **context token** (`runtime-tool-context+jwt`, sent as `Agent-Context`) carrying only the `ctx` keys the connection's `context_keys` allow; outside services get a pairwise person id instead of Kin's ([contract §2, §12e](../contracts/kin-skills-v1/README.md)). Tokens are capped at 2 KiB. The model never sees or sets `ctx`, and Kin never accepts a context token as authorisation.

**Tool credentials** *(decided with the user, 2026-12-16)*: tools act with the person's own access. A credential broker beside agentgateway (its `ext_authz` hook) adds it to each outgoing call. Each connection's `auth_mode` is the first the service supports: `token_exchange` (RFC 8693), `person_consent` (a per-person token vault), `id_jag`, then `static_key` as a labelled shared identity ([contract §12d.1](../contracts/kin-skills-v1/README.md)). Kin describes each connection in a signed **connection descriptor** whose issuer, endpoints, `operator` and endpoint host can never change, and whose `secret_version` gates the stored secret (§12d.3). "Connect your account" runs a **connect intent** through the broker (PKCE at the broker, a pending token for 10 minutes), and the token is activated only by Kin's signed connect confirm (`ConfirmConnect`) after Kin checks the browser session (§12d.4). Tokens live in the runtime's OpenBao (`conn/<app key> mount, entry <tenancy key>/<connection>/<person key>`, a per-person transit key `conn-<app key>-<tenancy key>-<person key>`; no raw tenant or person id, contract §12d.2); Kin writes only connection secrets and never reads. `disconnect`, `erase_subject` and `offboard_tenant` revoke and destroy keys (§12d.5). **After a restore**, the runtime replays Kin's command log (`ListCommandsSince`) before serving anything, then refuses every Kin-signed object older than its reopening (§12d.6).

## 18. Security model (summary)

| Threat | Mitigations |
|---|---|
| Malicious or careless skill instructions | Least-privilege tool grants, admin approval of permissions, classification ceilings, no write-down, egress allowlists, approvals on write/destructive tools |
| Prompt injection via web pages, documents or sandbox output | Untrusted flag in context; same controls as above, so a hijacked agent still can't exceed its grants |
| Sensitive data to a public LLM | Model clearance rule in the gateway; run high-water mark |
| VM escape | Firecracker + jailer + seccomp; dedicated hosts; SMT off; hosts hold no secrets or durable state; per-node NATS credentials |
| Compromised sandbox node | Outbound-only; subject permissions limited to own sessions; Bridge verifies the result's origin; no Restate or corporate network access |
| Cross-tenant leakage | Tenant scoping in every store; VM never reused across runs; per-tenant collections and buckets |
| Secret leakage | Secrets never enter VMs; the credential broker injects the person's own credential at agentgateway (token exchange or per-person vault, §17a); credentials never reach the runtime, the model, the sandbox or logs |
| Generated HTML attacking users | Served only from the separate preview origin with strict CSP and sandboxed iframes |
| Supply chain (images, skills) | Versioned, scanned images; local PyPI mirror; immutable, hashed, signed skill versions |
| Lack of accountability | Audit record per run: user, tenant, skill versions, tools, models, classification levels, approvals |

## 19. Deployment topology

- **Core zone** (hardware not yet specified): Restate ×3, NATS ×3, Postgres/Patroni ×3 (with pgvector), stateless Go services ×2+, egress proxy, preview origin. These can share 3–5 machines.
- **Sandbox zone:** 12 × ASRock 1U nodes running sandboxd + Firecracker.
- **LLM inference:** existing or separate infrastructure exposing OpenAI-compatible endpoints.
- **OS and config:** NixOS + systemd across all hosts, for reproducible machines.
- **Observability:** OpenTelemetry traces propagated across Restate steps, NATS messages and sandbox commands; metrics and logs per tenant.

### Sizing assumption
For a ~300-person company: expect tens of concurrent runs, not hundreds. The 3-node core clusters are about high availability, not throughput. Of the 12 sandbox nodes, plan for:
- 1 as a staging/dev host
- 1–2 as a dedicated pool for `restricted` or compartmented sessions
- the rest as the general pool, with large headroom

Revisit when tenant counts are known.

## 19a. Control plane

Control-plane APIs come first, so everything is scriptable. A CLI (`artctl`) and admin UIs sit on top of the same APIs.

| Area | Capabilities |
|---|---|
| Tenants and identity | Tenants, IdP group → tenant/role/compartment mappings |
| Classification | Levels, compartments, clearances for models (LiteLLM aliases), sinks, tools and collections |
| Tools | Tool registry (agentgateway targets): access levels, output and sink labels, approvals, idempotency, output schemas |
| Skills | Registry, review queue, permission approval, version history, deprecation |
| Workflows | Review screen (§9a), dry-run results, test fixtures |
| Knowledge | Collections, ingestion status, re-index |
| Controls | Kill switches (`artctl control stop`, later in the console) and their audit history |
| Runs | Live run viewer (HOTL), approvals inbox, cancel/steer |
| Sandbox fleet | Node health, capacity, image versions, drain/cordon |
| Audit and usage | Audit search and export, spend per tenant (from LiteLLM and run metering) |

## 20. Suggested build order (for the planner to refine)

**With 5 FTE the full design is large. v1 needs a cut-line.** Proposed v1: stages 1–5, plus a minimal stage 6 (registry with manual review, no automated scanning beyond frontmatter validation). Workflows (stage 7) and full fleet hardening (stage 8) follow in v1.x. Control-plane UIs are built alongside each stage, but only the screens that stage needs.

1. **Walking skeleton:** one tenant; `Run` workflow with one local model through the Model Gateway; AG-UI streaming via NATS; one sandbox node with `bash`/`python`; one skill.
2. Authorization and classification: app-issued run tokens, per-tool tokens, model clearance, sinks, skill ceilings.
3. HITL / HOTL: approvals, pause/steer/cancel, sandbox pause during waits.
4. Multi-tenancy and identity: OIDC, roles, tenant scoping end to end.
5. RAG: ingestion workflow, pgvector, `search_knowledge`.
6. Skill registry: lifecycle, checks, approvals, versioning.
7. Deterministic workflows: DSL + interpreter, validator, dry run, `workflow-author` skill, review screen.
8. Fleet hardening: all 12 nodes, warm pools, limits, node-loss recovery, optional egress.

## 21. Left to the builder

- Choice of Go libraries beyond those named (HTTP router, Postgres driver, etc.).
- Web search provider.
- Exact AG-UI custom event names and payloads.
- Size thresholds (journal payload offload, output truncation) and default limits.
- Snapshot, idle and approval timeouts.
- The run-token claim schema and the app's JWKS integration.
- Image build tooling (OCI → ext4 pipeline).
