# Agent Runtime — Architecture Overview

- **Date:** 2026-12-15
- **Design:** [`docs/specs/2026-12-15-agent-runtime-design.md`](../specs/2026-12-15-agent-runtime-design.md)
- **Interactive map:** [`map.html`](map.html): open it in a browser for the clickable system diagram, a step-by-step run, trust boundaries, thread and sandbox lifecycle, and build status. Keep it in step with the code: it is the first thing new team members should read.
- **Authorization flow:** [`authz.html`](authz.html): what Kin signs, the tokens the runtime mints per call, how tools get the person's own access, where each check happens, and which attacks stop where.
- **Contract with Kin:** [`../contracts/kin-skills-v1/README.md`](../contracts/kin-skills-v1/README.md): the agreed interface with our first caller. Where this overview and the diagrams below disagree with it, the contract and the interactive pages are current; the diagrams below predate it (2026-12-15).
- **First plan:** [`docs/superpowers/plans/2026-12-15-walking-skeleton.md`](../superpowers/plans/2026-12-15-walking-skeleton.md)

## 1. System context

```mermaid
flowchart LR
  user([User]) --> app[End-user app<br/>web]
  admin([Tenant admin / reviewer]) --> console[Control-plane console<br/>web]
  app -- "Connect: SendMessage / WatchRun" --> apigw
  console -- "Connect: control-plane API" --> apigw
  app -. "presigned S3 URLs (signed manifest)" .-> apigw

  subgraph core["Core zone"]
    apigw[API gateway<br/>OIDC · Connect]
    subgraph restate["Restate cluster ×3"]
      thread[Thread<br/>Virtual Object]
      run[Run workflow<br/>agent loop]
      sbx[SandboxSession<br/>Virtual Object]
      ingest[Ingestion workflow]
    end
    mgw[Model gateway<br/>classification routing]
    router[Tool router]
    policy[Authorization<br/>app-issued run token · runtime-issued tool tokens]
    registry[Skill registry<br/>+ workflow review]
    bridge[Sandbox bridge]
    nats[(NATS ×3<br/>JetStream · KV · Object Store)]
    pg[(Postgres ×3 + pgvector<br/>RLS · sqlc · pgmigrate)]
    audit[(audit<br/>hash-chained log)]
    bao[(OpenBao<br/>signing + encryption keys · secrets · PKI)]
    egress[Egress proxy]
  end

  subgraph ext["Existing services"]
    litellm[LiteLLM]
    localllm[Local LLMs]
    publicllm[Public LLMs]
    agw[agentgateway]
    mcp[MCP servers<br/>CRM · ticketing · …]
    s3[(App's S3)]
  end

  subgraph sbxzone["Sandbox zone — own VLAN, 12 nodes"]
    sandboxd[sandboxd ×12]
    vm[Firecracker microVMs<br/>no NIC · envd over vsock]
  end

  apigw --> thread --> run
  run --> mgw --> litellm --> localllm
  litellm --> egress --> publicllm
  run --> router
  router --> agw --> mcp
  router --> sbx
  router --> policy
  agw -. "authz plugin" .-> policy
  sbx -- "commands" --> nats
  sandboxd -- "outbound only" --> nats
  sandboxd --- vm
  nats --> bridge -- "resolve awakeables" --> restate
  run -- "events" --> nats --> apigw
  apigw --> s3
  run --> audit
  registry --> pg
  ingest --> pg
  agw --> bao
```

### Trust boundaries

| Boundary | Enforced by |
|---|---|
| Browser ↔ core | OIDC at the API gateway; tenant taken from the token, never from the request |
| Core ↔ sandbox zone | Separate VLAN; nodes connect outbound to NATS only; per-node NATS credentials; the bridge verifies the sender of every result |
| microVM ↔ node | Firecracker + jailer; no network device; vsock to `envd` only |
| Run ↔ models | Model gateway checks the run's label `(level, compartments)` against the model's clearance |
| Run ↔ MCP tools | Tool router (needs run state) **and** agentgateway (per-call signed token) |
| Generated HTML ↔ users | Separate preview origin, strict CSP |

## 2. Monorepo layout

One Go module, one repo. The web apps live in the same repo so the API contract (`proto/`) and its generated clients change in one commit.

```
agent-runtime/
├── mise.toml              # every tool version + every task (single source)
├── go.mod                 # github.com/laenenai/agent-runtime (single module)
├── .golangci.yml          # shared laenen-ai config, unmodified
├── CONVENTIONS.md         # copied from the sibling repos
├── AGENTS.md              # worker contract (opencode reads this)
├── opencode.json          # worker model: litellm/deepseek-ai/DeepSeek-V4.1-Flash
├── buf.yaml  buf.gen.yaml # Connect / protobuf generation
├── sqlc.yaml              # added in the first stage that needs Postgres
│
├── proto/laenenai/agentruntime/v1/   # public + control-plane API (Connect)
├── gen/go/                           # generated Go (committed)
├── gen/ts/                           # generated TS clients for web/ (committed)
│
├── cmd/                   # one directory per binary
│   ├── apigw/  runtime/  bridge/  sandboxd/  envd/
├── internal/              # all Go packages (nothing importable from outside yet)
│   ├── agent/  tools/  skills/  llm/  events/  natsx/  restatex/  apigw/
│   ├── sandbox/{proto,envd,node,node/nodetest,session,bridge}/
│   ├── store/             # sqlc-generated code + repositories (later stage)
│   └── testenv/
├── db/
│   ├── migrations/        # applied with laenenai/pgmigrate (later stage)
│   └── queries/           # sqlc inputs
│
├── web/                   # pnpm workspace (later stage)
│   ├── app/               # end-user app
│   ├── console/           # control-plane console
│   └── ui/                # shared components + design tokens
│
├── images/                # sandbox rootfs (the only Python in the repo)
├── skills/examples/       # example agentskills.io skills
├── deploy/
│   ├── dev/compose.yaml   # Restate, NATS, SearXNG, agentgateway (+ Postgres/pgvector, OpenBao later)
│   ├── lima/fc.yaml       # Firecracker on macOS
│   └── nixos/             # production hosts (later stage)
├── spikes/                # throwaway experiments with a written decision
├── scripts/
└── docs/
    ├── specs/  architecture/  adr/  spikes/
    └── superpowers/plans/
```

### Where each tool fits

| Tool | Used for | From which stage |
|---|---|---|
| **mise** | Every tool version (Go, buf, sqlc, golangci-lint, gofumpt, node, pnpm, nats CLI, restate CLI); every task; the merge gate `mise run check` | 1 |
| **connect-go + buf** | The public API (`ThreadService`, `RunService`) and later the control-plane API. Server streaming (`WatchRun`) works over HTTP/1.1, so browsers use it through connect-es. | 1 |
| **Postgres + sqlc** | Conversation history, skill registry, tool and model registry, tenants, approvals, usage. Migrations through `laenenai/pgmigrate`. Tests use testcontainers with `pgvector/pgvector:pg18`. | 2+ (first: skill registry / policy data) |
| **laenenai/audit** | The append-only, hash-chained audit store (spec §18) | 2+ |
| **internal/keyring + internal/seal** | Envelope encryption with OpenBao Transit, for stored secrets and sensitive conversation data | 3+ |

### Authorization: not `laenenai/iam`

Decided 2026-12-15: agent-runtime does **not** use `laenenai/iam` or Cedar. **Your app issues a signed run token** (tenant, space, user, roles, approved skills); **the runtime mints a narrower token per tool call**; agentgateway checks each tool token's scope with CEL. See design §17a and [`authz.html`](authz.html).

## 3. How the build is coordinated

```mermaid
flowchart TB
  lead["Lead — Claude Code (herdr pane)<br/>CTO · CPO · CISO · AI · UX<br/>owns spec, plan, AGENTS.md, reviews, merges"]
  subgraph herdr["herdr session"]
    w1["worker w02<br/>opencode + DeepSeek V4.1 Flash<br/>worktree task/02-skills"]
    w2["worker w03<br/>opencode + DeepSeek<br/>worktree task/03-llm"]
    w3["worker w04<br/>opencode + DeepSeek<br/>worktree task/04-envd"]
  end
  main[(main branch)]
  lead -- "herdr worktree create + agent start + agent prompt" --> herdr
  w1 & w2 & w3 -- "one commit per task, report" --> lead
  lead -- "review: diff, tests unchanged, mise run check, security checklist" --> gate{accept?}
  gate -- "no: findings via agent prompt (max 2 rounds)" --> herdr
  gate -- "yes: merge" --> main
```

### One task, start to finish

1. **Dispatch.** The lead creates a worktree workspace: `herdr worktree create --branch task/NN-name --no-focus`. It starts a worker in it: `herdr agent start wNN --kind opencode --pane <root pane>`. Then it prompts the worker with the task number, the plan path and "follow AGENTS.md".
2. **Work.** The worker follows `AGENTS.md`:
   - writes the plan's tests first, exactly as given;
   - implements;
   - runs the tests of the packages it touched;
   - makes one commit;
   - reports.
3. **Review.** The lead checks:
   - **conformance:** names and signatures match the plan's Interfaces;
   - **tests:** the plan's tests are unweakened (`git diff main...task/NN -- '*_test.go'`);
   - **the gate:** `mise run check` passes in the worktree;
   - **security (CISO):** path handling, ID validation, secrets, isolation flags;
   - **UX:** API error codes and messages, event payloads, CLI flags.
4. **Fix loop.** Findings go back through `herdr agent prompt wNN "<findings>"`. After 2 rounds without convergence, the lead fixes it or reassigns.
5. **Merge.** Fast-forward to `main`, close the worktree, and update the plan's checkboxes.

### Waves for the walking skeleton

Tasks in the same wave are independent of each other. There are at most 3 workers at a time, so reviews keep pace.

| Wave | Tasks | Notes |
|---|---|---|
| 0 | 1: scaffold, conventions, `AGENTS.md` | **Lead does this.** It sets the standards. |
| 1 | 2: skills · 3: LLM client · 4: envd · 13: agentgateway spike | All depend only on Task 1 |
| 2 | 5: Python kernel · 6: sandboxd + conformance suite | |
| 3 | 7: Firecracker + image · 8: SandboxSession + bridge · 9: tools | Task 7 needs Lima (`brew install lima`) and is lead-assisted |
| 4 | 7a: Docker backend · 10: agent loop | 7a needs the image from 7 |
| 5 | 11: Connect API | |
| 6 | 12: example skill + smoke test | The lead runs the smoke test on both backends |

### Why DeepSeek workers need this much structure

Cheaper models are fast, but they tend to do four things wrong:
- invent APIs;
- weaken tests until they pass;
- drift from the names in the plan;
- report "done" too early.

The plan pins names, signatures and test assertions, and `AGENTS.md` forbids weakening tests. The lead's review checks those exact points before anything reaches `main`.
