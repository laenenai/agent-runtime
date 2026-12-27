# Agent Runtime — Architecture Overview

- **Date:** 2026-12-15 · **Updated:** 2026-12-27 (verified against main, commit 70960db)
- **Design:** [`docs/specs/2026-12-15-agent-runtime-design.md`](../specs/2026-12-15-agent-runtime-design.md)
- **Interactive map:** [`map.html`](map.html): open it in a browser for the clickable system diagram, a step-by-step run, trust boundaries, thread and sandbox lifecycle, run modes, and build status. Keep it in step with the code: it is the first thing new team members should read.
- **Authorization flow:** [`authz.html`](authz.html): what an app signs, the tokens the runtime mints per call, how tools get the person's own access, where each check happens, and which attacks stop where.
- **Contract with apps:** [`../contracts/app-runtime-v1/README.md`](../contracts/app-runtime-v1/README.md): the agreed interface between the runtime and every app (Kin is the first). Where this overview and the diagrams below disagree with it, the contract and the interactive pages are current; the diagrams below predate it (2026-12-15).
- **Decisions:** [`../adr/README.md`](../adr/README.md) — ADRs 0001–0010, indexed.
- **First plan:** [`docs/superpowers/plans/2026-12-15-walking-skeleton.md`](../superpowers/plans/2026-12-15-walking-skeleton.md)

## 1. System context

The diagram and the boundary table below are the **design view** of [`docs/specs/2026-12-15-agent-runtime-design.md`](../specs/2026-12-15-agent-runtime-design.md), not a photograph of main: the Postgres store, the egress proxy and the control-plane console are planned (roadmap), and today every app is on the other side of one API gateway with client certificates rather than browser OIDC. What runs today is in [`map.html`](map.html)'s "What's built" tab.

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

  subgraph sbxzone["Sandbox zone — own VLAN"]
    sandboxd[sandboxd<br/>sandbox workers]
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

One Go module, one repo (the web apps will live in the same repo, so the API contract (`proto/`) and its generated clients change in one commit; the `web/` workspace is a later stage).

```
agent-runtime/
├── mise.toml              # every tool version + every task (single source)
├── go.mod                 # github.com/laenenai/agent-runtime (module); sdk/go is its own module
├── .golangci.yml           # shared laenen-ai config, unmodified
├── CONVENTIONS.md         # copied from the sibling repos
├── AGENTS.md              # worker contract (opencode reads this)
├── opencode.json           # worker model: litellm/deepseek-ai/DeepSeek-V4.1-Flash
├── buf.yaml  buf.gen.yaml  # Connect / protobuf generation
│                          # (+ buf.gen.app-go/sdk-go/sdk-python.yaml: app + SDK targets)
│
├── proto/laenenai/agentruntime/v1/   # public + control-plane API (Connect)
├── proto/laenenai/tools/  proto/mcp/ # tool and MCP protos
│                          # (the app-runtime-v1 callback protos live in docs/contracts/app-runtime-v1/)
├── gen/go/  gen/openapi/   # generated Go + the OpenAPI document (committed)
│
├── cmd/                   # one directory per binary (13 today)
│   ├── agent-runtime/  runtime/  apigw/  bridge/  sandboxd/  sandboxd-lab/  envd/
│   ├── artctl/  gatewayctl/  toolsd/  skillbundle/  devissuer/  apphost/
├── internal/              # runtime packages, nothing importable from outside
│   ├── agent/  tools/  skills/  llm/  events/  natsx/  restatex/  apigw/  tenancy/
│   ├── appauth/  callerauth/  controls/  runrecord/  runsignals/  heldstate/  runkeys/
│   ├── keyring/  seal/  modelkeys/  telemetry/  components/  serve/  settings/
│   ├── sandbox/{proto,envd,node,node/nodetest,session,bridge}/
│   └── testenv/  appfake/  toolgw/
├── apphost/               # apphost's public packages (no internal/ imports — ADR 0010)
├── sdk/                   # public SDKs: sdk/go, sdk/python, sdk/rust (ADR 0003)
│
├── images/                # sandbox rootfs: base and docs (the only Python in the repo)
├── skills/examples/       # example agentskills.io skills
├── deploy/
│   ├── dev/compose.yaml   # Restate, NATS, OpenBao, SeaweedFS, SearXNG, agentgateway, OpenObserve…
│   ├── k8s/sandboxd/      # the PN55 sandboxd lab product manifests
│   ├── k8s/agent-runtime-lab/ # the PN55 runtime lab (Restate, runtime, apigw, toolsd)
│   ├── lima/fc.yaml       # Firecracker on macOS
│   ├── openbao/*.hcl      # the runtime, apigw and toolgw OpenBao policies
│   ├── observe/dashboards # OpenObserve dashboards as files
│   └── release/           # release targets and SBOMs
├── spikes/                # throwaway experiments with a written decision
├── scripts/
└── docs/
    ├── specs/  architecture/  adr/  api/  contracts/  runbooks/  operations/
    └── superpowers/plans/
```

Planned but not present yet: the `web/` pnpm workspace (later stage). apphost's Postgres store — goose migrations, sqlc queries and the generated code under `apphost/store/postgres/` — is merged on main (plan 2026-12-26-apphost-r1 Task 3). The runtime itself today keeps state in Restate and NATS only.

### Where each tool fits

| Tool | Used for | From which stage |
|---|---|---|
| **mise** | Every tool version (Go, buf, sqlc, golangci-lint, gofumpt, node, pnpm, nats CLI, restate CLI); every task; the merge gate `mise run check` | 1 |
| **connect-go + buf** | The public API (`ThreadService`, `RunService`, the operator's `SwitchService`) and the app's callback protos. Server streaming (`WatchRun`) works over HTTP/1.1, so browsers use it through connect-es. | 1 |
| **Postgres + sqlc** | apphost's registry, keyed by issuer everywhere (ADR 0010); migrations with goose, queries with sqlc. The runtime itself keeps state in Restate and NATS. | apphost R1 Task 3 (merged) |
| **laenenai/audit** | The append-only, hash-chained audit store (spec §18). Today audit events are JetStream `AUDIT_EVENTS`, no content; the long-term store is planned. | planned |
| **internal/keyring + internal/seal** | Envelope encryption with OpenBao Transit, for stored secrets and sensitive conversation data | built |

### Authorization: not `laenenai/iam`

Decided 2026-12-15: agent-runtime does **not** use `laenenai/iam` or Cedar. The app signs what it sends — thread settings, a message token per message, approvals, controls, watch tokens — and **the runtime mints a narrower token per call**: a call token for each call back to the app, a tool token plus context token for each tool call, checked by agentgateway with CEL (being replaced by our own toolgw, [ADR 0002](../adr/0002-own-tool-gateway.md)). See design §17a and [`authz.html`](authz.html). The first design's run token (tenant, space, user, roles) survives only on the legacy v1 calls, and R3 Task 12 removes it.

## 3. Run modes

`RUNTIME_ENV` decides how cautious to be at start-up: empty, `dev` and `development` mean development, `production` means production, and any other value is a **start-up error, not a silent fall back**. Who parses it, and how: `cmd/runtime`, `cmd/apigw` and `cmd/bridge` (its own error message names `production`, `development` or empty), and `cmd/artctl` — for both `issuers apply` and `tools apply`. All of these lower-case and trim, so `Production` counts. The toolgw serve component parses no `RUNTIME_ENV` in its own settings (production reaches the component itself only as the Config field its caller sets) — but its OpenBao configuration, built by `internal/baoauth`, does read it (below). `internal/baoauth` also reads the raw value, but case-insensitively and trimmed, so `Production` is production to baoauth. `internal/telemetry` instead compares the **raw** value, so a spelling the parsers above accept (`Production`, leading spaces) is development to telemetry and skips its production checks below — a code inconsistency the lead has been told about. `cmd/apphost` reads no `RUNTIME_ENV`: it has its own `--dev-lab`/`APPHOST_DEV_LAB` and `--production` flags. `cmd/agent-runtime` has no parser of its own, but its serve pipeline's telemetry reads the raw value like every telemetry caller. A typo must not quietly disable the production checks. What production refuses or changes, per binary:

| Binary | Production refuses or changes |
|---|---|
| `cmd/runtime` | Refuses to start without the shared skill store's own NATS credentials (`SKILL_STORE_NATS_CREDS`; a user and password are refused), and without its caller key and registry. A skill store connection that can see the run-events stream is refused: it must be in the SKILLS account. (The OpenBao key manager is not a production-only rule: a runtime with no key manager can neither read nor write the workspace, so it refuses to start in development too.) |
| `cmd/apigw` | Refuses to start without `OPERATORS_FILE` in which every operator pins a client certificate; without the TLS listener (`APIGW_TLS_CERT_FILE`, `APIGW_TLS_KEY_FILE`, `APIGW_CLIENT_CA_FILE`); without the app-protocol signing key when `ISSUERS_FILE` configures the app registry (`TOOL_SIGNING_KEY_FILE`, or `TOOL_SIGNING_KEY_BAO` from OpenBao); without the gateway's caller key (`CALLER_SIGNING_KEY_FILE` or `CALLER_SIGNING_KEY_BAO`). The development loopback operator rule (below) is closed. |
| `cmd/bridge` | Refuses to start without the bridge caller key (`CALLER_SIGNING_KEY_BAO`, or a key file). A development bridge without one runs unsigned, and the runtime refuses every result it delivers. |
| `cmd/artctl` | `issuers apply` shows a diff and requires `--confirm` for any removal; `tools apply` (the same `RUNTIME_ENV` parse) requires `--confirm` for a removal, endpoint or auth-mode change or a widened grant, and in production refuses a `dev: true` provider; operator commands present the pinned certificate (`ARTCTL_CLIENT_CERT`, `ARTCTL_CLIENT_CERT_KEY`). |
| `internal/telemetry` (runtime, apigw, bridge, sandboxd, toolsd, devissuer and the serve pipeline — apphost has none) | Refuses a plain-`http` `OTEL_EXPORTER_OTLP_ENDPOINT` that is not loopback; trace sampling defaults to 1.0 in development and 0.1 in production. Both checks compare the raw `RUNTIME_ENV` value, so a spelling the binaries above accept, such as `Production`, is development to telemetry. |
| `internal/components/toolgw` | The toolgw serve component's own Production flag marks its OpenBao configuration production too, so static-token auth triggers the S-14 warning even when `RUNTIME_ENV` does not say production. |

**OpenBao.** Not every OpenBao client reads `OPENBAO_AUTH`. The clients that authenticate through `baoauth.NewTokenSource(baoauth.ConfigFromEnv())` do — `token` or `kubernetes`, unset means `token`, anything else is a start-up error — and they are the runtime's key manager, the toolgw serve component, the caller-key and tool-signing-key loaders and the sealed store. Static-token auth works everywhere; on that path `baoauth.NewTokenSource` logs one warning naming security finding S-14 when the configuration is production. Clients that adapt a raw token with `baoauth.StaticToken` read no `OPENBAO_AUTH` and never warn: `artctl tenancy-tag` (an operator `OPENBAO_TOKEN`), and the static-token shorthand in the keyring, model-keys and toolgw provider-secret constructors. Kubernetes auth is the preferred configuration. `OPENBAO_CACERT`, when set, is the **only** trusted root for OpenBao TLS (system roots are not added). Mount names are configurable, so one OpenBao can serve several deployments: `OPENBAO_TRANSIT_MOUNT`, `OPENBAO_MODEL_KEYS_MOUNT`, `OPENBAO_RUNTIME_MOUNT`, `OPENBAO_TOOLGW_MOUNT`; for Kubernetes auth also `OPENBAO_K8S_MOUNT`, `OPENBAO_K8S_ROLE` and `OPENBAO_K8S_JWT_FILE`. Which identity reads what: the runtime's role wraps tenant keys in transit and reads per-app model keys and the tenancy tag, the gateway's role (`ar-apigw` on the lab) mints and unwraps the same workspace DEKs, unwraps the held-state run keys, mints and unwraps the tenant and person command-journal DEKs, creates and updates those transit keys and reads the destroyed-KEK tombstones — and nothing else: no model key, no tenancy tag — toolgw's role reads its provider secrets, and no app policy reaches any of them (`deploy/openbao/*.hcl`, [OpenBao runbook](../runbooks/openbao.md)). The OpenBao-backed signing keys belong to the same story: when the file forms are unset, the gateway's and bridge's caller keys come from `CALLER_SIGNING_KEY_BAO` and the app-protocol signing key from `TOOL_SIGNING_KEY_BAO`, both OpenBao KV v2 secrets read through this authentication.

**Development-only authentication.**

- `DEV_AUTH` (gateway) is a boolean: any `strconv.ParseBool` value; a malformed value is a start-up error. It is not refused in production and not restricted to loopback. It widens exactly one rule: the local dev issuer's `APP_JWKS_URL` may be plain `http`. It never turns a token check off — without `APP_JWKS_URL` and `APP_ISSUER` the gateway refuses to start, so the legacy run-token verifier is never absent. That verifier covers only the v1 run-token calls: the app protocol (signed objects plus the issuer's pinned certificate), the operator API (pinned operator certificates) and `/docs` (public) have their own rules whatever `DEV_AUTH` says.
- The dev loopback operator rule: on a non-production gateway, a loopback caller presenting no certificate is the one unpinned operator (`deploy/dev/operators.yaml`), so `artctl control` on the same machine needs zero setup. Production closes the rule; the runbook is [operator access](../runbooks/operator-access.md).
- `deploy/dev/issuers.yaml` carries the dev issuer entry (`name: dev`, no certificate pin); a production gateway refuses an entry without a pin.

### Serving components

`agent-runtime serve <all|component…>` runs server components in one process ([ADR 0004](../adr/0004-three-binaries.md)). Today `cmd/agent-runtime` registers three, and all three are **Standalone**: `serve all` never selects them, each runs as its own process with its own settings, and a Standalone component must be named alone:

| Component | What it does |
|---|---|
| `restate-ingress-guard` | The default-deny edge in front of the Restate ingress, forwarding exactly the registered public handler routes. Today only the bridge routes through it: the dev stack deliberately starts `cmd/apigw` and `cmd/runtime` on the direct ingress (all of apigw's public calls use signed gates the guard would forward; the runtime resolves approval awakeables, which do not yet run inside Restate — both move to the guard when that path retires). |
| `restate-query-proxy` | Serves the Restate admin queries; it alone holds the Restate admin URL and credential among the Go processes (`deploy/dev/register.sh` uses `RESTATE_ADMIN_URL` once to register the runtime endpoint with the dev Restate). |
| `restate-exporter` | Exports paused-invocation metrics for telemetry; it knows only the restate-query-proxy's URL. |

The toolgw component (`internal/components/toolgw`, the MCP tool gateway of [ADR 0002](../adr/0002-own-tool-gateway.md)) exists but is **not yet registered** in `cmd/agent-runtime`, and the dev stack does not start it either.

`cmd/apphost` is the app-side binary of [ADR 0010](../adr/0010-apphost-app-side-binary.md): it hosts apps without their own backend (per-issuer skill registry plus the `SkillDelivery` server, R1) and never holds or proxies Kin credentials. R1 Tasks 1–5 are merged on main (the skeleton with settings and health; the domain types and the issuer-keyed store port with memstore; the bundle object store with its hash-verified put and get; the Postgres store with goose migrations and sqlc queries; and Task 5's admin API — `apphost/admin`: TLS 1.3, administrators pinned by client certificate, issuer-scoped rights and the publisher-key endpoints). The running binary starts only its health listener today; the admin listener is built but not wired into it yet. Tasks 6–7 are in progress (the signed publish, decisions and versions endpoints; per-app virtual hosts with call-token verification and rate limits), and `SkillDelivery` follows. R1 is lab and development only: `apphost serve` refuses to start without `--dev-lab` (or `APPHOST_DEV_LAB=true`), and `--production` is refused until R3.

### Where the runtime runs

| Place | What |
|---|---|
| Local development | `mise run dev`: the compose stack in [`deploy/dev/compose.yaml`](../../deploy/dev/compose.yaml) — Restate 1.8.1, NATS 2.12.1, OpenBao, SeaweedFS, SearXNG, the notes MCP server, toolsd, agentgateway with gatewayctl, OpenObserve — plus the Go processes (the guard, proxy and exporter through `agent-runtime serve`). |
| PN55 sandboxd lab | The unchanged Firecracker backend on the single-node KVM lab, synthetic content only: `deploy/k8s/sandboxd/`, the `scripts/lab-*.sh` scripts and the `cmd/sandboxd-lab` driver ([runbook](../runbooks/sandboxd-lab.md)). |
| PN55 agent-runtime lab | The server side of the runtime in the namespace `agent-runtime-lab`: Restate plus the runtime, apigw and toolsd Deployments and the one-shot apply-issuers, apply-tools and register-restate Jobs (`deploy/k8s/agent-runtime-lab/`); OpenBao through Kubernetes login at mount `kubernetes-pn55` (roles `ar-runtime` and `ar-apigw`); the model gateway reaches LiteLLM through a deploy-supplied `LITELLM_URL`, with the lab app's key read from OpenBao at `model-keys/lab-app` ([runbook](../runbooks/runtime-lab.md)). |
| Production (planned) | The 12-node Talos cluster — 3 control-plane nodes, the rest split between platform and sandbox workers (a start: 3 platform, 6 sandbox), the sandbox workers on their own VLAN — run declaratively with OpenTofu ([infra design](../specs/2026-12-17-infra-design.md)). Nothing production runs yet; the PN55 lab is a single node. |

## 4. How the build is coordinated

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
