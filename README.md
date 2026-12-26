# agent-runtime

A durable, multi-tenant agent runtime: one agent, a library of
[agentskills.io](https://agentskills.io) skills, tools over MCP, and
LLM-generated code running in network-isolated sandboxes.

| Where | What |
|---|---|
| `docs/specs/2026-12-15-agent-runtime-design.md` | The design (start here) |
| `docs/specs/2026-12-17-one-protocol-design.md` | One protocol for every app, with optional capabilities |
| `docs/contracts/app-runtime-v1/` | **The contract between an app and the runtime**: threads and tokens, skill delivery, approvals, controls, memory and conversation, files, jobs, tool credentials, signed context, run signals, telemetry. Kin is the first app. (`docs/contracts/kin-skills-v1/` only redirects here.) |
| `docs/api/guide.md` | Integrating with agent-runtime: what an app implements and calls (also served at `/docs`) |
| `docs/architecture/map.html` | **Interactive architecture map**: open it in a browser (`open docs/architecture/map.html`). Click components, follow a run step by step, see trust boundaries, thread/sandbox lifecycle and build status |
| `docs/architecture/authz.html` | **Interactive authorization flow**: what an app signs, the tokens the runtime mints per call, how tools get the person's own access ("Connect your account"), attack scenarios, token anatomy |
| `docs/architecture/overview.md` | Diagrams, monorepo layout, how the build is coordinated |
| `docs/operations/observability.md` | Telemetry in a deployment: export, dashboards, LiteLLM |
| `docs/runbooks/` | Runbooks: `apigw-tls` (gateway TLS and request bounds), `caller-keys` (signed internal callers for every public Restate handler), `nats-permissions` (the per-identity NATS permission inventory, the production permission source), `observability` (the dev OpenObserve, finding a run, the telemetry allow-list), `restate` (registration), `restate-handlers` (every handler's ingress visibility and retry policy), `sandboxd-lab` (the pn55 KVM lab), `skill-store` (the shared skill store) |
| `docs/superpowers/plans/` | Implementation plans; the phase order is in `2026-12-16-kin-runtime-roadmap.md` (also the SDK and the operator console). R3 is `2026-12-17-kin-r3-controls-approvals.md` (Task 12, removing the legacy run-token path, is still open); the 2026-12-18 plans cover the SDKs, the three binaries and toolgw |
| `docs/superpowers/plans/2026-12-18-sdk-go-rust.md` | The SDK plan — the Go, Rust and Python SDKs now exist under `sdk/` |
| `docs/superpowers/plans/2026-12-18-binaries.md` | Ten commands into three binaries (under way: `agent-runtime serve` runs the Restate-edge components) |
| `docs/adr/` | Architecture decision records, indexed in `docs/adr/README.md`: the owner's decisions of architectural weight, with context, alternatives and consequences |
| `docs/spikes/` | Spike findings (e.g. agentgateway authorization) |
| `AGENTS.md` | Rules for coding agents working in this repo |
| `CONVENTIONS.md` | laenen-ai Go conventions (binding) |

**Architecture in one paragraph.** The runtime is app-agnostic: every app speaks ONE protocol and is its own issuer. The app decides who may do what and signs what it sends: thread settings, a message token per message (with a `messages` digest over exactly the messages in the request), approvals, controls and watch tokens. On top of that core, nine optional capabilities (`context`, `skills`, `memory`, `landing`, `signals`, `connections`, `files`, `restore`, `jobs`) each move one service from a built-in default to the app; Kin is one app, with every capability on. Each message becomes a durable run (Restate) in a thread, kept apart per (issuer, tenant). The run talks to models through LiteLLM and to tools through agentgateway, where (for an app with `connections`) a credential broker adds the person's own credential. LLM-written code runs in Firecracker microVMs with no network. Everything a run holds is sealed under keys (tenant, thread, run) that can be destroyed.

**Status** (main, 2026-12-26). Built:

- The one-protocol core: the issuer registry in NATS KV with capability flags, `CreateThread` and `UpdateThreadSettings` from app-signed settings, app `SendMessage` on `threads.v1` with the `messages` digest, input links and output grants, `ListModels` with model classes, tenant separation per (issuer, tenant) and the command journal.
- R3: signed approvals and control commands (stop, resume, `cancel_run`, `end_thread`, space-scoped), approval holds with continuation, the tenant → thread → run key hierarchy, the sealed held-state store, the run record, the app-signed watch token for `WatchRun`, run signals to the app and `GetRunStatus`, the app label, per-app model key, operational metrics, dashboards and our own dev OpenObserve. Every public Restate handler is a gate that requires a signed caller. The bridge calls through the restate-ingress guard; apigw deliberately calls normal Restate ingress directly.
- NATS: three isolated accounts (CORE, KEYS, SKILLS) with per-identity permissions, and the object staging quarantine — nodes stage sealed chunks in `stage-<tenant>`, the runtime verifies each set and finalizes it into `ws-<tenant>`, and every sealed object write goes through the verified writer `natsx.VerifiedPut` (see "NATS TLS and credentials").
- From before: the dev stack end to end with a dev issuer standing in for an app; skills from directories; the operator kill switch, also enforced at agentgateway; MCP tools; encrypted temporary storage; sandbox images; Docker and Firecracker backends; the pn55 KVM lab (see "Lab (PN55)").

Agreed, not built yet: removing the legacy run-token path (R3 Task 12); `ShredThread` and `ShredRun` (they answer `unimplemented` until R5); and the capabilities that call the app (`signals` is built; of `context` only `GetThreadSettings` is on main; `memory` and `landing` in R4; `files` and `jobs` in R6; `skills` in R2; `connections` in R7; `restore` in R8). The map's "What's built" tab has the detail.

## Pieces

| Command | Role |
|---|---|
| `cmd/agent-runtime` | The server binary: `agent-runtime serve <component>` runs one or more server components in one process (Cobra; `agent-runtime -h`). Today it serves the three standalone Restate-edge components — `restate-query-proxy`, `restate-exporter` and `restate-ingress-guard` — each its own process; `serve all` never selects them |
| `cmd/runtime` | Restate service endpoint: the durable `Thread`, `Run` and `SandboxSession` services, plus their signed gates, run signals, approval delivery and `AppControl` (`docs/runbooks/restate-handlers.md`). The only process that talks to both Restate and the model gateway |
| `cmd/apigw` | The public Connect API: the app protocol (`threads.v1`, and `Approve`, `ApplyAppControl`, `WatchRun`, `GetRunStatus`), the operator API `ops.v1.SwitchService` behind `artctl control stop/resume/list` (pinned operator certificates, `docs/runbooks/operator-access.md`), the legacy v1 calls, and the API reference at `/docs` |
| `cmd/bridge` | Consumes sandbox results from NATS and delivers each through the signed `SandboxGate/DeliverResult` gate; relays sandbox output to the run's events |
| `cmd/toolsd` | Small utility tools (currency, time, holidays, weather, units) as Connect RPCs and as MCP tools behind agentgateway |
| `cmd/sandboxd` | Per-node daemon: claims sandbox sessions from NATS and runs them in a backend |
| `cmd/sandboxd-lab` | The synthetic test driver for the sandboxd KVM lab (`provision`, `ready`, `conformance`, `cold-start`, `promise1`, `promise9`, `f1`): measurements and destructive fault injection, deliberately separate from `cmd/sandboxd` (see "Lab (PN55)") |
| `cmd/envd` | The agent inside each sandbox: exec (bash, persistent python), files |
| `cmd/artctl` | CLI: `chat` (the Go SDK reference app), and the operator commands `control stop/resume/list` (the kill switches, over `laenenai.agentruntime.ops.v1` with a pinned operator certificate), `issuers apply`, `tools apply`, `tenancy-tag init` and `tenancy-tag rotate` |
| `cmd/gatewayctl` | Renders the kill-switch deny list into agentgateway's config (dev compose sidecar) |
| `cmd/skillbundle` | Packages one skill folder and prints its canonical hash (`scripts/skill-bundle.sh` wraps it) |
| `cmd/devissuer` | Development only: plays the app on 127.0.0.1. Signs thread settings and message tokens, presigns input links and output grants on the dev SeaweedFS, and still mints legacy run tokens |

The binary consolidation is partly done: `cmd/agent-runtime` exists and the dev launcher
already starts the restate-ingress guard, the restate-query-proxy and the
restate-exporter through `agent-runtime serve`. Moving runtime, apigw, bridge
and toolsd behind the same `serve`, and `artctl` absorbing `gatewayctl` and
`skillbundle`, is planned in
`docs/superpowers/plans/2026-12-18-binaries.md`; `envd`, `sandboxd` and
`devissuer` stay separate as security boundaries (ADR 0004).

Sandbox backends: `firecracker` (production; jailed microVMs, no network device), `docker` (development; `--network none`, read-only rootfs, all capabilities dropped) and `local` (unit tests only; no isolation). ADR 0009 is accepted; implementation planned (M5); today a thread keeps its VM. The accepted target is a clean VM per active execution segment: the Thread keeps the encrypted files, never a warm VM, and the VM is archived and destroyed at terminal endings and approval holds.

## Prerequisites

`mise` (installs every tool version from `mise.toml`: `mise install`), Docker Desktop, `jq`. For Firecracker on macOS: Lima on Apple Silicon M3 or newer.

## Checks

```bash
mise run test      # fast inner loop, no containers (tests needing Docker, KVM or root skip at run time)
mise run check     # the merge gate: fmt, lint, build, all tests with -race, generated code,
                   # govulncheck, the dashboard check and the script tests (dev ports, dev tools,
                   # lab scripts, dashboards, LiteLLM callbacks)
```

## Run it locally

```bash
mise run dev      # infra in docker, then the Go processes: the restate-ingress guard,
                  # runtime, bridge, sandboxd, devissuer, apigw, the restate-query-proxy
                  # and the restate-exporter (the guard, proxy and exporter run through
                  # `agent-runtime serve`)
mise run chat     # in a second terminal
```

`mise run dev` uses the same LiteLLM the team already has configured for
opencode (`~/.config/opencode/opencode.json`; point `OPENCODE_CONFIG_FILE` at
another file). `LITELLM_URL`, `LITELLM_API_KEY` and `MODEL` override what it
finds there. The key is passed only in the runtime process's environment and is
never printed or logged. The launcher builds `build/bin/`, builds the missing
sandbox images on first run, writes one log per process to `build/dev/logs/`,
and if any process dies it names the log, stops the rest and exits non-zero. It
also generates the dev TLS certificates and the JetStream encryption key under
`build/dev/` before starting the containers (see "NATS TLS and credentials").

The containers (`deploy/dev/compose.yaml`) are Restate, NATS, OpenBao,
SeaweedFS, SearXNG, the notes MCP server, toolsd (with Frankfurter for rates),
agentgateway, gatewayctl and our OpenObserve. The launcher creates the
tenancy-tag secret every model call needs with `artctl tenancy-tag init` after
the containers start and before any supervised Go component starts. Before the
runtime starts it applies
`deploy/dev/issuers.yaml` (one dev app, no capabilities) with
`artctl issuers apply` (the runtime refuses to start without an issuer entry).
`mise run chat` (`artctl chat`) is the reference
app of the Go SDK (`sdk/go`): it makes every gateway call through
`sdk/go/client`, takes digests and action hashes from `sdk/go/core`, and a lint
rule keeps the runtime's own auth code and generated clients out of it. It
speaks the app protocol as the dev app, with every signed object from the dev
issuer (which signs with the SDK's `core.Signer`), fresh per call: it creates an app thread (`CreateThread`), sends each message with a
message token (`SendMessage`), follows the run with an app watch token
(`WatchRun`), answers approvals with an app-signed approval command
(`Approve`, `--yes` and `--yes-destructive` for scripts), cancels a run
(`/cancel`) and ends the thread (`/end`) with control commands
(`ApplyAppControl`), and lists models through `threads.v1` `ListModels`. The
dev app has no certificate pin, so these calls need no client certificate on
loopback. `TestChatCancelAndEndThroughDevNATS` drives `/cancel` and `/end`
through the real dev NATS permissions.

Exports: every message carries an output grant the dev issuer mints (`POST
/grant`: a presigned POST into the dev SeaweedFS bucket `app-artifacts` under
`dev/<thread>/<grant>/`, plus a fresh age identity that only the chat process
keeps). The grant is the only way an app thread's exports leave the runtime:
the run age-encrypts each export to the grant's recipient and posts it to that
storage, and its events report the object key, size and sha256. `/get <name>`
asks the dev issuer, standing in for the app's backend, for a presigned GET of
that key (`POST /export`), downloads it, decrypts it with the grant's identity,
checks it against the reported size and sha256, and saves it (`/get!`
overwrites; quote names with spaces). Bare `/get` lists the last run's exports
with their names, sizes and sha256 prefixes; `/get <run>` lists any earlier run
the chat remembers from this session. `/get <name>` still downloads, including
`/get <run>/<name>` for a particular run. The runtime's legacy `GetArtifact`
serves legacy threads only and refuses an app thread with a pointer to the
output grant.

**Build your own app.** Start from the Go SDK: `sdk/go/client` for the gateway
calls, `sdk/go/core` for signing (`core.NewSigner`, then the client's
`*WithSigner` methods) and `sdk/go/callbacks` for the runtime's calls back to
the app. `internal/cli/chat/app.go` is a working example of every chat call; an
app whose key lives in a separate signer computes the message token's digests
with `client.SendMessageRequest.Digests` and sends with `SendMessageWithToken`,
as artctl does with the dev issuer.

The runtime's sandbox-image settings:

| Variable | Default | Meaning |
|---|---|---|
| `SANDBOX_IMAGE` | `base` | The deployment's default sandbox image. |
| `SANDBOX_IMAGES` | the value of `SANDBOX_IMAGE` | Comma-separated allowlist of sandbox images. It must contain `SANDBOX_IMAGE`; a skill's `x-runtime.sandbox.image` is enforced against it. The dev stack sets `base,docs` and builds both images. |
| `SANDBOX_TOOLS_DIR` | unset (off) | Directory holding `<image>/tools.md` for each allowed image (at most 4 KiB each; a missing file is a warning). The model sees the default image's description in the system prompt and another image's when a skill switches to it. The dev stack sets `$PWD/images`. |

The gateway's input-file settings (`input_files` on `SendMessage`: presigned
GET URLs the gateway fetches at intake and seals into temporary storage):

| Variable | Default | Meaning |
|---|---|---|
| `INPUT_URL_HOSTS` | empty | Comma-separated hosts an input URL may name. Empty refuses every input URL. Compared exactly, case-insensitive, trailing dot ignored. |
| `INPUT_ALLOW_PRIVATE` | `false` | `true` also allows loopback addresses and plain `http` (development). Private (RFC 1918, ULA) addresses of an allowlisted host are allowed either way; link-local never is. |
| `INPUT_MAX_FILES` | `20` | Input files per request. |
| `INPUT_MAX_BYTES` | `104857600` (100 MiB) | Per file, counted on the bytes read, not the `Content-Length`. |
| `INPUT_MAX_TOTAL_BYTES` | `524288000` (500 MiB) | All input files of one request together. |
| `INPUT_FETCH_TIMEOUT` | `2m` | Per file download. |

The dev stack sets `INPUT_URL_HOSTS=127.0.0.1` and `INPUT_ALLOW_PRIVATE=true`,
and `artctl chat --input-urls` sends `/attach` files as links: the dev issuer
stores each one (`POST /input`) and returns a 15-minute presigned GET URL.
`/attach-url <url> [name]` sends a link you already have. The CLI never prints
a link.

Ctrl+C stops the Go processes and leaves the containers running;
`mise run dev-down` stops those too. To discard all dev data and start clean
(required after an addressing change such as tenant separation), run
`mise run dev:reset` or `RESET=1 mise run dev`: it stops the dev stack, deletes
the dev data in all three NATS accounts (the `ws-*` object stores and the
`RUN_EVENTS` stream in CORE, every KV and held-state store in KEYS — including
`controls` — and the `skills-*` stores in SKILLS), clears Restate's state by
removing its container and volumes, and removes our OpenObserve's data and
generated credentials. It refuses unless `RUNTIME_ENV` is empty or `dev`.

The stack uses offset ports so it runs next to other local projects
(`scripts/ports.sh`; override each with its variable):

| Port | What | Variable |
|---|---|---|
| 14222 | NATS | `AR_NATS_PORT` |
| 18080, 19070 | Restate ingress, admin | `AR_RESTATE_INGRESS_PORT`, `AR_RESTATE_ADMIN_PORT` |
| 18210 | OpenBao | `AR_OPENBAO_PORT` |
| 18333, 18334 | SeaweedFS S3, filer | `AR_SEAWEEDFS_S3_PORT`, `AR_SEAWEEDFS_FILER_PORT` |
| 18888 | SearXNG | `AR_SEARXNG_PORT` |
| 13000 | agentgateway | `AR_AGENTGATEWAY_PORT` |
| 13002 | toolsd | `AR_TOOLSD_PORT` |
| 9082 | gatewayctl health | `AR_GATEWAYCTL_PORT` |
| 15180 | our OpenObserve | `AR_OPENOBSERVE_PORT` |
| 14318 | OpenTelemetry Collector (only with `OBSERVE_FORWARD_KIN=1`) | `AR_OTEL_COLLECTOR_PORT` |
| 18095 | dev issuer | `AR_DEV_ISSUER_PORT` |
| 9080 | runtime | `AR_RUNTIME_PORT` |
| 8088 | apigw | `AR_APIGW_PORT` |
| 19071 | restate-query-proxy (loopback only; the exporter polls it, it alone reaches the Restate admin API) | `AR_RESTATE_QUERY_PROXY_PORT` |
| 19072 | restate-ingress guard (loopback only; the default-deny edge in front of the Restate ingress — the bridge's only way in) | `AR_RESTATE_INGRESS_GUARD_PORT` |

`mise run dev` refuses to start when a port is in Kin's reserved list or held
by another process.

```bash
mise run smoke    # end-to-end: upload a CSV, ask a question only code can answer
```

The smoke test still drives the legacy run-token path (v1 `SendMessage`).

### MCP tools

The dev stack includes a sample MCP server (`deploy/dev/mcp/notes`, tools
`notes.list`, `notes.get`, `notes.create`, `notes.delete`, state in memory) and
[agentgateway](https://agentgateway.dev) on `127.0.0.1:13000`. The runtime
discovers the gateway's tools at startup (`MCP_GATEWAY_URL`; the dev stack
sets `http://127.0.0.1:13000/mcp`, and without it the runtime offers no MCP
tools) and exposes them to the agent. toolsd is the second target, `tools`. The gateway
multiplexes its targets as `<target>_<tool>` (`tools_fx_convert`,
`notes_notes.create`), and the runtime prefixes that with `mcp_`, replacing
anything outside `[A-Za-z0-9_-]` with `_`: the model sees
`mcp_tools_fx_convert` and `mcp_notes_notes_create`. A tool its server does not
declare read-only is treated as a write and asks for approval (a destructive one also
asks the person to type a confirmation phrase).

The gateway's config is rendered, never edited in place: `cmd/gatewayctl` (a
compose sidecar) watches the NATS KV bucket `controls` and writes
`deploy/dev/agentgateway/config.yaml` from
`deploy/dev/agentgateway/config.tmpl.yaml`. The rendered file is not checked
in (it is in `.gitignore`); on a fresh checkout `scripts/dev.sh` writes the
empty-deny-list baseline with `gatewayctl -baseline` before the containers
start. gatewayctl replaces the file atomically, and the whole directory is mounted into both containers, so the running
gateway notices the rename and reloads. To expose another system, add it as a
target in the template:

```yaml
mcp:
  targets:
    - name: crm
      mcp:
        host: http://crm-mcp:3000/mcp
```

Then restart gatewayctl so it renders the new template, and restart the runtime
(`mise run dev`) so discovery runs again:

```bash
docker compose -f deploy/dev/compose.yaml restart gatewayctl
```

The gateway adds the target prefix itself, so two targets with the same tool
name stay distinct; within one target the server owns its tool names.

**Stopping an MCP tool at the gateway.** A tool stopped through the kill switch
is rendered into an `mcpAuthorization` rule, so agentgateway refuses it even
when the runtime is bypassed, within the design's ten-second budget. controls
stores the runtime name (`mcp_tools_fx_convert`); the gateway authorizes the
server's own name (`fx_convert`), so `gatewayctl` strips the runtime's `mcp_`
and the target prefix. That mapping is lossy for a server name containing
characters the runtime had to replace (the notes server's `notes.create` is
`mcp_notes_notes_create` at the runtime): such a tool stays enforced by the
runtime (which also refuses to issue tool tokens for them), but cannot be named in the gateway's deny list.
`curl -i 127.0.0.1:9082/healthz` answers 503 while `gatewayctl`'s watch is
disconnected; it keeps the last rendered config in place meanwhile.

### NATS TLS and credentials

The dev stack does not run a plaintext or unauthenticated NATS.
`scripts/dev-certs.sh` writes a self-signed CA and a server certificate for
`nats`, `localhost` and `127.0.0.1` into `build/dev/certs/` (git-ignored);
`scripts/dev.sh` generates the JetStream encryption key once into
`build/dev/secrets/js.key` (mode 0600) and starts NATS with the per-identity
users and subject permissions in `deploy/dev/nats/nats.conf`.

NATS runs three isolated accounts, with no exports or imports between them:
`CORE` (work data), `KEYS` (key, replay and decision state, on separate
`-keys` identities) and `SKILLS` (the shared skill store). Permissions are
per identity and per subject; `docs/runbooks/nats-permissions.md` is the
production permission source. The runtime may read and watch the controls and
issuers buckets but never write them; it writes its own app cancel records
(from `AppControl/Cancel`) to the separate `app_cancels` bucket. It creates
the controls and issuers streams only when they are missing and may not
update, purge or delete them, or delete a message from them. Only `apigw`
puts or deletes kill switches and app stop records, and only `artctl` writes
the issuer registry; `gatewayctl` only reads controls and app_cancels; a
`node-<id>` identity reaches only its own `sandbox.node.<id>.>` commands and
outputs, `sandbox.results.<id>.>`, the session work queue and its own
`sandbox_nodes` heartbeat key. Nodes never write the workspace directly: they
stage sealed chunks in `stage-<tenant>`, and the runtime verifies each set
(size and digest) and finalizes it into a runtime-written `ws-<tenant>` object.
Every sealed object write — the runtime's and the gateway's — goes through the
verified writer `natsx.VerifiedPut`, which checks the stored chunks and resolves
an ambiguous meta commit through the stream leader.

Every NATS client goes through `natsx.Connect`. It takes `--nats-ca`,
`--nats-user` and `--nats-password`, or `NATS_CREDS` for a credentials file
(the service-style binaries read `NATS_CA`, `NATS_USER`, `NATS_PASSWORD` and
`NATS_CREDS` from the environment instead of flags, so credentials never appear
in a process listing). Processes with a KEYS connection (runtime, apigw,
artctl, gatewayctl and `sandboxd-lab provision`) take a second set: `KEYS_NATS_USER` and
`KEYS_NATS_PASSWORD` in development, `KEYS_NATS_CREDS` in production. `NATS_CA`
turns on TLS and verifies the server against that CA. Each client also gets a
per-identity inbox prefix `_INBOX.<identity>.`; the server permissions let it
subscribe only to its own inbox tree, never the shared `_INBOX.>`.

The shared skill store (`skills-<tenant key>` object stores) lives in its own
account, `SKILLS`, with no exports or imports. The runtime reaches it through
its third connection, `runtime-skills` (`SKILL_STORE_NATS_USER` and
`SKILL_STORE_NATS_PASSWORD` in dev, `SKILL_STORE_NATS_CREDS` in production, on
the same `NATS_URL` and `NATS_CA`). Development also has the test-only
`skills-test-admin` and reset-only `skills-reset` identities in `SKILLS`; every
other identity is in CORE or KEYS, where those streams do not exist, so no
sandbox node can see, write, read or purge a skill store. With
`RUNTIME_ENV=production` the runtime refuses to start without it; in development
it runs without the store and says so once.

The runtime creates the durable `sandboxd` consumer on `SANDBOX_SESSIONS` at
startup. A sandbox node looks it up rather than creating it, and cannot create,
update, delete or purge streams, delete consumers, read run events or audit,
touch controls, or use another client's inbox.

Production uses no passwords and no shared `nats.conf`: issue one NATS JWT
credentials file per identity (`nsc generate creds`, or the equivalent in your
account server) with the same subject boundaries, mount it into the process and
set `NATS_CREDS` (and `KEYS_NATS_CREDS` for a process with a KEYS connection,
such as the runtime's `runtime-keys`). The skill store needs one more account
and user, kept separate from the account of every other identity, with finite
JetStream limits (file storage only):

```bash
nsc add account SKILLS
nsc edit account SKILLS --js-disk-storage 2G --js-mem-storage 0 --js-streams -1 --js-consumer -1
nsc add user --account SKILLS runtime-skills \
  --allow-pub '$JS.API.INFO,$JS.API.STREAM.NAMES,$JS.API.STREAM.CREATE.*,$JS.API.STREAM.UPDATE.*,$JS.API.STREAM.INFO.*,$JS.API.STREAM.PURGE.*,$JS.API.DIRECT.GET.*.>,$JS.API.CONSUMER.CREATE.*.>,$JS.API.CONSUMER.DELETE.*.*,$JS.FC.>,$O.*.C.*,$O.*.M.*' \
  --allow-sub '_INBOX.runtime-skills.>'
nsc push -a SKILLS   # or add the account JWT to the resolver preload
nsc generate creds --account SKILLS --name runtime-skills > runtime-skills.creds
```

The operation inventory for every identity is the production permission source
in `docs/runbooks/nats-permissions.md`; there is no in-repository JWT generator.
It also records the bounded node response permission, the production sandboxd
inbox prefix, and the residual tenant-name wildcard gaps that exact per-tenant
or per-session credentials must close.

Mount that file into the runtime and set `SKILL_STORE_NATS_CREDS`; add no
exports or imports between `SKILLS` and the other account. With
`RUNTIME_ENV=production` the runtime takes credentials only for this
connection and refuses to start if it can see the core `RUN_EVENTS` stream.
Run this sequence once against a throwaway operator before a release that
first needs it; the flags above have not been exercised against a real
account server. Point `NATS_CA` at the cluster's CA. Give NATS its JetStream
key from your secret manager; give the Restate server its request-identity
private key with `RESTATE_REQUEST_IDENTITY_PRIVATE_KEY_PEM_FILE`, and give
`cmd/runtime` the matching `publickeyv1_...` value in
`RESTATE_IDENTITY_PUBLIC_KEY`.

### Temporary storage encryption

The tenant workspace object store (`ws-<tenant>`) holds uploads, thread
archives, full tool outputs and exports: temporary, but not public. It is
envelope-encrypted per thread. OpenBao's transit engine holds one KEK per
tenant, named `agent-runtime-<tenant>` (the keyring adapter prefixes it with
`kek-` on the server, so the transit path is
`transit/keys/kek-agent-runtime-*`). The runtime mints a DEK per thread, wraps
it under that KEK, records the wrapped form in every object's metadata, and
seals the content with `internal/seal` bound to tenant/thread/name. A moved
object fails to decrypt. Deleting the tenant's transit key shreds every DEK
wrapped under it.

`cmd/runtime` and `cmd/apigw` read `OPENBAO_ADDR` and `OPENBAO_TOKEN` (both
required) and optionally `OPENBAO_TRANSIT_MOUNT` (default `transit`). A sandbox
node never gets either: the runtime delivers the plaintext DEK for the threads
the node was assigned in the `CreateMsg` and in the workspace commands, the
node keeps it in memory for the session and destroys it when the sandbox is
destroyed.

`WORKSPACE_TTL` (default `24h`) is the bucket's retention. It must be at least
`SANDBOX_MAX_LIFETIME` or the runtime refuses to start, because an archive that
expires before the sandbox it came from would silently empty a resumed thread's
workspace. The dev stack runs OpenBao in dev mode with a fixed local root token
(`dev-root-token`, never a credential to reuse) and mounts transit before the
runtime starts. Production issues the runtime the scoped policy in
`deploy/openbao/runtime-policy.hcl`, which can mint, unwrap and rotate keys but
not delete them — shredding stays an operator action.

### Sandbox images

Images are variants under `images/<variant>/`. `base` holds Python, pandas,
DuckDB, pandoc, LibreOffice and Chromium; `docs` adds LibreOffice 25.2,
Office-metric fonts (Carlito, Caladea), `office2pdf` (lossless PDF export),
`img2pdf`, HEIC support and OCR (`ocrmypdf`, tesseract: eng, nld, fra, deu),
plus what the vendored document skills (`skills/vendor/anthropic`) use: Node 18
with docx-js, pptxgenjs, pdf-lib and sharp, python-pptx, pdfplumber,
reportlab, markitdown, qpdf, ImageMagick, and a prebuilt React/Tailwind/shadcn
project for web artifacts. Every version is pinned (`images/docs/requirements.txt`,
`images/docs/node/package-lock.json`, `images/docs/web-artifact-template/pnpm-lock.yaml`).
A skill picks one with `metadata: x-runtime.sandbox.image: docs`.

```bash
mise run image-docker -- docs        # agent-sandbox-docs:dev (docker backend)
IMAGE_TAG=try mise run image-docker -- docs   # agent-sandbox-docs:try, leaves :dev alone
mise run image -- docs               # build/images/docs-<arch>.ext4 + .json manifest (Lima VM)
```

Extra fonts (corporate fonts, Aptos, Calibri, Sakkal Majalla) go in
`images/docs/fonts/` before building; they are git-ignored.

> **Font licences:** only add fonts you are licensed to use **on a server, in
> this image**. Microsoft fonts from Windows or Office are licensed for use on
> a user's device, which generally does not cover a conversion server. See
> [`images/docs/fonts/README.md`](images/docs/fonts/README.md). An image built
> with local fonts must not be pushed to a shared registry unless the licence
> allows it.

### Manual

Each piece on its own, for when you are changing one of them:

```bash
mise run dev-up                                         # certs + JS key, then the containers

# dev-up is infra-only and waits only for OpenObserve. Wait for openbao-init
# to create the mounts before creating the tenancy-tag secret (30s maximum).
for _ in {1..60}; do
  mounts="$(curl -fsS -H 'X-Vault-Token: dev-root-token' \
    http://127.0.0.1:18210/v1/sys/mounts 2>/dev/null || true)"
  if jq -e 'has("transit/") and has("runtime/") and has("model-keys/")' \
    >/dev/null 2>&1 <<<"$mounts"; then
    break
  fi
  sleep 0.5
done
jq -e 'has("transit/") and has("runtime/") and has("model-keys/")' \
  >/dev/null 2>&1 <<<"$mounts" || { echo 'openbao-init did not finish' >&2; exit 1; }

mise run image-docker                                   # sandbox image for the docker backend
mise run image-docker -- docs                           # the docs image (Office, fonts, OCR)

# 1. the dev app's issuer entry (the runtime refuses to start without one; artctl
#    creates the issuers bucket when it is missing), and the tenancy-tag secret
#    every model call needs
ISSUERS_FILE=deploy/dev/issuers.yaml NATS_URL=nats://127.0.0.1:14222 NATS_CA=build/dev/certs/ca.pem \
  KEYS_NATS_USER=artctl-keys KEYS_NATS_PASSWORD=dev-artctl-keys-password \
  mise exec -- go run ./cmd/artctl issuers apply
OPENBAO_ADDR=http://127.0.0.1:18210 OPENBAO_TOKEN=dev-root-token \
  mise exec -- go run ./cmd/artctl tenancy-tag init

# runtime (an OpenAI-compatible endpoint such as LiteLLM; URL without /v1).
# The KEYS_* variables are its second, KEYS-account connection; the CALLER_*
# ones sign and trust the internal callers (docs/runbooks/caller-keys.md)
NATS_URL=nats://127.0.0.1:14222 NATS_CA=build/dev/certs/ca.pem \
  NATS_USER=runtime NATS_PASSWORD=dev-runtime-password \
  KEYS_NATS_USER=runtime-keys KEYS_NATS_PASSWORD=dev-runtime-keys-password \
  CALLER_SIGNING_KEY_FILE=build/dev/certs/caller-runtime.pem CALLER_SIGNING_KID=dev-runtime-1 \
  CALLER_REGISTRY_FILE=build/dev/certs/caller-registry.json \
  OPENBAO_ADDR=http://127.0.0.1:18210 OPENBAO_TOKEN=dev-root-token \
  RESTATE_IDENTITY_PUBLIC_KEY="$(cat build/dev/certs/restate-identity.pub)" \
  LITELLM_URL=https://litellm.example LITELLM_API_KEY=... \
  RESTATE_INGRESS=http://127.0.0.1:18080 \
  MODEL=deepseek-ai/DeepSeek-V4.1-Flash MODEL_CLASSES=deepseek-ai/DeepSeek-V4.1-Flash=public \
  SKILL_SOURCE=dir SKILLS_DIR=skills/examples,skills/vendor/anthropic \
  SKILL_URL_HOSTS=file \
  mise exec -- go run ./cmd/runtime
mise run restate:register                               # register it with Restate (after each restart or runtime change; docs/runbooks/restate.md)

# 2. the ingress guard, bridge, sandbox node, dev issuer, API gateway
#    (the bridge reaches Restate only through the guard; docs/runbooks/restate.md)
RESTATE_INGRESS_GUARD_UPSTREAM=http://127.0.0.1:18080 \
  mise exec -- go run ./cmd/agent-runtime serve restate-ingress-guard   # on 127.0.0.1:19072
CALLER_SIGNING_KEY_FILE=build/dev/certs/caller-bridge.pem CALLER_SIGNING_KID=dev-bridge-1 \
  mise exec -- go run ./cmd/bridge --nats-url nats://127.0.0.1:14222 \
  --nats-ca build/dev/certs/ca.pem --nats-user bridge --nats-password dev-bridge-password \
  --restate-ingress http://127.0.0.1:19072

mise exec -- go run ./cmd/sandboxd --node-id dev-1 --nats-url nats://127.0.0.1:14222 \
  --nats-ca build/dev/certs/ca.pem --nats-user node-dev-1 --nats-password dev-node-password \
  --backend docker --allow-dev-backends

mise exec -- go run ./cmd/devissuer --skills-from skills/examples,skills/vendor/anthropic  # the dev app, on 127.0.0.1:18095
NATS_URL=nats://127.0.0.1:14222 NATS_CA=build/dev/certs/ca.pem \
  NATS_USER=apigw NATS_PASSWORD=dev-apigw-password \
  KEYS_NATS_USER=gateway-keys KEYS_NATS_PASSWORD=dev-gateway-keys-password \
  CALLER_SIGNING_KEY_FILE=build/dev/certs/caller-apigw.pem CALLER_SIGNING_KID=dev-apigw-1 \
  RESTATE_INGRESS=http://127.0.0.1:18080 DEV_AUTH=true \
  ISSUERS_FILE=deploy/dev/issuers.yaml DEPLOYMENT_ID=agent-runtime:dev \
  TOOL_SIGNING_KEY_FILE=build/dev/certs/tool-signing.pem \
  APP_JWKS_URL=http://127.0.0.1:18095/.well-known/jwks.json \
  APP_ISSUER=http://127.0.0.1:18095 \
  OPENBAO_ADDR=http://127.0.0.1:18210 OPENBAO_TOKEN=dev-root-token \
  MODELS=deepseek-ai/DeepSeek-V4.1-Flash MODEL_CLASSES=deepseek-ai/DeepSeek-V4.1-Flash=public \
  mise exec -- go run ./cmd/apigw

# 3. end-to-end check: upload a CSV, ask a question only code can answer
mise run smoke
```

This manual set leaves out MCP tools (no `MCP_GATEWAY_URL`), web search and
output grants; `scripts/dev.sh` is the full reference.

### Observability

`mise run dev` starts agent-runtime's own OpenObserve on
<http://127.0.0.1:15180> (`AR_OPENOBSERVE_PORT`) and exports traces, metrics
and logs to it. Its dev-only credentials are generated once into
`deploy/dev/openobserve/.credentials` (mode 0600, git-ignored, never printed).

```bash
mise run observe:dashboards:check   # offline: the dashboards name only real metrics and labels (in mise run check)
mise run observe:dashboards:load    # import them into our OpenObserve (never Kin's)
mise run observe:verify             # one message's trace and logs arrived, with no forbidden key or canary value
```

Forwarding a copy to Kin's OpenObserve (15080) is opt-in and dev-only:
`OBSERVE_FORWARD_KIN=1 mise run dev` routes every exporter through an
OpenTelemetry Collector on 127.0.0.1:14318 that sends to both. See
`docs/runbooks/observability.md` (dev, finding a run) and
`docs/operations/observability.md` (a deployment).

### Firecracker on macOS

```bash
mise run fc-vm                    # Lima VM (vz, nested virtualization), Firecracker + jailer
mise run kernel && limactl shell agent-runtime-fc sudo images/build.sh aarch64
# then run sandboxd inside the VM with --backend firecracker (flags: --fc-*, see `sandboxd -h`),
# pointing --nats-url at the host: nats://host.lima.internal:14222
```

In development `cmd/devissuer` plays the app. It publishes its keys at
`/.well-known/jwks.json` and signs the app's objects: thread settings (`POST
/settings`), message tokens (`POST /message`, whose answer also carries the
token's `jti`, the run's `mjti`), watch tokens (`POST /watch`), approval
commands (`POST /approval`) and the `cancel_run` and `end_thread` control
commands (`POST /control`), all with the Go SDK's `core.Signer`. As the app's
backend it also mints output grants (`POST /grant`), stores `/attach` uploads
(`POST /input`) and presigns a download of a delivered export (`POST
/export`). It still mints a legacy run token per `POST /token` for the legacy
API; `artctl chat` no longer uses it. `DEV_AUTH=true` only lets apigw accept that issuer's
plaintext-http JWKS URL; it never turns authentication off. Never enable it
outside local development, and never let the dev issuer listen beyond
127.0.0.1.

### Lab (PN55)

The single-node KVM lab (pn55) runs the unchanged Firecracker backend
in-cluster, with synthetic content only: the product manifests under
`deploy/k8s/sandboxd/`, the scripts `scripts/lab-build-push.sh`, `lab-deploy.sh`,
`lab-baseline.sh` and `lab-finalize-measure.sh`, and the `cmd/sandboxd-lab`
driver. Evidence — conformance, cold start, the promise and F1 measurements,
and the staged-finalize timings — lands under `build/lab/results/`. The
prerequisites, the build and deploy limits, the credential rules and the
recorded results are in `docs/runbooks/sandboxd-lab.md`; do not retarget the
scripts at another namespace, or run the baseline on a node with tenant data.

## API docs

apigw serves an API reference at **`/docs`** (the dev stack:
<http://127.0.0.1:8088/docs>): Scalar, embedded in the binary, over an OpenAPI
3.1 document generated from the `laenenai.agentruntime.v1` and
`laenenai.agentruntime.threads.v1` protos, with the integration guide
(`docs/api/guide.md`) as its introduction. Operations are grouped as **App
protocol**, **Deployment** and **Legacy (removed in R3)**. The raw document is
at `/openapi.yaml` and `/openapi.json`. These routes need no token and load
nothing from the internet; every RPC still needs its credentials.
`DOCS_ENABLED=false` removes them. `mise run generate` rebuilds the document,
`mise run docs-vendor` re-downloads the pinned Scalar bundle
(`internal/apigw/docs/README.md`).

Apps call `laenenai.agentruntime.threads.v1.ThreadService`: `CreateThread`,
`UpdateThreadSettings`, `SendMessage`, `ListModels`, `ShredThread` and
`ShredRun`. Each call carries the app's pinned client certificate and an
app-signed object: the thread settings document, the message token (the
bearer on `SendMessage`) or a control command for the shreds (which answer
`unimplemented` until R5). `ListModels` needs the certificate only. Runs are
followed with `WatchRun` and an app-signed watch token, and controlled with
`ApplyAppControl`. The guide has the details.

In the dev stack the dev app has no certificate pin, so a loopback caller may
list the models with no token:

```bash
curl -s -XPOST http://127.0.0.1:8088/laenenai.agentruntime.threads.v1.ThreadService/ListModels \
  -H 'Content-Type: application/json' -d '{}'
```

**Legacy (dev only, removed in R3 Task 12).** The v1 calls still take a run
token from the dev issuer. A token is accepted once and lives 15 minutes, so
mint one per call:

```bash
TOKEN=$(curl -s -XPOST http://127.0.0.1:18095/token -H 'Content-Type: application/json' \
  -d '{"user":"u1","tenant":"t1","space":"sp1","thread":"th1"}' | jq -r .token)
curl -s -XPOST http://127.0.0.1:8088/laenenai.agentruntime.v1.ThreadService/ListModels \
  -H 'Content-Type: application/json' -H "Authorization: Bearer $TOKEN" -d '{}'
```

`POST /token` also takes `roles` (for example `["approver"]`) and `skills`.

## Roadmap

- **SDKs** under `sdk/`: the Go, Rust and Python SDKs are built (see "Build
  your own app"); TypeScript follows. Generated code is committed from the
  contract protos in `docs/contracts/app-runtime-v1/`: `sdk/go/gen` and
  `sdk/python/src/agent_runtime_sdk/gen` include Connect code;
  `sdk/rust/src/gen` (`mise run sdk:rust:generate`) holds generated Protobuf
  types only, while the Rust Connect client/server code is handwritten
  separately. The app-side `artctl chat` command uses only the Go SDK: the
  depguard rule `artctl-sdk-only` keeps the runtime's own auth code and
  generated clients out of it; operator commands use NATS and internal
  packages. Plan: `docs/superpowers/plans/2026-12-18-sdk-go-rust.md`.
- **Binary consolidation**: partly done (see "Pieces"); the rest is planned in
  `docs/superpowers/plans/2026-12-18-binaries.md` — runtime, apigw, bridge and
  toolsd behind `agent-runtime serve`, and `artctl` absorbing `gatewayctl` and
  `skillbundle` while preserving the existing operator subcommand names.
- **Operator console**: a small web UI on a separate operator listener, served
  by `apigw` behind operator login — an embedded React SPA calling a small
  Connect operator API, built on the Go SDK, after R3 (planned; the roadmap's
  "OC" section has the detail).
- **API v1**: the unsigned draft "Architecture and API v1" (the next public
  API surface). Implemented so far: decision O-5 (`artctl control
  stop|resume|list` over the operator API `ops.v1`, with pinned operator
  certificates; security fix S-2) and decision O-6, gateway TLS (`docs/runbooks/apigw-tls.md`). The
  draft is not signed, so nothing in it is a promise.
- **SkillDelivery** (R2): apps deliver skills to the runtime through the
  `skills` capability; the dev issuer will serve it from `SKILLS_DIR` for the
  home path.
- **toolgw**: our own MCP tool gateway replacing agentgateway — decided
  (ADR 0002); planned in `docs/superpowers/plans/2026-12-18-toolgw.md`, design
  in `docs/specs/2026-12-18-toolgw-design.md`.
- **apphost**: a planned separate service for apps without a backend of their
  own. Its ADR (0010) is still to come.

The phase order is in `docs/superpowers/plans/2026-12-16-kin-runtime-roadmap.md`.

## Licence

MIT; see [`LICENSE`](LICENSE).
