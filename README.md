# agent-runtime

A durable, multi-tenant agent runtime: one agent, a library of
[agentskills.io](https://agentskills.io) skills, tools over MCP, and
LLM-generated code running in network-isolated sandboxes.

| Where | What |
|---|---|
| `docs/specs/2026-12-15-agent-runtime-design.md` | The design (start here) |
| `docs/architecture/map.html` | **Interactive architecture map**: open it in a browser (`open docs/architecture/map.html`). Click components, follow a run step by step, see trust boundaries, thread/sandbox lifecycle and build status |
| `docs/architecture/authz.html` | **Interactive authorization flow**: what Kin signs, the tokens the runtime mints per call, how tools get the person's own access ("Connect your account"), attack scenarios, token anatomy |
| `docs/contracts/kin-skills-v1/` | **The contract with Kin**, our first caller: threads and tokens, skill delivery, approvals, controls, memory and conversation, files, jobs, tool credentials, signed context |
| `docs/architecture/overview.md` | Diagrams, monorepo layout, how the build is coordinated |
| `docs/superpowers/plans/` | Implementation plans |
| `docs/spikes/` | Spike findings (e.g. agentgateway authorization) |
| `AGENTS.md` | Rules for coding agents working in this repo |
| `CONVENTIONS.md` | laenen-ai Go conventions (binding) |

**Architecture in one paragraph.** Kin, the first app the runtime serves, decides who may do what and signs what it sends: thread settings, a message token per message, approvals and controls. Each message becomes a durable run (Restate) in a thread. The run fetches its context, skills and memory from Kin with short call tokens, talks to models through LiteLLM and to tools through agentgateway, where a credential broker adds the person's own credential. LLM-written code runs in Firecracker microVMs with no network. Everything a run holds is sealed under keys that can be destroyed. The interactive map marks what is built and what is agreed in the Kin contract but not built yet.

**Status:** the dev stack runs end to end with a dev issuer standing in for Kin (run tokens, skills from directories, approvals, kill switch, encrypted files and exports, sandbox images). The Kin integration is agreed in the contract and not built yet; see the map's "What's built" tab and the design's build order.

## Pieces

| Binary | Role |
|---|---|
| `cmd/runtime` | Restate service endpoint: `Thread` (conversation), `Run` (the agent loop), `SandboxSession` |
| `cmd/apigw` | Connect API: `ThreadService/SendMessage`, `RunService/WatchRun` (streams AG-UI events) |
| `cmd/bridge` | Verifies sandbox results from NATS and completes Restate awakeables; relays sandbox output to the run's events |
| `cmd/sandboxd` | Per-node daemon: claims sandbox sessions from NATS and runs them in a backend |
| `cmd/envd` | The agent inside each sandbox: exec (bash, persistent python), files |
| `cmd/gatewayctl` | Renders the kill-switch deny list into agentgateway's config (dev compose sidecar) |

Sandbox backends: `firecracker` (production; jailed microVMs, no network device), `docker` (development; `--network none`, read-only rootfs, all capabilities dropped) and `local` (unit tests only; no isolation).

## Prerequisites

`mise` (installs every tool version from `mise.toml`: `mise install`), Docker Desktop, `jq`. For Firecracker on macOS: Lima on Apple Silicon M3 or newer.

## Checks

```bash
mise run test      # fast inner loop, no containers
mise run check     # the merge gate: fmt, lint, build, all tests with -race, govulncheck
```

## Run it locally

```bash
mise run dev      # Restate + NATS in docker, then runtime, bridge, sandboxd, apigw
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

Ctrl+C stops the Go processes and leaves Restate and NATS running;
`mise run dev-down` stops those too. To discard all dev data and start clean
(required after an addressing change such as tenant separation), run
`mise run dev:reset` or `RESET=1 mise run dev`: it stops the dev stack, removes
the `ws-*` object stores, the `controls` KV and the `RUN_EVENTS` stream, and
clears Restate's state. It refuses unless `RUNTIME_ENV` is empty or `dev`. The
stack uses offset ports (NATS 14222,
Restate ingress 18080, admin 19070, runtime 9080, apigw 8088, gatewayctl
health 9082) so it runs next to other local projects; override with
`AR_NATS_PORT`, `AR_RESTATE_INGRESS_PORT`, `AR_RESTATE_ADMIN_PORT`,
`AR_GATEWAYCTL_PORT`.

```bash
mise run smoke    # end-to-end: upload a CSV, ask a question only code can answer
```

### MCP tools

The dev stack includes a sample MCP server (`deploy/dev/mcp/notes`, tools
`notes.list`, `notes.get`, `notes.create`, `notes.delete`, state in memory) and
[agentgateway](https://agentgateway.dev) on `127.0.0.1:13000`. The runtime
discovers the gateway's tools at startup (`MCP_GATEWAY_URL`, default
`http://127.0.0.1:13000/mcp`) and exposes them to the agent. The gateway
multiplexes its targets as `<target>_<tool>` (`tools_fx_convert`,
`notes_notes.create`), and the runtime prefixes that with `mcp_`, replacing
anything outside `[A-Za-z0-9_-]` with `_`: the model sees
`mcp_tools_fx_convert` and `mcp_notes_notes_create`. A tool its server does not
declare read-only is treated as a write and will ask for approval once the
approval flow lands.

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
characters the runtime had to replace (the notes server's `notes.list` is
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
users and subject permissions in `deploy/dev/nats/nats.conf`. The runtime may
read and watch the controls bucket but not write it; only `apigw` puts or
deletes kill switches; `gatewayctl` only reads controls; a `node-<id>` identity
reaches only its own `sandbox.node.<id>.>`, `sandbox.results.<id>.>`, the
session work queue and its own `sandbox_nodes` heartbeat key.

Every NATS client goes through `natsx.Connect`. It takes `--nats-ca`,
`--nats-user` and `--nats-password`, or `NATS_CREDS` for a credentials file
(the service-style binaries read `NATS_CA`, `NATS_USER`, `NATS_PASSWORD` and
`NATS_CREDS` from the environment instead of flags, so credentials never appear
in a process listing). `NATS_CA` turns on TLS and verifies the server against
that CA. Each client also gets a per-identity inbox prefix
`_INBOX.<identity>.`; the server permissions let it subscribe only to its own
inbox tree, never the shared `_INBOX.>`.

The runtime creates the durable `sandboxd` consumer on `SANDBOX_SESSIONS` at
startup. A sandbox node looks it up rather than creating it, and cannot create,
update, delete or purge streams, delete consumers, read run events or audit,
touch controls, or use another client's inbox.

Production uses no passwords and no shared `nats.conf`: issue one NATS JWT
credentials file per identity (`nsc generate creds`, or the equivalent in your
account server) with the same subject boundaries, mount it into the process and
set `NATS_CREDS`. Point `NATS_CA` at the cluster's CA. Give NATS its JetStream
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
mise run dev-up                                         # certs + JS key, then Restate + NATS
mise run image-docker                                   # sandbox image for the docker backend
mise run image-docker -- docs                           # the docs image (Office, fonts, OCR)

# 1. runtime (an OpenAI-compatible endpoint such as LiteLLM; URL without /v1)
NATS_URL=nats://127.0.0.1:14222 NATS_CA=build/dev/certs/ca.pem \
  NATS_USER=runtime NATS_PASSWORD=dev-runtime-password \
  OPENBAO_ADDR=http://127.0.0.1:18210 OPENBAO_TOKEN=dev-root-token \
  RESTATE_IDENTITY_PUBLIC_KEY="$(cat build/dev/certs/restate-identity.pub)" \
  LITELLM_URL=https://litellm.example LITELLM_API_KEY=... \
  MODEL=deepseek-ai/DeepSeek-V4.1-Flash SKILL_SOURCE=dir SKILLS_DIR=skills/examples,skills/vendor/anthropic \
  SKILL_URL_HOSTS=file \
  mise exec -- go run ./cmd/runtime
deploy/dev/register.sh                                  # register it with Restate (once per restart)

# 2. bridge, sandbox node, dev issuer, API gateway
mise exec -- go run ./cmd/bridge --nats-url nats://127.0.0.1:14222 \
  --nats-ca build/dev/certs/ca.pem --nats-user bridge --nats-password dev-bridge-password \
  --restate-ingress http://127.0.0.1:18080

mise exec -- go run ./cmd/sandboxd --node-id dev-1 --nats-url nats://127.0.0.1:14222 \
  --nats-ca build/dev/certs/ca.pem --nats-user node-dev-1 --nats-password dev-node-password \
  --backend docker --allow-dev-backends

mise exec -- go run ./cmd/devissuer --skills-from skills/examples,skills/vendor/anthropic  # run tokens for the CLI, on 127.0.0.1:18095
NATS_URL=nats://127.0.0.1:14222 NATS_CA=build/dev/certs/ca.pem \
  NATS_USER=apigw NATS_PASSWORD=dev-apigw-password \
  RESTATE_INGRESS=http://127.0.0.1:18080 DEV_AUTH=true \
  APP_JWKS_URL=http://127.0.0.1:18095/.well-known/jwks.json \
  APP_ISSUER=http://127.0.0.1:18095 \
  OPENBAO_ADDR=http://127.0.0.1:18210 OPENBAO_TOKEN=dev-root-token \
  MODELS=deepseek-ai/DeepSeek-V4.1-Flash \
  mise exec -- go run ./cmd/apigw

# 3. end-to-end check: upload a CSV, ask a question only code can answer
mise run smoke
```

`mise run dev` starts agent-runtime's own OpenObserve on 127.0.0.1:15180 and
exports telemetry to it; `mise run observe:dashboards:load` imports the
dashboards and `mise run observe:verify` checks that one Kin-style message's
trace and logs arrived with no forbidden key or canary value. Forwarding a copy
to Kin's OpenObserve (15080) is opt-in: `OBSERVE_FORWARD_KIN=1 mise run dev`.
See `docs/operations/observability.md`.

### Firecracker on macOS

```bash
mise run fc-vm                    # Lima VM (vz, nested virtualization), Firecracker + jailer
mise run kernel && limactl shell agent-runtime-fc sudo images/build.sh aarch64
# then run sandboxd inside the VM with --backend firecracker (flags: --fc-*, see `sandboxd -h`),
# pointing --nats-url at the host: nats://host.lima.internal:14222
```

Every API call carries a run token the app issues. In development `cmd/devissuer`
plays the app: it publishes its Ed25519 key at `/.well-known/jwks.json` and mints
a token per `POST /token`. `DEV_AUTH=true` only lets apigw accept that issuer's
plaintext-http JWKS URL; it never turns authentication off. Never enable it
outside local development, and never let the dev issuer listen beyond
127.0.0.1.

## API docs

apigw serves an API reference at **`/docs`** (the dev stack:
<http://127.0.0.1:8088/docs>): Scalar, embedded in the binary, over an OpenAPI
3.1 document generated from `proto/laenenai/agentruntime/v1/runtime.proto`,
with the integration guide (`docs/api/guide.md`) as its introduction. The raw
document is at `/openapi.yaml` and `/openapi.json`. These routes need no run
token and load nothing from the internet; every RPC still needs one.
`DOCS_ENABLED=false` removes them. `mise run generate` rebuilds the document,
`mise run docs-vendor` re-downloads the pinned Scalar bundle
(`internal/apigw/docs/README.md`).

To try calls, mint a token from the dev issuer and paste it into the page's
Bearer field, or use curl. A token is accepted once and lives 15 minutes, so
mint one per call:

```bash
TOKEN=$(curl -s -XPOST http://127.0.0.1:18095/token -H 'Content-Type: application/json' \
  -d '{"user":"u1","tenant":"t1","space":"sp1","thread":"th1"}' | jq -r .token)
curl -s -XPOST http://127.0.0.1:8088/laenenai.agentruntime.v1.ThreadService/ListModels \
  -H 'Content-Type: application/json' -H "Authorization: Bearer $TOKEN" -d '{}'
```

`POST /token` also takes `roles` (for example `["approver"]`) and `skills`.
