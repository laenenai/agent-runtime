# Runtime lab runbook (agent-runtime-lab, R0)

The server side of the agent runtime on the pn55 lab cluster, in the
`agent-runtime-lab` namespace, next to the sandboxd lab
(`docs/runbooks/sandboxd-lab.md`). It shares the sandboxd lab's NATS and
in-cluster BuildKit builder, and its sandbox VMs are served by the existing
sandboxd DaemonSet on the `kin.sandbox=true` node.

## What runs

| Object | What it is |
|---|---|
| StatefulSet `restate` | Restate 1.8.1, one replica, a 10 GiB `local-path` PVC at `/restate-data`, the pinned upstream image republished through Zot. Signs requests to the runtime with the `restate-identity` key. |
| Deployment `runtime` | `cmd/runtime`, the Restate endpoint on 9080. Registered with Restate by the `register-restate` Job. Logs in to OpenBao as `ar-runtime` for the workspace envelope, the model keys and the tenancy tag. Opens encrypted inputs with the lab's one shared age identity, whose recipient it serves at `/.well-known/age-recipient`. |
| Deployment `apigw` | `cmd/apigw`, the public Connect gateway. Terminates TLS itself on 8088 for `agent-runtime.home.laenen.ai`; the `apigw` Service is a LoadBalancer passing 443 through, its address claimed from Cilium LB-IPAM by annotation. Logs in to OpenBao as `ar-apigw` for the workspace envelope and nothing else (`deploy/openbao/apigw-policy.hcl`). Stages and opens the app's encrypted inputs with the same shared age identity the runtime publishes. |
| Deployment `toolsd` | `cmd/toolsd`, the utility tools (Connect + MCP) on 13002. |
| Job `apply-issuers` | one-shot: `artctl issuers apply --confirm` writes the `lab-app` issuer entry into the issuers KV bucket, with the deploy-generated client-certificate pin substituted into the committed `issuers` ConfigMap. |
| Job `apply-tools` | one-shot: `artctl tools apply --confirm` writes the `toolsd` provider record into the tool_providers bucket. |
| Job `register-restate` | one-shot: the cluster-side form of `deploy/dev/register.sh` — `POST restate:9070/deployments` with `http://runtime:9080`, `force`, `use_http_11`. |
| ServiceAccounts `runtime`, `toolgw`, `apigw` | the only three this lab creates. The runtime and apigw pods use the projected, expiring token solely for the OpenBao Kubernetes login; `toolgw`'s ServiceAccount exists so its OpenBao role stays bound for the component's arrival (no toolgw object ships in R0). |

Models: `qwen3.6-35b`, `qwen3.6-35b-extract` (class `local`), reached through
LiteLLM. The LiteLLM URL is a **deploy parameter** — never committed — and
travels only through the `litellm-config` Secret. The model key is not a
deploy parameter at all: the lab-app issuer entry's `litellm_key_ref` names
`model-keys/lab-app`, which the runtime reads from OpenBao with its own
identity.

### What the homelab owns

- The `agent-runtime-lab` **namespace** (Flux). This lab ships no Namespace
  object and no RBAC binding of any kind. The DNS records for the lab's
  hostnames (`agent-runtime.home.laenen.ai` and the lab test app's) point at
  the LoadBalancer address, which Cilium LB-IPAM assigns from the homelab's
  pool.
- The Secret `agent-runtime-lab-s3` (the lab test app's storage; referenced
  via `secretKeyRef`/`envFrom` only — nothing in the server manifests reads
  it today).
- The ConfigMap `openbao-ca` (`ca.crt`), mounted read-only wherever OpenBao is
  reached (`OPENBAO_CACERT`).
- The Secret `openobserve-otlp` (Flux; keys `OTEL_EXPORTER_OTLP_ENDPOINT` and
  `OTEL_EXPORTER_OTLP_HEADERS`). runtime, apigw and toolsd consume it whole
  through `envFrom`; this lab never creates or patches it, and the headers
  are never printed.
- OpenBao at `https://192.168.10.243:8200`, Kubernetes auth mount
  `kubernetes-pn55`, roles `ar-runtime` (ServiceAccount `runtime`),
  `ar-toolgw` (ServiceAccount `toolgw`) and `ar-apigw` (ServiceAccount
  `apigw`), each bound to exactly its policy (`deploy/openbao/*.hcl`,
  rendered for the `ar-` mounts per docs/runbooks/openbao.md); mounts
  `ar-transit`, `ar-model-keys`, `ar-runtime`, `ar-toolgw`, and the seeds in
  them (the lab-app model key, the tenancy tag).
- The sandboxd lab's NATS at `nats.sandboxd-lab.svc:4222` (TLS, CORE/KEYS/SKILLS
  accounts) and its node `dev-1` serving sandbox VMs.

### RUNTIME_ENV posture

- `apigw` runs `RUNTIME_ENV=production`: TLS is mandatory, the operator
  registry requires pinned client certificates, and every issuer entry needs a
  `client_cert_sha256`. `DEV_AUTH` is never set and `APP_JWKS_URL` is https.
- `runtime` runs with `RUNTIME_ENV` **unset**: production mode refuses to start
  without `SKILL_STORE_NATS_CREDS` (per-identity NATS JWT credentials), which
  the password-based sandboxd-lab NATS cannot issue. Everything else is
  production-shaped: Kubernetes auth against OpenBao (no `OPENBAO_TOKEN`
  anywhere), the full production caller registry (including the bridge entry),
  and no dev shortcut. What development mode does not enforce is only what the
  process checks about its own configuration: the caller-registry completeness
  check and the skill-store credential form.
- `apply-tools` validates the provider file with `RUNTIME_ENV=development`
  because the `toolsd` provider record is deliberately `dev: true` (plain http
  inside the cluster network). No `DEV_AUTH` or `OPENBAO_TOKEN` is involved.
- `apply-issuers` validates with `RUNTIME_ENV=production`, so the registry is
  written at the production bar.

### Secrets this lab generates (scripts/lab-runtime-deploy.sh)

All are created through kubectl stdin, never printed, and preserved across
redeploys. Deleting one member of a generated group is refused; delete the
whole group to rotate.

| Secret | Content |
|---|---|
| `nats-ca`, `nats-accounts` | derived value-by-value from the sandboxd-lab Secrets (`nats-tls`, `nats-accounts`): the CA and this lab's nine NATS identities (runtime, runtime-keys, runtime-skills, apigw, gateway-keys, toolgw, toolgw-keys, artctl, artctl-keys). |
| `apigw-tls` | the lab CA and the server certificate for `agent-runtime.home.laenen.ai`. |
| `lab-pins` | the SHA-256 pins of the operator and lab-app client certificates. |
| `lab-operator-client`, `lab-app-client` | the client certificate pairs (the only copy; the operator presents the first, the lab test app the second). |
| `restate-identity`, `restate-identity-public` | the Restate request-identity key and its `publickeyv1_...` value. |
| `caller-keys-apigw`, `caller-keys-runtime`, `caller-keys-bridge`, `caller-registry` | the three Ed25519 caller keys (kids `lab-apigw-1`, `lab-runtime-1`, `lab-bridge-1`) and the full production caller registry (public keys only). No bridge is deployed; the entry exists so the registry is complete and a future bridge can rotate its key in. |
| `tool-signing-key` | the runtime's tool-token signing key (the JWKS is served by the runtime itself). |
| `input-age-identity` | the lab's one age input identity. The runtime serves its recipient at `/.well-known/age-recipient`; apigw opens the inputs the app encrypted to that recipient, so both read the same identity — without it each process falls back to its own ephemeral identity and no encrypted input can cross the gateway. Generated by the repo's own `go run` helper (`age-keygen` is not a mise tool), through a 0600 file in the deploy script's trap-cleaned work dir: never printed, never in argv. |
| `litellm-config` | the deploy parameter `LITELLM_URL` (required). The model key never travels this path: the lab-app issuer's `litellm_key_ref` names `model-keys/lab-app`, which the runtime reads from OpenBao. |

The apigw and runtime pods stage the mode-checked key files (`CALLER_SIGNING_*`,
`TOOL_SIGNING_*`, and the shared input age identity `INPUT_AGE_IDENTITY_FILE`)
through an init container into a tmpfs `emptyDir` with exact 0600 modes: a
Secret volume cannot be mode 0600 and owned by the pod's uid at the same time,
and the processes refuse a group- or world-readable key.

## Build and deploy

```sh
scripts/lab-runtime-build-push.sh
LITELLM_URL=... \
  KUBECONFIG="$HOME/.talos/pn55/kubeconfig" scripts/lab-runtime-deploy.sh
```

The build compiles the four server binaries, the `agent-runtime` binary and
`artctl` natively for linux/amd64 in the shared `pn55-lab` BuildKit builder
(owned by `scripts/lab-build-push.sh`; the runtime build uses it strictly
read-only and refuses when it is missing, not the required rootful amd64 node
configuration, or not ready), pushes the four
server images plus `lab-ops` (artctl + curl for the one-shot Jobs) and the
republished pinned Restate 1.8.1 to Zot, rewrites the digest pins in
`deploy/k8s/agent-runtime-lab/kustomization.yaml`, and writes
`build/lab/runtime-image-digests.env`. Until a build runs, the kustomization
holds placeholders that labguards refuses to deploy.

The deploy script refuses without that build state, refuses when the rendered
manifests do not carry the build's digests (stale kustomization), and runs
`scripts/labguards manifest` over the rendered stream before applying. Step
order:

1. Store `litellm-config` from the environment, through a 0600 file in the
   trap-cleaned work dir (never committed, never printed, never argv).
2. Derive `nats-ca`/`nats-accounts` from the sandboxd-lab Secrets.
3. Generate the certificate and key groups once (see above); preserve on
   redeploy.
4. Render, verify the digests, run the manifest guard.
5. Delete the three one-shot Jobs (a completed Job's template is immutable),
   apply the rendered manifests — the Jobs start suspended.
6. Un-suspend `apply-issuers`, wait for completion (artctl creates the
   issuers bucket when missing).
7. Wait for the restate, runtime, toolsd and apigw rollouts — every
   Deployment this set ships; any rollout failure fails the deploy.
8. Un-suspend `apply-tools` (needs the buckets the runtime's EnsureStreams
   created), wait.
9. Un-suspend `register-restate`, wait.
10. Print the final status with UTC timestamps on every step.

Every kubectl call carries `--request-timeout=20s` and its own `lab_run`
deadline; the kubeconfig is only ever passed by path, never merged, copied or
printed.

## First-time one-off steps for the lead (not in any script)

Everything the lab itself does not create, the homelab owns: the namespace,
the OpenBao mounts, roles, policies and seeds, the Secret
`agent-runtime-lab-s3`, the ConfigMap `openbao-ca`, the Secret
`openobserve-otlp` and the DNS records (see "What the homelab owns"). The
lead asks the homelab session for each of them, and a rollback of this lab
never deletes any of them.

- OpenBao: the homelab creates the role `ar-apigw` (ServiceAccount `apigw`,
  namespace `agent-runtime-lab`, auth mount `kubernetes-pn55`) with
  `deploy/openbao/apigw-policy.hcl` rendered for the `ar-transit` mount, the
  same way docs/runbooks/openbao.md installs the other two policies. The
  lead asks the homelab session.
- OpenBao: write the lab-app model key at `ar-model-keys/data/lab-app`, and
  run `artctl tenancy-tag init` once for
  `ar-runtime/data/telemetry/tenancy-tag` (needs an operator OpenBao token;
  the lab's roles can only read).
- Fetch the operator client pair from the `lab-operator-client` Secret for
  `artctl control` calls against the gateway.

## Health checks

```sh
kc="kubectl --kubeconfig $HOME/.talos/pn55/kubeconfig --request-timeout=20s -n agent-runtime-lab"
$kc get statefulset,deployments,jobs,pods -o wide
$kc logs deployment/runtime | tail
$kc exec statefulset/restate -- curl -fsS localhost:9070/health
$kc wait --for=condition=complete job/register-restate --timeout=30s
```

- The runtime's `/debug/vars` answers only after the controls watcher, the
  issuer registry and the key manager are up — its readiness means "fully
  started".
- `register-restate` completing proves Restate accepted the runtime's
  endpoint and its identity key (`GET restate:9070/deployments` lists the
  address).
- apigw answers `https://agent-runtime.home.laenen.ai` (or the LoadBalancer
  address) with the lab CA; `/docs` is the unauthenticated liveness endpoint.
- The sandboxd lab's own readiness (its DaemonSet heartbeat) still applies:
  sandbox VMs come from that node.

## Rollback

Every step is idempotent; a redeploy applies the rendered manifests over the
old ones. To roll the images back, check out the previous kustomization
(reverting `images:`), re-run `scripts/lab-runtime-build-push.sh` only if the
digests are missing from `build/lab/`, and deploy again — the registration and
config Jobs re-run.

Removing the lab entirely deletes only what this lab ships and generates, and
never a homelab-owned object: the namespace, `agent-runtime-lab-s3`,
`openbao-ca`, `openobserve-otlp`, the OpenBao mounts/roles/policies/seeds and
the DNS records all stay.

```sh
kc="kubectl --kubeconfig $HOME/.talos/pn55/kubeconfig --request-timeout=20s -n agent-runtime-lab"
$kc delete -f build/lab/rendered/runtime-manifests.yaml \
  --ignore-not-found --wait=true --timeout=180s
$kc delete pvc data-restate-0 --ignore-not-found --wait=true --timeout=180s
$kc delete secret nats-ca nats-accounts apigw-tls lab-pins lab-operator-client \
  lab-app-client restate-identity restate-identity-public caller-keys-apigw \
  caller-keys-runtime caller-keys-bridge caller-registry tool-signing-key \
  input-age-identity litellm-config --ignore-not-found --wait=true --timeout=180s
```

Regenerating them after a reinstall rotates the lab CA, the Restate identity,
the input age identity and every caller key, so `register-restate` must re-run,
apps must fetch the new `/.well-known/age-recipient` before encrypting any
input, and old clients need the new CA.

## Known gaps in R0 (all deliberate; see the report)

- **No toolgw**: it arrives when `serve toolgw` is registered in
  `cmd/agent-runtime` (backlog). Its ServiceAccount, OpenBao role and the
  `toolsd` provider record stay ready for that day; until then the runtime's
  MCP gateway/target settings stay unset and every MCP tool call fails
  closed.
- **OTLP is on** through the homelab-owned `openobserve-otlp` Secret
  (`envFrom`, `optional: true`): while the Secret is absent the pods still
  roll and telemetry silently stays off, which is the pre-OTLP behavior.
  Each component sets its own `service.name` in code; the headers are never
  printed.
- **Input and output URL grants are refused**: `INPUT_URL_HOSTS` and
  `OUTPUT_URL_HOSTS` are unset, so every input fetch and export grant fails
  closed until the lead names the lab's S3 endpoint host.
- **The runtime runs in development mode** (see RUNTIME_ENV posture).
- **No network policy** yet around the Restate admin port; only the
  registration Job uses it.
- The lab-app issuer's `jwks_url` names the not-yet-deployed test app
  (`https://lab-app.agent-runtime.home.laenen.ai`); token verification stays
  fail-closed until it exists.
