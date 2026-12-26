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
| Deployment `runtime` | `cmd/runtime`, the Restate endpoint on 9080. Registered with Restate by the `register-restate` Job. |
| Deployment `apigw` | `cmd/apigw`, the public Connect gateway. Terminates TLS itself on 8088 for `agent-runtime.home.laenen.ai`; the `apigw` Service is a LoadBalancer passing 443 through. |
| Deployment `toolsd` | `cmd/toolsd`, the utility tools (Connect + MCP) on 13002. |
| Deployment `toolgw` | the MCP tool gateway, `agent-runtime serve toolgw`, on 13010. **Crash-loops until the toolgw component is registered in `cmd/agent-runtime`** (open; see Open questions). |
| Job `apply-issuers` | one-shot: `artctl issuers apply --confirm` writes the `lab-app` issuer entry into the issuers KV bucket, with the deploy-generated client-certificate pin substituted into the committed `issuers` ConfigMap. |
| Job `apply-tools` | one-shot: `artctl tools apply --confirm` writes the `toolsd` provider record into the tool_providers bucket. |
| Job `register-restate` | one-shot: the cluster-side form of `deploy/dev/register.sh` — `POST restate:9070/deployments` with `http://runtime:9080`, `force`, `use_http_11`. |
| ServiceAccounts `runtime`, `toolgw` | the only two this lab creates; the only pods with a projected token, used solely for the OpenBao Kubernetes login. |

Models: `qwen3.6-35b`, `qwen3.6-35b-extract` (class `local`), reached through
LiteLLM. The LiteLLM URL is a **deploy parameter** — never committed — and an
optional `LITELLM_API_KEY` travels the same path, both through the
`litellm-config` Secret.

### What the homelab owns

- The `agent-runtime-lab` **namespace** (Flux). This lab ships no Namespace
  object and no RBAC binding of any kind.
- The Secret `agent-runtime-lab-s3` (the lab test app's storage; referenced
  via `secretKeyRef`/`envFrom` only — nothing in the server manifests reads
  it today).
- The ConfigMap `openbao-ca` (`ca.crt`), mounted read-only wherever OpenBao is
  reached (`OPENBAO_CACERT`).
- OpenBao at `https://192.168.10.243:8200`, Kubernetes auth mount
  `kubernetes-pn55`, roles `ar-runtime` (ServiceAccount `runtime`) and
  `ar-toolgw` (ServiceAccount `toolgw`), mounts `ar-transit`, `ar-model-keys`,
  `ar-runtime`, `ar-toolgw` (docs/runbooks/openbao.md).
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
- `toolgw` reads no `RUNTIME_ENV` (its production flag is a component setting
  that is not wired yet).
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
| `litellm-config` | the deploy parameters `LITELLM_URL` (required) and `LITELLM_API_KEY` (optional). |

The apigw and runtime pods stage the mode-checked key files (`CALLER_SIGNING_*`,
`TOOL_SIGNING_*`) through an init container into a tmpfs `emptyDir` with exact
0600 modes: a Secret volume cannot be mode 0600 and owned by the pod's uid at
the same time, and the processes refuse a group- or world-readable key.

## Build and deploy

```sh
scripts/lab-runtime-build-push.sh
LITELLM_URL=... [LITELLM_API_KEY=...] \
KUBECONFIG="$HOME/.talos/pn55/kubeconfig" scripts/lab-runtime-deploy.sh
```

The build compiles the four server binaries, the `agent-runtime` binary and
`artctl` natively for linux/amd64 in the shared `pn55-lab` BuildKit builder
(reconciled exactly as `scripts/lab-build-push.sh` does), pushes the four
server images plus `lab-ops` (artctl + curl for the one-shot Jobs) and the
republished pinned Restate 1.8.1 to Zot, rewrites the digest pins in
`deploy/k8s/agent-runtime-lab/kustomization.yaml`, and writes
`build/lab/runtime-image-digests.env`. Until a build runs, the kustomization
holds placeholders that labguards refuses to deploy.

The deploy script refuses without that build state, refuses when the rendered
manifests do not carry the build's digests (stale kustomization), and runs
`scripts/labguards manifest` over the rendered stream before applying. Step
order:

1. Store `litellm-config` from the environment (never committed, never
   printed).
2. Derive `nats-ca`/`nats-accounts` from the sandboxd-lab Secrets.
3. Generate the certificate and key groups once (see above); preserve on
   redeploy.
4. Render, verify the digests, run the manifest guard.
5. Delete the three one-shot Jobs (a completed Job's template is immutable),
   apply the rendered manifests — the Jobs start suspended.
6. Un-suspend `apply-issuers`, wait for completion (artctl creates the
   issuers bucket when missing).
7. Wait for the restate, runtime, toolsd and apigw rollouts.
8. Un-suspend `apply-tools` (needs the buckets the runtime's EnsureStreams
   created), wait.
9. Un-suspend `register-restate`, wait.
10. Wait for toolgw (soft-fails today; the exit status aggregates it), print
    the final status with UTC timestamps on every step.

Every kubectl call carries `--request-timeout=20s` and its own `lab_run`
deadline; the kubeconfig is only ever passed by path, never merged, copied or
printed.

## First-time one-off steps for the lead (not in any script)

- Confirm the LoadBalancer address `192.168.10.253` with the homelab session
  (the IP lives only in `apigw-lb-ip.patch.yaml`).
- OpenBao: install the `ar-` prefixed policies for the roles `ar-runtime` and
  `ar-toolgw` (docs/runbooks/openbao.md), write the lab-app model key at
  `ar-model-keys/data/lab-app`, and run `artctl tenancy-tag init` once for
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
config Jobs re-run. To remove the lab entirely:

```sh
kubectl --kubeconfig "$HOME/.talos/pn55/kubeconfig" --request-timeout=20s \
  delete namespace agent-runtime-lab --wait=true --timeout=180s
```

This deletes only the lab namespace — nothing in `sandboxd-lab`. Restate's PVC
and every generated Secret go with the namespace; regenerating them after a
reinstall rotates the lab CA, the Restate identity and every caller key, so
`register-restate` must re-run and old clients need the new CA.

## Known gaps in R0 (all deliberate; see the report)

- **toolgw crash-loops** until `agent-runtime serve toolgw` is registered in
  `cmd/agent-runtime` (toolgw plan task).
- **OTLP is disabled**: the only credential source is the Flux-owned
  `sandboxd-lab/openobserve-otlp`, which this namespace must not reference.
  No `OTEL_*` variable is set.
- **Input and output URL grants are refused**: `INPUT_URL_HOSTS` and
  `OUTPUT_URL_HOSTS` are unset, so every input fetch and export grant fails
  closed until the lead names the lab's S3 endpoint host.
- **The runtime runs in development mode** (see RUNTIME_ENV posture).
- **No network policy** yet around the Restate admin port; only the
  registration Job uses it.
- The lab-app issuer's `jwks_url` names the not-yet-deployed test app
  (`https://lab-app.agent-runtime.home.laenen.ai`); token verification stays
  fail-closed until it exists.
