# Cluster bootstrap, image pipeline and infrastructure as code — design

- **Date:** 2026-12-17
- **Status:** Approved by the owner 2026-12-17: OpenTofu (with the
  `siderolabs/talos` provider), Flux, Zot as the in-cluster registry mirror,
  KubeSpan off, a separate `infra` repository, LiteLLM in the cluster.
  Remaining open: Spegel (later, if needed) and the Kata decision.
- **Related:** observability design (2026-12-17); multi-app design
  (2026-12-17); roadmap R6 (scan image, single-use warm pool); backlog RT-2;
  contract kin-skills-v1 §12d.6 (restore sweep, 30-day backups); spikes
  `docs/spikes/2026-12-kata.md` (branch `spike/kata`) and
  `docs/spikes/2026-12-agentgateway-creds.md` (branch `spike/agw-creds`).

## 1. Intent

Today the runtime runs as a docker-compose dev stack on a laptop, with
sandbox images built by hand (`images/build.sh`). Production is 12 bare-metal
nodes. This design makes the whole platform reproducible from git: the
nodes and their OS, the cluster, every platform service, the runtime, and the
images it runs. A fresh site comes up the same way every time, an operator
changes it by merging, and nothing depends on hand-run commands or SSH.

## 2. Goals, non-goals, anti-goals

**Goals**
- One declarative source for nodes (OpenTofu + Talos), cluster contents
  (Flux) and images (GitLab CI), all in git.
- A bootstrap order with no circular dependency: each layer depends only on
  layers below it, so a fresh or offline site comes up unattended.
- Images built, scanned, signed and pinned by digest; sandboxd runs only
  published, signed digests.
- Both sandbox backends supported: Firecracker (the default) and Kata (after
  its decision), from the same OCI images.
- A dev cluster that runs the same code in VMs before hardware.

**Non-goals**
- Replacing the docker-compose dev stack. It stays the daily loop.
- Multi-region or cloud deployment.
- Choosing a production observability backend (any OTLP endpoint works).

**Anti-goals** (failure even if it works)
- A layer that depends on something above it (for example the image mirror
  storing its data on SeaweedFS, or OpenBao's storage on a service it
  secures).
- Secrets in git in clear text, or OpenTofu state on the cluster it builds.
- A node that runs an unsigned or unpublished image.
- SSH or interactive changes to nodes.

## 3. Approaches

| Concern | Considered | Chosen | Why |
|---|---|---|---|
| Nodes and OS | talosctl by hand; talhelper; Omni; OpenTofu + `siderolabs/talos` | **OpenTofu + `siderolabs/talos`** (owner) | Declarative with state and drift detection; open source (Terraform's licence changed); same code for the dev cluster |
| Cluster contents | Argo CD; Flux | **Flux** (owner) | Lighter, native SOPS, clean `dependsOn` ordering, no UI to run |
| Registry | GitLab only; in-cluster Zot; Harbor | **GitLab as source + in-cluster Zot pull-through mirror** | Fast local pulls, works when GitLab is down, small; Harbor if a UI and replication are wanted **[OPEN]** |
| Secrets in git | Sealed Secrets; SOPS + age | **SOPS + age** | Flux decrypts natively; also covers OpenBao's own bootstrap secrets |
| App secrets | Kubernetes secrets; External Secrets from OpenBao | **External Secrets from OpenBao** | One secret authority after OpenBao is up |
| CNI | flannel (Talos default); Cilium | **Cilium, kube-proxy replacement** | Enforces NetworkPolicy, which sandboxes rely on (Kata spike) |

## 4. Decisions

### 4.1 Target topology

- **12 bare-metal nodes, three roles:**
  - **control plane** (3 nodes): Kubernetes control plane and etcd only;
  - **platform workers**: NATS, Restate, OpenBao, SeaweedFS, Postgres, Zot,
    apigw, runtime, bridge, agentgateway;
  - **sandbox workers**: sandboxd and the sandbox VMs only, tainted
    `agent-runtime.dev/sandbox=true:NoSchedule`, with a node label sandboxd
    and the RuntimeClass select.
  The split of the remaining 9 between platform and sandbox is a
  deployment value (a start: 3 platform, 6 sandbox).
- **Both backends:**
  - **Firecracker (default):** sandboxd runs as a privileged DaemonSet on
    sandbox nodes with `/dev/kvm`, the jailer and its chroot on a local
    volume. Its rootfs is the OCI image converted to ext4 on the node per
    digest (§4.5).
  - **Kata (after the decision):** sandboxd runs unprivileged and creates
    pods with the Kata RuntimeClass (Cloud Hypervisor or the Rust QEMU
    runtime, per the spike); images are pulled by containerd. The decision
    waits for a start-time measurement on real hardware (`spike/kata`).
  - The backend is a sandboxd flag per node pool, so both can run side by
    side during a migration.

### 4.2 OpenTofu with `siderolabs/talos`

- **Resources:**
  - `talos_machine_secrets`: the cluster's secrets bundle;
  - `talos_image_factory_schematic` per role: the Talos image with its
    system extensions;
  - `talos_machine_configuration` per role, built from patches (below);
  - `talos_machine_configuration_apply` per node;
  - `talos_machine_bootstrap` on the first control-plane node;
  - `talos_cluster_kubeconfig` and `talos_client_configuration` as outputs,
    written SOPS-encrypted, never in plain state outputs that are logged.
- **Schematics per role:**
  - all: CPU microcode (`intel-ucode` or `amd-ucode`);
  - sandbox: `kata-containers` (only once Kata is chosen); kernel modules
    `vhost_vsock`, `vhost_net`, `kvm` (with `kvm_intel` or `kvm_amd`) loaded
    by machine config; no extra extensions otherwise;
  - `iscsi-tools`/`util-linux-tools` only if a storage driver needs them
    (not in this design).
- **Patches** (YAML in git): common (registries, time, sysctls, Cilium as the
  CNI with no kube-proxy), per role (taints, labels, disks, kernel modules),
  per site (addresses, VIP, the image cache).
- **State:** in an S3-compatible bucket OUTSIDE the cluster, with locking and
  encryption at rest (OpenTofu's native state encryption, key from a file or
  KMS kept outside git). GitLab's managed Terraform state is the alternative
  if the site uses GitLab anyway. The state holds the machine secrets, so
  access to it is as sensitive as cluster admin.
- **Pinned versions:** OpenTofu, the `siderolabs/talos` provider, Talos,
  Kubernetes, the schematic IDs and every Helm chart, recorded in the repo
  and changed only by a reviewed merge.
- **Secrets in git:** SOPS + age; the age private key lives outside git with
  the operators (and as a Flux secret, §4.4).

### 4.3 Talos machine-config essentials

- **Registry mirrors** (`machine.registries.mirrors`): each upstream
  (`registry.gitlab.example`, `docker.io`, `ghcr.io`, `quay.io`, …) lists the
  in-cluster Zot first, then the upstream itself. Containerd falls back
  automatically, which is what lets the first install work before Zot exists.
- **Image cache** for offline sites: the Talos image cache on the install
  media carries the images of layers 0–2 (§4.4).
- **Kata:** the RuntimeClass objects (created by Flux, not Talos) select the
  sandbox nodes; the extension provides the runtime handler.
- **CNI:** `cluster.network.cni: none` and `proxy.disabled: true`; Cilium is
  installed in layer 1 with kube-proxy replacement and enforces
  NetworkPolicy. A default-deny policy exists in every application
  namespace (§4.8).
- **KubeSpan:** off by default, because the nodes share one L2/L3 network on
  site. **[OPEN]** if traffic between nodes must be encrypted (WireGuard
  between nodes) or the site spans networks.
- **Disks:** the system disk for Talos; a second disk per platform node as a
  local volume (Talos user volumes) for Zot, NATS JetStream, OpenBao Raft
  and Postgres, and per sandbox node for the Firecracker image cache and
  chroots (or containerd's store for Kata). A local-path provisioner exposes
  them as PersistentVolumes; SeaweedFS uses its own disks.

### 4.4 Bootstrap layers and chicken-and-egg rules

```
0  Talos               OpenTofu: schematic → config → apply → bootstrap
1  Cluster basics      Cilium, CoreDNS            (pulled from upstream or the image cache)
   Flux                installed by OpenTofu's Flux provider at the end of layer 1
2  Mirror              Zot on a LOCAL volume       dependsOn: 1
3  Platform            OpenBao, NATS, Postgres, Restate, SeaweedFS   dependsOn: 2
4  Secrets wiring      External Secrets → OpenBao  dependsOn: 3 (OpenBao unsealed)
5  Runtime             apigw, runtime, bridge, sandboxd, agentgateway, LiteLLM?  dependsOn: 4
6  Policies            admission policy, default-deny, RuntimeClass checks  dependsOn: 5
```

- **Rule: a layer never depends on one above it.**
  - Zot stores its data on a local volume, never on SeaweedFS. It is a
    cache; losing it is harmless.
  - OpenBao uses its own integrated Raft storage on local disks, and is
    unsealed from outside the cluster (auto-unseal with a KMS or transit key
    outside the cluster, or a Shamir quorum of operators). It never depends
    on a service it secures.
  - NATS JetStream, Postgres and Restate use local volumes; SeaweedFS is used
    only by workloads above it.
- **Flux:** one `Kustomization` per layer, with `dependsOn` and health
  checks, so a layer starts only when the one below it is ready. SOPS + age
  decryption is configured on the Kustomizations that carry secrets.
- **Before layer 4,** the only secrets are SOPS-encrypted in git (OpenBao's
  own config and bootstrap credentials, Flux's age key). From layer 4 on,
  application secrets come from OpenBao through External Secrets.
- **Offline installs:** the Talos image cache covers layers 0–2; Zot is
  pre-filled from an export of the GitLab registry; Helm charts are vendored
  as OCI artifacts in the same registry. Nothing needs the internet to start.

### 4.5 Image pipeline

```
change or schedule → GitLab CI → build → SBOM → vulnerability scan → cosign sign
  → push by digest to the GitLab registry
  → publish: NATS KV "images" key <variant> = sha256:… (+ signature ref)
  → sandboxd on each node: verify signature → pre-pull (Kata) or pull+convert to ext4 (Firecracker)
  → warm pools switch to the new digest
```

- **What CI builds:** the runtime's service images (apigw, runtime, bridge,
  sandboxd, toolsd, devissuer for dev only) and the sandbox images (`base`,
  `docs`, `scan`), multi-arch where the nodes need it. `images/build.sh`'s
  ext4 step moves to the node (below).
- **Supply chain:** an SBOM (SPDX or CycloneDX) per image, a vulnerability
  scan that fails the pipeline on fixable critical findings, and a cosign
  signature with a key held in the CI's protected variables (or keyless
  signing, if the site's GitLab supports OIDC to a Sigstore instance).
- **Publishing:** a protected CI job writes the digest per variant to the
  runtime's NATS KV bucket `images` (through a narrow, CI-only credential).
  This is the only way a new image becomes runnable.
- **sandboxd** runs only a digest that is published for its variant AND whose
  cosign signature verifies against the pinned public key. It pre-pulls new
  digests before switching.
- **Cluster-wide policy (optional, recommended):** Sigstore's
  policy-controller or Kyverno admits only signed images, in every
  namespace, as defence in depth.
- **Firecracker:** sandboxd converts the OCI image to an ext4 root drive once
  per digest on the node (unpack the layers, `mkfs.ext4 -d`), caches it by
  digest on the local volume, and garbage-collects digests no longer
  published.
- **Scan image:** a scheduled CI job runs freshclam, rebuilds only the
  signature layer of `scan`, signs and publishes it. The warm pool (roadmap
  R6) replaces its ready VMs on the new digest.
- **Local dev:** `mise` builds stay; an optional local registry
  (`registry:2` or Zot in docker compose) lets the dev cluster pull
  locally built images.

### 4.6 Environments and promotion

| Environment | What | How |
|---|---|---|
| dev | docker compose, as today | `mise run dev` |
| dev cluster | Talos in VMs, same OpenTofu code with a `dev-cluster` site | on a Linux host with KVM, or Lima with nested virtualization on the Mac (as in the Kata spike) |
| production | the 12 nodes | the `prod` site |

- **Flux layout:** `clusters/<site>/` points at shared `infrastructure/` and
  `apps/` bases with per-environment overlays.
- **Promotion** is a merge that changes a digest pin or chart version in the
  next environment's overlay, after the previous environment is healthy.
  Images are always referenced by digest, never by tag.

### 4.7 Operations

- **Upgrades:**
  - Talos and Kubernetes: change the pinned versions and schematic in
    OpenTofu; apply rolls nodes one at a time (control plane first, then
    platform, then sandbox nodes, drained). `talosctl upgrade` is the manual
    fallback.
  - Workloads: Flux, by merge.
- **Backups** (aligned with contract §12d.6: backups kept at most 30 days,
  and a restore runs the command-log sweep before serving):
  - etcd snapshots (Talos), OpenBao Raft snapshots, NATS JetStream stream
    backups, Postgres base backups and WAL;
  - written to storage outside the cluster, encrypted, with 30-day
    retention;
  - a restore drill on the dev cluster, including the runtime's restore
    sweep.
- **Monitoring:** OpenTelemetry from the runtime as in the observability
  design (Kin's OpenObserve in dev, any OTLP endpoint in production); Talos,
  Cilium (Hubble) and Kubernetes metrics to the same backend.

### 4.8 Security

- **Who can change what:**
  - git (infra repo): protected branches, reviewed merges; Flux reads with a
    deploy key;
  - the registry: CI only pushes; nodes and Zot only read;
  - OpenTofu state: operators and the infra pipeline only;
  - the NATS `images` bucket: the publish job only.
- **Bootstrap secrets:** the Talos secrets bundle (in encrypted state and
  SOPS), the age key, OpenBao's unseal material (outside the cluster). Each
  has a named custodian and a rotation procedure.
- **Break-glass:** a separate `talosctl` client certificate with an
  operator role, stored offline; its use is logged. No SSH exists on Talos.
- **Network:** a default-deny NetworkPolicy in every application namespace,
  explicit allows between services, the sandbox namespace denying all egress
  (Kata spike), and sandboxd refusing to start without that policy.

## 5. Repository layout

A **separate `infra` repository** (decision; **[OPEN]** for the owner to
confirm). It has different writers and review rules from the runtime code,
holds site-specific values, and its CI touches production.

```
infra/
  tofu/
    modules/talos-cluster/     # secrets, schematics, configs, apply, bootstrap, Flux install
    sites/dev-cluster/         # VMs
    sites/prod/                # the 12 nodes
    patches/{common,controlplane,platform,sandbox}/*.yaml
  clusters/
    dev-cluster/  prod/        # Flux entry points
  infrastructure/              # layers 1–4: cilium, zot, openbao, nats, postgres, restate, seaweedfs, external-secrets
  apps/                        # layer 5: agent-runtime (apigw, runtime, bridge, sandboxd, agentgateway, litellm?)
  policies/                    # layer 6
  ci/                          # image pipeline templates, used by agent-runtime's .gitlab-ci.yml
  .sops.yaml
```

The agent-runtime repo keeps the image sources (`images/`), the service
Dockerfiles and its `.gitlab-ci.yml`, which includes the shared CI templates.

## 6. Decisions and remaining open points

Decided by the owner on 2026-12-17:
1. **Registry mirror: Zot** (small, OCI-native pull-through mirror on a local
   volume). Harbor is not used.
2. **KubeSpan: off.** All nodes share one site network; node-to-node traffic
   is protected by Cilium network policies (and WireGuard via Cilium only if
   a later review requires it).
3. **A separate `infra` repository** for OpenTofu, Talos patches, Flux and the
   shared CI templates; agent-runtime keeps its image sources and CI file.
4. **LiteLLM runs in the cluster** (layer 5), with its upstream API keys from
   OpenBao through External Secrets and egress allowed only to the
   configured model providers.

Still open:
5. **Spegel** later, if pulling large images to all nodes is slow.
6. **The Kata decision,** after the hardware measurement; until then sandbox
   nodes run Firecracker.

## 7. Left to the builder

- Exact Helm charts and values per service, resource requests and pod
  disruption budgets.
- The ext4 conversion details and cache garbage collection in sandboxd.
- The CI templates, the vulnerability-scan thresholds and the SBOM format.
- Backup tooling per store, within the 30-day rule.
- Node-specific values (addresses, disks, NICs) per site.
