# sandboxd lab L0 runbook

This is the baseline deployment of the unchanged Firecracker backend on the
single-node pn55 KVM lab. It uses synthetic content only. It is a product
manifest under `deploy/k8s/sandboxd/`, not a dependency on the homelab repo.

## Prerequisites and boundaries

- Docker with buildx, `kubectl`, OpenSSL, `jq`, `sha256sum`, `mise`, coreutils
  and `shellcheck` on the operator machine. `mise install coreutils` provides a
  GNU-compatible `timeout` through its multicall binary on macOS.
- Keep the Talos kubeconfig at `~/.talos/pn55/kubeconfig`. Every script accepts
  `KUBECONFIG`; do not merge or print it. Zot's admin password must be at
  `~/.talos/pn55/zot-admin-password` and is read only at push time via stdin.
- The scripts touch only `sandboxd-lab`; the namespace enforces privileged Pod
  Security. Do not retarget them at another namespace. No node configuration,
  taint, reboot, Talos operation or cluster-scoped resource other than that
  namespace is part of this procedure.
- `sandboxd` and the driver mount no service-account token. Their only hostPaths
  are `/var/lib/sandboxd`, `/dev/kvm`, `/dev/net/tun`, `/dev/vhost-vsock` and
  `/dev/vhost-net`.

## Build and push

```sh
scripts/lab-build-push.sh
```

The script applies the product namespace manifest and reconciles the `pn55-lab`
BuildKit builder in that namespace with `rootless=false`, the
`kin.sandbox=true` selector, requests of 500m/2Gi and limits of 4 CPU/8Gi. It
validates the effective Deployment before every build and supplies
`buildkitd.toml` so BuildKit's own Docker Hub, GHCR, registry.k8s.io and quay
resolvers use the corresponding Zot pull-through caches. Its image is pulled
through the cluster's Zot cache. All Go compilation and image
builds run natively for linux/amd64 on pn55. The Mac only transfers verified
source/artifacts, performs hashes and pushes metadata; it never emulates an
amd64 executable and no cluster/network step holds the shared heavy slot. Only
Mac-local Go tests and lint take that slot, for their duration.

The guest rootfs starts from `images/base/Dockerfile`. The artifact image
embeds a SHA-256 manifest; its initContainer hashes each local artifact and
copies one only when its digest differs. NATS is republished from its pinned
image through the same in-cluster builder. Every final image is pushed directly
from BuildKit to Zot, using a 60-second registry login at push time and a
30-second logout during cleanup. Final references with registry digests are
written to `build/lab/image-digests.env`; no secret is included there.

Every process wrapper sends TERM at its limit and KILL 10 seconds later if
needed, and reports the failed step. Build limits are:

| Step | Limit |
|---|---:|
| Namespace apply | 60 s |
| Existing builder bootstrap or builder creation | 2 min |
| Effective builder Deployment read | 30 s |
| Native Go artifact build/export | 30 min |
| Kernel or Firecracker archive fetch (each, only when absent) | 20 min |
| Base guest image build and push | 60 min |
| Rootfs/artifact image build and push | 45 min |
| sandboxd image build and push | 30 min |
| NATS image build and push | 10 min |

## Deploy

```sh
KUBECONFIG="$HOME/.talos/pn55/kubeconfig" scripts/lab-deploy.sh
```

Deployment is idempotent and preserves existing NATS Secrets. On first install
it generates a CA/server certificate, random per-identity passwords and a
JetStream `JS_KEY` locally, then creates them through stdin. Existing
credentials are preserved, and a newly introduced credential is patched in
without exposing the others. A bounded StatefulSet restart loads ConfigMap and
`envFrom` changes. `nats.conf` keeps
the development identities and subject boundaries but contains only environment
variable references, never credentials. NATS uses a 5 GiB `local-path` PVC and
JetStream file storage with encryption at rest.

The DaemonSet selects `kin.sandbox=true`, runs two-slot `sandboxd` privileged,
and uses the digest-pinned images. `TMPDIR` is on the sandboxd state hostPath so
the bounded F1 experiment can observe its output spool. Readiness asks for the
node's JetStream heartbeat and fails when it is absent or older than 25 seconds.
This reflects today's heartbeat only; it is not a watchdog for the main daemon
loop. The readiness sidecar uses the scoped `readiness-dev-1` identity, which
can read only this node's heartbeat; the daemon separately uses `node-dev-1`.
Only the main sandboxd container receives OTLP endpoint/protocol values
and the optional Flux-owned `openobserve-otlp` Secret via `envFrom` (including
`OTEL_EXPORTER_OTLP_HEADERS` when present). The procedure never creates,
changes, deletes or logs that Secret.

All kubectl calls use a 20-second API request timeout. Outer deploy limits are:
60 seconds for namespace/manifest applies, Secret creation application and Job
patches; 30 seconds for Secret existence reads, the NATS restart request and
final status; 90 seconds for
Job deletion; 200/NATS-rollout (kubectl flag 180), 140/provision-wait (120),
260/DaemonSet-rollout (240), and 140/readiness-wait (120) seconds respectively.

## Run the baseline and inspect evidence

```sh
KUBECONFIG="$HOME/.talos/pn55/kubeconfig" scripts/lab-baseline.sh
```

Evidence is written to `build/lab/results/<UTC timestamp>/`:

- `conformance.log`: verbose, unchanged `TestFirecracker` and `node/nodetest`
  results, including pass/fail per case.
- `cold-start.log`: 30 individual start-to-envd-ready samples plus p50/p99 and
  comparisons with the proposed 1.5 s / 4 s targets.
- `promise1.log`: two live VMs, `SIGKILL` to the actual sandboxd PID, then orphan
  process and jail counts.
- `promise9.log`: a killed Firecracker process, 20 seconds of observation and
  the session's continued presence in the heartbeat.
- `f1.log`: an unlimited guest writer stopped at a conservative 1 GiB threshold
  or 60 seconds (below the 2 GiB safety ceiling), with high-water spool bytes
  and average growth rate. The driver kills only that experiment's VM and
  idempotently deletes its one synthetic full-output object if one was stored.
- `*.exit` and `summary.jsonl`: exit statuses and structured measurements.

Every driver Job gets `spec.activeDeadlineSeconds` and a bounded client wait:
provision 120 s, conformance and cold-start 900 s each, promise1/promise9/F1
240 s each. Jobs are rendered with their final immutable template before
creation, never patched between modes. Job deletion is bounded at 90 s; creation
at 60 s; Job status, pod-name lookup and log reads at 30 s. Replacement-daemon
readiness waits are 170 s outside and 150 s in kubectl. The F1 observer stops
its guest writer at 1 GiB or 60 s, inside the 2 GiB safety ceiling. Failed or
missing required stages are aggregated into a nonzero script exit status; INT
and TERM also delete the active driver Job within a 150-second outer bound.

Each experiment destroys or directly kills its own VMs, removes its jails and
waits for the replacement daemon's heartbeat before the next one. A failed Job
is retained for one hour for logs. Re-running the baseline allocates a fresh
result directory and replaces only the one-shot driver Job.

For a focused inspection without printing Secrets:

```sh
kc="kubectl --kubeconfig $HOME/.talos/pn55/kubeconfig --request-timeout=20s -n sandboxd-lab"
$kc get statefulset,daemonset,pods -o wide
$kc logs job/sandboxd-lab-driver
```

## Results from this checkout

Stable-node re-run evidence is in `build/lab/results/20261224T112049Z/`; the
previous, reboot-tainted run was `20261223T181825Z`. Each baseline returned
nonzero because it aggregated the real conformance failure; provision, cold
start, promise1, promise9 and F1 each returned zero in the re-run.

| Promise / test | Test | Previous run (reboot-tainted) | Stable re-run, 2026-12-24 | Evidence |
|---|---|---|---|---|
| Firecracker + `node/nodetest` | Real KVM conformance | All 9 nodetest cases and Exec/isolation passed; `TestFirecrackerDestroyCleansUp` failed: fc2 remained | All 9 nodetest cases and Exec/isolation passed; `TestFirecrackerDestroyCleansUp` failed: fc2 remained | `conformance.log` |
| Cold start to envd ready | 30 samples; p50 target 1.5 s, p99 4 s | **p50 1140 ms; p99 1271 ms; both targets met** | **p50 1129 ms; p99 1194 ms; both targets met** | `cold-start.log` |
| 1: no VM notices daemon `kill -9` | Two VMs, count orphans and jails | Two VMs before kill; after 2 s: **0 orphan processes, 2 jails** | Two VMs before kill; after 2 s: **0 orphan processes, 2 jails** | `promise1.log` |
| 9: dead VM noticed within 15 s | Kill Firecracker, observe 20 s | **Not noticed after 20015 ms**; session remained in heartbeat and Exec failed | **Not noticed after 20013 ms**; session remained in heartbeat and Exec failed | `promise9.log` |
| 2 / F1: no disk exhaustion | Unlimited writer, stop at 1 GiB or 60 s (2 GiB ceiling) | 60 s; peak **453672960 B** (432.66 MiB), growth **7586324 B/s** | 60 s; peak **459919360 B** (438.61 MiB), growth **7690739 B/s** | `f1.log` |

Both F1 runs killed the experiment VM, returned no full-output key and cleaned
up the synthetic object successfully. The re-run's new sandboxd pod had zero
restarts after rollout and one after P1's intentional `kill -9`. Its sandboxd
container had the required OTLP endpoint/protocol and optional `envFrom` Secret;
current logs contained no exporter or telemetry errors, but no explicit startup
record is emitted, so positive exporter-startup confirmation remains unverified.
Post-run verification found **0 Firecracker processes, 0 jails, 0 spool files
and 0 spool bytes**. The
one-shot driver was deleted; NATS, BuildKit and sandboxd were left running and
ready.

## Staged finalize measurement (G-NATS-1)

`scripts/lab-finalize-measure.sh` measures FinalizeStaged on the lab NATS:
the whole path a node result takes — stage-* chunk publish, digest verify,
ws-* ObjectStore Put, stage purge. The image is
`zot.home.laenen.ai/agent-runtime/finalize-measure:lab-l0@sha256:47c5d2e9ba54243df875b58feda5d9b661feadbf3fb37b61195fc8a6a7c469d1`
(only the committed natsx test binary, compiled natively by the in-cluster
builder), run as the existing `runtime` identity from the `nats-accounts`
Secret. Size and NATS target come from the test's env knobs
(`AR_FINALIZE_MEASURE_MIB`, `AR_FINALIZE_NATS_URL`), the payload streams from
crypto/rand, and the run records upload time, finalize time, throughput, peak
RSS (`/proc/self/status`) and stream bytes around the run.

Results from 2026-12-25 (UTC window 16:16:00Z-16:16:34Z, one 100 MiB sanity
run then three 500 MiB runs, evidence in
`build/lab/results/20261225T161600Z-finalize/`):

| Size | Run | Upload s | Finalize s | Finalize MiB/s | Peak RSS | Stage bytes after |
|---|---|---:|---:|---:|---:|---:|
| 100 MiB | 1 | 0.603 | 0.492 | 203.2 | 34.8 MiB | 0 |
| 500 MiB | 1 | 3.920 | 2.125 | 235.3 | 34.6 MiB | 0 |
| 500 MiB | 2 | 2.433 | 2.042 | 244.9 | 34.4 MiB | 0 |
| 500 MiB | 3 | 2.874 | 1.773 | 282.0 | 34.5 MiB | 0 |

Median 500 MiB finalize: 2.04 s (~245 MiB/s), far inside the 30 s verify
budget FinalizeStaged gives the copy. Peak residency is one staged copy plus
one finalized copy (1 GiB on the 5 GiB PVC); the staging stream returns to 0
bytes after every purge and each run deletes its own object and thread-key
marker, leaving only small tombstones behind. Run 2's supplementary
`ws_bytes_after` probe read 2.3 KB instead of the expected ~524 MB — a
one-off in an extra metric; the finalized object's recorded size and the
staged-chunk emptiness assertions held in every run.

## Tear down

First let a baseline finish so its deferred cleanup runs. To remove the
in-cluster deployment, BuildKit pod and NATS PVC:

```sh
kubectl --kubeconfig "$HOME/.talos/pn55/kubeconfig" --request-timeout=20s \
  delete namespace sandboxd-lab --wait=true --timeout=180s
```

This deletes only the lab namespace. The saved buildx endpoint is bootstrapped
again on the next build, or can be removed locally with `docker buildx rm
pn55-lab`. The digest-verified guest rootfs, kernel and Firecracker binaries
intentionally remain in `/var/lib/sandboxd/images` and `/var/lib/sandboxd/bin`
as the node cache; next deployment does not re-fetch them unnecessarily. Do not
use this baseline on a node with tenant data.
