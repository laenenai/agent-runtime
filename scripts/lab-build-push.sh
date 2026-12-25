#!/usr/bin/env bash
# Build linux/amd64 binaries and images natively on pn55. The Mac only prepares
# verified input artifacts; it never runs an emulated binary or takes the heavy
# slot for a cluster build or network wait.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=/dev/null
. scripts/lab-timeout.sh
# shellcheck source=/dev/null
. scripts/lab-zot-login.sh
lab_timeout_init

KUBECONFIG="${KUBECONFIG:-$HOME/.talos/pn55/kubeconfig}"
registry=zot.home.laenen.ai/agent-runtime
tag=lab-l0
fc_version=v1.15.0
fc_sha256=00cadf7f21e709e939dc0c8d16e2d2ce7b975a62bec6c50f74b421cc8ab3cab4
kernel_version=6.1.155
work="$PWD/build/lab"
context="$work/context"
downloads="$work/downloads"
mkdir -p "$context" "$downloads" "$work/meta" "$work/results" "$work/base-context"

case "${1:-}" in
  "") ;;
  *) echo "usage: scripts/lab-build-push.sh" >&2; exit 2 ;;
esac
if [ ! -s "$KUBECONFIG" ]; then
  echo "lab build: kubeconfig is missing" >&2
  exit 1
fi
for tool in docker curl tar jq sha256sum kubectl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "lab build: $tool is required" >&2; exit 1; }
done
kube=(kubectl --kubeconfig "$KUBECONFIG" --request-timeout=20s)
buildx=(env KUBECONFIG="$KUBECONFIG" docker buildx build --builder pn55-lab --platform linux/amd64)

logged_in=0
cleanup() {
  if [ "$logged_in" -eq 1 ]; then
    lab_run 30s docker logout zot.home.laenen.ai >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# The product manifest creates the only namespace this procedure may touch.
lab_run 60s "${kube[@]}" apply -f deploy/k8s/sandboxd/namespace.yaml
buildkit_image=moby/buildkit:buildx-stable-1@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c
config_signature="$(sha256sum deploy/k8s/sandboxd/buildkitd.toml | awk '{print $1}')"
buildx_stamp="$work/applied-buildkit-config.sha256"
applied_signature=""
if [ -f "$buildx_stamp" ]; then
  applied_signature="$(cat "$buildx_stamp")"
fi
if [ "$applied_signature" != "$config_signature" ] || \
  ! lab_run 2m env KUBECONFIG="$KUBECONFIG" docker buildx inspect pn55-lab --bootstrap >/dev/null 2>&1; then
  # Replace only this task's dedicated builder when its mirror configuration
  # changes. Resource and placement drift is checked separately below.
  lab_run 60s env KUBECONFIG="$KUBECONFIG" docker buildx rm --force pn55-lab >/dev/null 2>&1 || true
  # buildx 0.38.1 picks the rootless image whenever the rootless key exists,
  # even when its value is false, unless image is explicitly set.
  lab_run 2m env KUBECONFIG="$KUBECONFIG" docker buildx create \
    --name pn55-lab \
    --driver kubernetes \
    --buildkitd-config deploy/k8s/sandboxd/buildkitd.toml --bootstrap \
    --driver-opt "image=$buildkit_image" \
    --driver-opt namespace=sandboxd-lab,replicas=1,rootless=false,nodeselector=kin.sandbox=true,requests.cpu=500m,requests.memory=2Gi,limits.cpu=4,limits.memory=8Gi
fi

lab_run 30s "${kube[@]}" -n sandboxd-lab get deployment pn55-lab0 -o json > "$work/meta/buildkit.json"
jq -e --arg image "$buildkit_image" '
  .spec.replicas == 1 and
  .spec.template.spec.nodeSelector["kin.sandbox"] == "true" and
  (.spec.template.spec.containers | length == 1) and
  .spec.template.spec.containers[0].image == $image and
  .spec.template.spec.containers[0].securityContext.privileged == true and
  .spec.template.spec.containers[0].resources.requests.cpu == "500m" and
  .spec.template.spec.containers[0].resources.requests.memory == "2Gi" and
  .spec.template.spec.containers[0].resources.limits.cpu == "4" and
  .spec.template.spec.containers[0].resources.limits.memory == "8Gi"
' "$work/meta/buildkit.json" >/dev/null || {
  echo 'lab build: pn55-lab builder does not match the required rootful amd64 node configuration' >&2
  exit 1
}
printf '%s\n' "$config_signature" > "$buildx_stamp"

# Compile the unchanged daemon, driver and tests natively in BuildKit. The
# artifact export is a file transfer, never an execution on this Mac.
lab_run 30m "${buildx[@]}" \
  --target artifacts --output "type=local,dest=$context" \
  -f deploy/k8s/sandboxd/Dockerfile .

kernel="$downloads/vmlinux-${kernel_version}-x86_64"
if [ ! -s "$kernel" ]; then
  lab_run 20m bash images/fetch-kernel.sh x86_64
  cp "build/kernels/vmlinux-${kernel_version}-x86_64" "$kernel"
fi
kernel_sum="$(awk '$1 == "x86_64" {print $2}' images/kernel.sha256)"
echo "$kernel_sum  $kernel" | sha256sum -c -
cp "$kernel" "$context/vmlinux"

# Verify the release archive before extracting either executable. Execution is
# reserved for the amd64 KVM node.
archive="$downloads/firecracker-${fc_version}-x86_64.tgz"
if [ ! -s "$archive" ]; then
  lab_run 20m curl -fsSL --connect-timeout 15 --max-time 1080 \
    "https://github.com/firecracker-microvm/firecracker/releases/download/${fc_version}/firecracker-${fc_version}-x86_64.tgz" \
    -o "$archive.tmp"
  mv "$archive.tmp" "$archive"
fi
echo "$fc_sha256  $archive" | sha256sum -c -
release_dir="$downloads/release-${fc_version}-x86_64"
if [ ! -x "$release_dir/firecracker-${fc_version}-x86_64" ]; then
  tar -xzf "$archive" -C "$downloads"
fi
install -m 0755 "$release_dir/firecracker-${fc_version}-x86_64" "$context/firecracker"
install -m 0755 "$release_dir/jailer-${fc_version}-x86_64" "$context/jailer"

cp images/base/Dockerfile images/base/requirements.txt images/base/envd-init images/base/tools.md "$work/base-context/"
cp "$context/envd" "$work/base-context/envd"

# Credentials are supplied only when pushing begins, through stdin, and are
# removed from the local Docker configuration on every exit path.
lab_zot_login "$HOME/.talos/pn55/zot-admin-password"
logged_in=1

lab_run 60m "${buildx[@]}" --build-arg ENVD=envd \
  -f "$work/base-context/Dockerfile" -t "$registry/sandboxd-base:$tag" --push \
  --metadata-file "$work/meta/sandboxd-base.json" "$work/base-context"
base_digest="$(jq -r '."containerimage.digest"' "$work/meta/sandboxd-base.json")"
case "$base_digest" in sha256:*) ;; *) echo "lab build: invalid base image digest" >&2; exit 1 ;; esac
base_ref="$registry/sandboxd-base:$tag@$base_digest"

lab_run 45m "${buildx[@]}" --build-arg "BASE_IMAGE=$base_ref" \
  -f deploy/k8s/sandboxd/images.Dockerfile -t "$registry/sandboxd-images:$tag" --push \
  --metadata-file "$work/meta/sandboxd-images.json" .
lab_run 30m "${buildx[@]}" \
  -f deploy/k8s/sandboxd/Dockerfile -t "$registry/sandboxd:$tag" --push \
  --metadata-file "$work/meta/sandboxd.json" .
lab_run 10m "${buildx[@]}" \
  -f deploy/k8s/sandboxd/nats.Dockerfile -t "$registry/nats:$tag" --push \
  --metadata-file "$work/meta/nats.json" deploy/k8s/sandboxd
lab_run 30m "${buildx[@]}" --target finalize-measure \
  -f deploy/k8s/sandboxd/Dockerfile -t "$registry/finalize-measure:$tag" --push \
  --metadata-file "$work/meta/finalize-measure.json" .

sandboxd_digest="$(jq -r '."containerimage.digest"' "$work/meta/sandboxd.json")"
images_digest="$(jq -r '."containerimage.digest"' "$work/meta/sandboxd-images.json")"
nats_digest="$(jq -r '."containerimage.digest"' "$work/meta/nats.json")"
finalize_measure_digest="$(jq -r '."containerimage.digest"' "$work/meta/finalize-measure.json")"
for digest in "$sandboxd_digest" "$images_digest" "$nats_digest" "$finalize_measure_digest"; do
  case "$digest" in sha256:*) ;; *) echo "lab build: invalid image digest metadata" >&2; exit 1 ;; esac
done
kustomization_tmp="$work/kustomization.yaml"
cat > "$kustomization_tmp" <<EOF
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: sandboxd-lab
resources:
  - namespace.yaml
  - service.yaml
  - nats-statefulset.yaml
  - sandboxd-daemonset.yaml
  - test-driver-job.yaml
  - finalize-measure-job.yaml
configMapGenerator:
  - name: nats-config
    files:
      - nats.conf
generatorOptions:
  disableNameSuffixHash: true
images:
  - name: $registry/sandboxd:$tag
    digest: $sandboxd_digest
  - name: $registry/sandboxd-images:$tag
    digest: $images_digest
  - name: $registry/nats:2.15.3-alpine
    digest: $nats_digest
  - name: $registry/finalize-measure:$tag
    digest: $finalize_measure_digest
EOF
mv "$kustomization_tmp" deploy/k8s/sandboxd/kustomization.yaml
cat > "$work/image-digests.env" <<EOF
SANDBOXD_BASE_IMAGE=$base_ref
SANDBOXD_IMAGE=$registry/sandboxd:$tag@$sandboxd_digest
SANDBOXD_IMAGES_IMAGE=$registry/sandboxd-images:$tag@$images_digest
NATS_IMAGE=$registry/nats:$tag@$nats_digest
FINALIZE_MEASURE_IMAGE=$registry/finalize-measure:$tag@$finalize_measure_digest
EOF
chmod 0644 "$work/image-digests.env"
cat "$work/image-digests.env"
