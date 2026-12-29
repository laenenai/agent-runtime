#!/usr/bin/env bash
# Build apphost's static linux/amd64 lab image on the shared PN55 BuildKit
# builder, push it to Zot through --password-stdin authentication, and rewrite
# only its digest pin in the apphost-lab kustomization. This script never
# creates or reconfigures the builder, the cluster namespace or any Secret.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=/dev/null
. scripts/lab-timeout.sh
# shellcheck source=/dev/null
. scripts/lab-zot-login.sh
lab_timeout_init

KUBECONFIG="${KUBECONFIG:-$HOME/.talos/pn55/apphost-deployer.kubeconfig}"
# The shared in-cluster builder belongs to the runtime lab, not apphost-lab.
# Keep builder traffic on that existing identity and configuration path.
runtime_kubeconfig="${RUNTIME_KUBECONFIG:-$HOME/.talos/pn55/kubeconfig}"
registry=zot.home.laenen.ai/agent-runtime
tag=lab-r1
work="$PWD/build/lab/apphost"
manifests=deploy/k8s/apphost-lab
mkdir -p "$work/meta"

if [ ! -s "$KUBECONFIG" ]; then
  echo "lab apphost build: apphost deployer kubeconfig is missing" >&2
  exit 1
fi
if [ ! -s "$runtime_kubeconfig" ]; then
  echo "lab apphost build: runtime builder kubeconfig is missing" >&2
  exit 1
fi
for tool in docker jq kubectl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "lab apphost build: $tool is required" >&2; exit 1; }
done
kube=(kubectl --kubeconfig "$runtime_kubeconfig" --request-timeout=20s)
buildx=(env KUBECONFIG="$runtime_kubeconfig" docker buildx build --builder pn55-lab --platform linux/amd64)

logged_in=0
cleanup() {
  if [ "$logged_in" -eq 1 ]; then
    lab_run 30s docker logout zot.home.laenen.ai >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# The shared builder belongs to scripts/lab-build-push.sh. Use it read-only and
# refuse to substitute a local, emulated or different-configuration builder.
if ! lab_run 2m env KUBECONFIG="$runtime_kubeconfig" docker buildx inspect pn55-lab >/dev/null 2>&1; then
  echo 'lab apphost build: run scripts/lab-build-push.sh first (it owns the builder)' >&2
  exit 1
fi
buildkit_image=moby/buildkit:buildx-stable-1@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c
lab_run 30s "${kube[@]}" -n sandboxd-lab get deployment pn55-lab0 -o json > "$work/meta/buildkit.json"
jq -e --arg image "$buildkit_image" '
  .spec.replicas == 1 and
  .status.readyReplicas == 1 and
  .spec.template.spec.nodeSelector["kin.sandbox"] == "true" and
  (.spec.template.spec.containers | length == 1) and
  .spec.template.spec.containers[0].image == $image and
  .spec.template.spec.containers[0].securityContext.privileged == true and
  .spec.template.spec.containers[0].resources.requests.cpu == "500m" and
  .spec.template.spec.containers[0].resources.requests.memory == "2Gi" and
  .spec.template.spec.containers[0].resources.limits.cpu == "4" and
  .spec.template.spec.containers[0].resources.limits.memory == "8Gi"
' "$work/meta/buildkit.json" >/dev/null || {
  echo 'lab apphost build: run scripts/lab-build-push.sh first (it owns the builder)' >&2
  exit 1
}

lab_zot_login "$HOME/.talos/pn55/zot-admin-password"
logged_in=1
lab_run 30m "${buildx[@]}" \
  -f "$manifests/apphost.Dockerfile" -t "$registry/apphost:$tag" --push \
  --metadata-file "$work/meta/apphost.json" .

digest="$(jq -r '."containerimage.digest"' "$work/meta/apphost.json")"
case "$digest" in
  sha256:*) ;;
  *) echo "lab apphost build: invalid image digest metadata" >&2; exit 1 ;;
esac
if [ "${#digest}" -ne 71 ]; then
  echo "lab apphost build: invalid image digest metadata" >&2
  exit 1
fi

kustomization="$manifests/kustomization.yaml"
kustomization_tmp="$work/kustomization.yaml"
awk '/^images:/{exit} {print}' "$kustomization" > "$kustomization_tmp"
cat >> "$kustomization_tmp" <<EOF
images:
  - name: $registry/apphost:$tag
    digest: $digest
EOF
mv "$kustomization_tmp" "$kustomization"

cat > "$work/apphost-image-digests.env" <<EOF
APPHOST_IMAGE=$registry/apphost:$tag@$digest
EOF
chmod 0644 "$work/apphost-image-digests.env"
cat "$work/apphost-image-digests.env"
