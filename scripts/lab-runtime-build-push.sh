#!/usr/bin/env bash
# Build the runtime lab's linux/amd64 images natively on pn55 through the
# shared pn55-lab BuildKit builder, push them to Zot, and pin their digests in
# deploy/k8s/agent-runtime-lab/kustomization.yaml. The Mac only prepares
# verified input artifacts; it never runs an emulated binary or takes the
# heavy slot for a cluster build or network wait.
#
# Images: the four server images (runtime, apigw, toolsd, toolgw), the lab-ops
# image (artctl + curl for the one-shot Jobs) and the republished pinned
# Restate 1.8.1.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=/dev/null
. scripts/lab-timeout.sh
# shellcheck source=/dev/null
. scripts/lab-zot-login.sh
lab_timeout_init

KUBECONFIG="${KUBECONFIG:-$HOME/.talos/pn55/kubeconfig}"
registry=zot.home.laenen.ai/agent-runtime
tag=lab-r0
work="$PWD/build/lab"
manifests="deploy/k8s/agent-runtime-lab"
mkdir -p "$work/meta"

if [ ! -s "$KUBECONFIG" ]; then
  echo "lab runtime build: kubeconfig is missing" >&2
  exit 1
fi
for tool in docker jq kubectl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "lab runtime build: $tool is required" >&2; exit 1; }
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

# The shared builder and its namespace are reconciled exactly the way
# scripts/lab-build-push.sh does; both scripts stamp the same signature so the
# builder configuration can never drift between them.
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
  echo 'lab runtime build: pn55-lab builder does not match the required rootful amd64 node configuration' >&2
  exit 1
}
printf '%s\n' "$config_signature" > "$buildx_stamp"

# Credentials are supplied only when pushing begins, through stdin, and are
# removed from the local Docker configuration on every exit path.
lab_zot_login "$HOME/.talos/pn55/zot-admin-password"
logged_in=1

lab_run 30m "${buildx[@]}" --target runtime-image \
  -f "$manifests/server.Dockerfile" -t "$registry/runtime:$tag" --push \
  --metadata-file "$work/meta/runtime.json" .
lab_run 30m "${buildx[@]}" --target apigw-image \
  -f "$manifests/server.Dockerfile" -t "$registry/apigw:$tag" --push \
  --metadata-file "$work/meta/apigw.json" .
lab_run 30m "${buildx[@]}" --target toolsd-image \
  -f "$manifests/server.Dockerfile" -t "$registry/toolsd:$tag" --push \
  --metadata-file "$work/meta/toolsd.json" .
lab_run 30m "${buildx[@]}" --target toolgw-image \
  -f "$manifests/server.Dockerfile" -t "$registry/toolgw:$tag" --push \
  --metadata-file "$work/meta/toolgw.json" .
lab_run 30m "${buildx[@]}" --target ops-image \
  -f "$manifests/server.Dockerfile" -t "$registry/lab-ops:$tag" --push \
  --metadata-file "$work/meta/lab-ops.json" .
lab_run 10m "${buildx[@]}" \
  -f "$manifests/restate.Dockerfile" -t "$registry/restate:1.8.1" --push \
  --metadata-file "$work/meta/restate.json" "$manifests"

runtime_digest="$(jq -r '."containerimage.digest"' "$work/meta/runtime.json")"
apigw_digest="$(jq -r '."containerimage.digest"' "$work/meta/apigw.json")"
toolsd_digest="$(jq -r '."containerimage.digest"' "$work/meta/toolsd.json")"
toolgw_digest="$(jq -r '."containerimage.digest"' "$work/meta/toolgw.json")"
ops_digest="$(jq -r '."containerimage.digest"' "$work/meta/lab-ops.json")"
restate_digest="$(jq -r '."containerimage.digest"' "$work/meta/restate.json")"
for digest in "$runtime_digest" "$apigw_digest" "$toolsd_digest" "$toolgw_digest" "$ops_digest" "$restate_digest"; do
  case "$digest" in sha256:*) ;; *) echo "lab runtime build: invalid image digest metadata" >&2; exit 1 ;; esac
done

# Rewrite only the digest pins: everything above the images: block is the
# committed, reviewable kustomization and is never touched here.
kustomization="$manifests/kustomization.yaml"
kustomization_tmp="$work/kustomization.yaml"
awk '/^images:/{exit} {print}' "$kustomization" > "$kustomization_tmp"
cat >> "$kustomization_tmp" <<EOF
images:
  - name: $registry/runtime:$tag
    digest: $runtime_digest
  - name: $registry/apigw:$tag
    digest: $apigw_digest
  - name: $registry/toolsd:$tag
    digest: $toolsd_digest
  - name: $registry/toolgw:$tag
    digest: $toolgw_digest
  - name: $registry/lab-ops:$tag
    digest: $ops_digest
  - name: $registry/restate:1.8.1
    digest: $restate_digest
EOF
mv "$kustomization_tmp" "$kustomization"

cat > "$work/runtime-image-digests.env" <<EOF
RUNTIME_IMAGE=$registry/runtime:$tag@$runtime_digest
APIGW_IMAGE=$registry/apigw:$tag@$apigw_digest
TOOLSD_IMAGE=$registry/toolsd:$tag@$toolsd_digest
TOOLGW_IMAGE=$registry/toolgw:$tag@$toolgw_digest
LAB_OPS_IMAGE=$registry/lab-ops:$tag@$ops_digest
RESTATE_IMAGE=$registry/restate:1.8.1@$restate_digest
EOF
chmod 0644 "$work/runtime-image-digests.env"
cat "$work/runtime-image-digests.env"
