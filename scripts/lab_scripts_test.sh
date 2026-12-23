#!/usr/bin/env bash
# Guards the pn55 lab's cluster-native, bounded build and deployment procedure.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

fail=0
err() {
  echo "FAIL: $*" >&2
  fail=1
}
require_literal() {
  local file="$1" text="$2"
  if ! grep -Fq -- "$text" "$file"; then
    err "$file does not contain: $text"
  fi
}
forbid_literal() {
  local file="$1" text="$2"
  if grep -Fq -- "$text" "$file"; then
    err "$file must not contain: $text"
  fi
}

build=scripts/lab-build-push.sh
for text in \
  'apply -f deploy/k8s/sandboxd/namespace.yaml' \
  '--driver kubernetes' \
  '--name pn55-lab' \
  'namespace=sandboxd-lab' \
  'rootless=false' \
  'image=moby/buildkit:buildx-stable-1@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c' \
  'nodeselector=kin.sandbox=true' \
  'limits.cpu=4' \
  'limits.memory=8Gi' \
  '--builder pn55-lab' \
  'docker buildx inspect pn55-lab --bootstrap' \
  '--push' \
  'docker login zot.home.laenen.ai -u admin --password-stdin'; do
  require_literal "$build" "$text"
done
for text in 'heavy-lock.sh' 'heavy_acquire' 'docker push' '--load'; do
  forbid_literal "$build" "$text"
done

for file in scripts/lab-deploy.sh scripts/lab-baseline.sh; do
  require_literal "$file" 'lab_timeout_init'
  require_literal "$file" '--request-timeout=20s'
done
require_literal scripts/lab-deploy.sh "printf '%s' \"\$(openssl rand -hex 32)\" > \"\$secret_work/\$key\""
require_literal scripts/lab-deploy.sh "printf 'k%s' \"\$(openssl rand -hex 32)\" > \"\$secret_work/JS_KEY\""
require_literal "$build" 'lab_timeout_init'
require_literal "$build" '--buildkitd-config deploy/k8s/sandboxd/buildkitd.toml'
require_literal "$build" 'get deployment pn55-lab0 -o json'
require_literal "$build" 'applied-buildkit-config.sha256'
require_literal deploy/k8s/sandboxd/buildkitd.toml 'mirrors = ["zot.home.laenen.ai/docker.io"]'
require_literal deploy/k8s/sandboxd/buildkitd.toml 'mirrors = ["zot.home.laenen.ai/ghcr.io"]'
require_literal deploy/k8s/sandboxd/buildkitd.toml 'mirrors = ["zot.home.laenen.ai/registry.k8s.io"]'
require_literal deploy/k8s/sandboxd/buildkitd.toml 'mirrors = ["zot.home.laenen.ai/quay.io"]'
for file in scripts/lab-deploy.sh scripts/lab-baseline.sh; do
  require_literal "$file" 'get statefulset,daemonset,pods -o wide'
  forbid_literal "$file" 'get statefulset/nats daemonset/sandboxd pods'
done
# These fixtures assert literal shell syntax; expansion is intentional nowhere.
# shellcheck disable=SC2016
require_literal scripts/lab-baseline.sh 'if [ -n "$pod" ]; then'
require_literal scripts/lab-baseline.sh 'lab baseline: no driver pod found'
# shellcheck disable=SC2016
require_literal scripts/lab-baseline.sh 'lab_run 90s "${kube[@]}" -n "$namespace" delete job sandboxd-lab-driver --ignore-not-found --wait=true >/dev/null || phase=$?'
# shellcheck disable=SC2016
require_literal scripts/lab-baseline.sh 'lab_run 60s "${kube[@]}" create -f "$job_manifest" >/dev/null || phase=$?'
forbid_literal scripts/lab-baseline.sh 'patch job sandboxd-lab-driver'
forbid_literal scripts/lab-baseline.sh '/usr/local/bin/node.test'
require_literal scripts/lab-baseline.sh 'failed_stages=0'
require_literal scripts/lab-baseline.sh 'trap cleanup_driver INT TERM'
# shellcheck disable=SC2016
require_literal scripts/lab-baseline.sh 'exit "$failed_stages"'
require_literal deploy/k8s/sandboxd/test-driver-job.yaml 'terminationGracePeriodSeconds: 90'

# shellcheck disable=SC2016
initial_apply="$(grep -nF 'lab_run 60s "${kube[@]}" apply -f "$work/rendered/manifests.yaml"' scripts/lab-deploy.sh | head -n1 | cut -d: -f1)"
driver_delete="$(grep -nF 'delete job sandboxd-lab-driver' scripts/lab-deploy.sh | head -n1 | cut -d: -f1)"
if [ -z "$initial_apply" ] || [ -z "$driver_delete" ] || [ "$driver_delete" -ge "$initial_apply" ]; then
  err 'deploy must delete the completed immutable driver Job before its first full apply'
fi

initializer=deploy/k8s/sandboxd/images-entrypoint.sh
require_literal "$initializer" "tmp=\"\$destination.\$\$\""
require_literal "$initializer" "trap 'rm -f \"\$tmp\"' EXIT HUP INT TERM"

configmap_namespace="$(kubectl kustomize deploy/k8s/sandboxd | awk '
  /^kind: ConfigMap$/ { generated = 1; ns = "" }
  generated && /^  namespace:/ { ns = $2 }
  generated && /^---$/ { print ns; found = 1; exit }
  END { if (generated && !found) print ns }
')"
if [ "$configmap_namespace" != sandboxd-lab ]; then
  err "generated NATS ConfigMap namespace = ${configmap_namespace:-unset}, want sandboxd-lab"
fi

manifest=deploy/k8s/sandboxd/sandboxd-daemonset.yaml
require_literal "$manifest" 'name: openobserve-otlp'
require_literal "$manifest" 'optional: true'
require_literal "$manifest" 'name: OTEL_EXPORTER_OTLP_ENDPOINT'
require_literal "$manifest" 'value: http://openobserve.openobserve.svc.cluster.local:5080/api/default'
require_literal "$manifest" 'name: OTEL_EXPORTER_OTLP_PROTOCOL'
require_literal "$manifest" 'value: http/protobuf'
require_literal "$manifest" 'value: readiness-dev-1'
require_literal "$manifest" 'key: NATS_READINESS_DEV_1_PASSWORD'
require_literal scripts/lab-deploy.sh 'READINESS_DEV_1'
require_literal scripts/lab-deploy.sh '--type=merge --patch-file=/dev/stdin'
require_literal scripts/lab-deploy.sh 'rollout restart statefulset/nats'
require_literal deploy/k8s/sandboxd/nats.conf 'user: readiness-dev-1'
# shellcheck disable=SC2016
require_literal deploy/k8s/sandboxd/nats.conf '"$JS.API.DIRECT.GET.KV_sandbox_nodes.$KV.sandbox_nodes.dev-1"'
# shellcheck disable=SC2016
forbid_literal "$manifest" 'key: NATS_RUNTIME_PASSWORD'
if grep -Fq 'key: OTEL_EXPORTER_OTLP_HEADERS' "$manifest"; then
  err 'the optional Secret must use envFrom; an env key reference would make it mandatory'
fi

# The timeout wrapper itself must return promptly with an explicit error. This
# fails when the helper is absent or when it only wraps commands cosmetically.
# shellcheck source=/dev/null
. scripts/lab-timeout.sh
lab_timeout_init
set +e
timeout_output="$(lab_run 1s sleep 10 2>&1)"
timeout_status=$?
set -e
if [ "$timeout_status" -ne 124 ]; then
  err "lab_run timeout status = $timeout_status, want 124 (output: $timeout_output)"
fi
case "$timeout_output" in
  *'timed out after 1s: sleep'*) ;;
  *) err "lab_run did not report a clear timeout: $timeout_output" ;;
esac

if ((fail)); then
  exit 1
fi
echo "lab_scripts_test: ok"
