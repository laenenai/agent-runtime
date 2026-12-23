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
  'nodeselector=kin.sandbox=true' \
  'limits.cpu=4' \
  'limits.memory=8Gi' \
  '--builder pn55-lab' \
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
require_literal "$build" 'lab_timeout_init'

manifest=deploy/k8s/sandboxd/sandboxd-daemonset.yaml
require_literal "$manifest" 'name: openobserve-otlp'
require_literal "$manifest" 'optional: true'
require_literal "$manifest" 'name: OTEL_EXPORTER_OTLP_ENDPOINT'
require_literal "$manifest" 'value: http://openobserve.openobserve.svc.cluster.local:5080/api/default'
require_literal "$manifest" 'name: OTEL_EXPORTER_OTLP_PROTOCOL'
require_literal "$manifest" 'value: http/protobuf'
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
