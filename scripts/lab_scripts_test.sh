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
  '--push'; do
  require_literal "$build" "$text"
done
require_literal scripts/lab-zot-login.sh 'docker login zot.home.laenen.ai -u admin --password-stdin'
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
measure_job=deploy/k8s/sandboxd/finalize-measure-job.yaml
measure=scripts/lab-finalize-measure.sh
# The in-cluster measurement must opt into remote mode explicitly; the Job's
# own manifest pins the opt-in so a rebuilt image cannot silently measure
# against an in-process server.
require_literal "$measure_job" 'name: AR_FINALIZE_MEASURE_REMOTE'
require_literal "$measure_job" 'value: "1"'
# The suite must not follow an inherited KUBECONFIG: the pn55 path is always
# passed explicitly and the variable is unset, so no stray kubeconfig can
# redirect a single kubectl call.
# shellcheck disable=SC2016
for text in 'lab_timeout_init' '--request-timeout=20s' 'namespace=sandboxd-lab' \
  'unset KUBECONFIG' 'lab_kubeconfig="$HOME/.talos/pn55/kubeconfig"' \
  '--kubeconfig "$lab_kubeconfig"' \
  'trap cleanup_signal INT TERM' 'trap cleanup_job EXIT'; do
  require_literal "$measure" "$text"
done
# shellcheck disable=SC2016
forbid_literal "$measure" 'KUBECONFIG="${KUBECONFIG:-'
# Each 500 MiB finalize leaves ~524 MiB of ws chunks plus ~524 MiB of staged
# chunks purging on the single-node lab NATS; the next run's publish burst
# can overflow the server's internal ingest queue (its log then says
# "Dropping messages due to excessive stream ingest rate") and the read-back
# verification correctly fails that run. The suite must wait out the drain.
for text in 'lab_run 60s sleep 30' 'lab_run 90s sleep 60'; do
  require_literal "$measure" "$text"
done
require_literal "$measure_job" 'automountServiceAccountToken: false'
require_literal "$measure_job" 'runAsNonRoot: true'
require_literal "$measure_job" 'name: nats-accounts'
require_literal "$measure_job" 'key: NATS_RUNTIME_PASSWORD'
for text in 'privileged: true' 'hostPath' 'key: NATS_RUNTIME_KEYS_PASSWORD'; do
  forbid_literal "$measure_job" "$text"
done

# shellcheck disable=SC2016
initial_apply="$(grep -nF 'lab_run 60s "${kube[@]}" apply -f "$work/rendered/manifests.yaml"' scripts/lab-deploy.sh | head -n1 | cut -d: -f1)"
driver_delete="$(grep -nF 'delete job sandboxd-lab-driver' scripts/lab-deploy.sh | head -n1 | cut -d: -f1)"
# The finalize-measure grep runs against a line that may legitimately be
# absent (that is the violation being probed), so unlike the two greps above
# it tolerates grep's status-1 under set -e and pipefail.
# shellcheck disable=SC2016
measure_delete="$({ grep -nF 'delete job finalize-measure' scripts/lab-deploy.sh || true; } | head -n1 | cut -d: -f1)"
if [ -z "$initial_apply" ] || [ -z "$driver_delete" ] || [ "$driver_delete" -ge "$initial_apply" ]; then
  err 'deploy must delete the completed immutable driver Job before its first full apply'
fi
if [ -z "$measure_delete" ] || [ "$measure_delete" -ge "$initial_apply" ]; then
  err 'deploy must delete the completed immutable finalize-measure Job before its first full apply'
fi

initializer=deploy/k8s/sandboxd/images-entrypoint.sh
require_literal "$initializer" "tmp=\"\$destination.\$\$\""
require_literal "$initializer" "trap 'rm -f \"\$tmp\"' EXIT HUP INT TERM"

test_work="$(mktemp -d "${TMPDIR:-/tmp}/sandboxd-lab-scripts-test.XXXXXX")"
trap 'rm -rf "$test_work"' EXIT
if ! kubectl kustomize deploy/k8s/sandboxd > "$test_work/rendered.yaml"; then
  err 'could not render the lab manifests'
elif ! mise exec -- go run ./scripts/labguards manifest "$test_work/rendered.yaml" deploy/k8s/sandboxd; then
  err 'raw or rendered lab manifests violate their structural invariants'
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
# The lab measures single-object finalize bursts of 500 MiB; the server's
# default 128 MiB per-stream ingest queue drops such a burst whenever the
# encrypted file store drains slower than the publisher. The lab NATS must
# size the queue to cover one whole burst (bounded by the pod's memory
# limit), or the measurement fails runs the server silently truncated.
require_literal deploy/k8s/sandboxd/nats.conf 'max_buffered_size: 640M'
# shellcheck disable=SC2016
require_literal deploy/k8s/sandboxd/nats.conf '"$JS.API.DIRECT.GET.KV_sandbox_nodes.$KV.sandbox_nodes.dev-1"'
# shellcheck disable=SC2016
forbid_literal "$manifest" 'key: NATS_RUNTIME_PASSWORD'
if grep -Fq 'key: OTEL_EXPORTER_OTLP_HEADERS' "$manifest"; then
  err 'the optional Secret must use envFrom; an env key reference would make it mandatory'
fi

require_literal scripts/lab-zot-login.sh 'set +x'
# shellcheck disable=SC2016
require_literal scripts/lab-zot-login.sh '--password-stdin < "$password_file"'
login_xtrace="$(sed '/docker login/q' scripts/lab-zot-login.sh | \
  grep -E 'set[[:space:]]+-x|set[[:space:]]+-o[[:space:]]+xtrace' || true)"
if [ -n "$login_xtrace" ]; then
  err "xtrace is enabled in the Zot login region: $login_xtrace"
fi

login_bin="$test_work/bin"
mkdir -p "$login_bin"
cat > "$login_bin/docker" <<'EOF'
#!/usr/bin/env bash
printf 'argv:'
printf ' <%s>' "$@"
printf '\n'
env
EOF
chmod 700 "$login_bin/docker"
login_password='zot-login-test-password-7f42c918'
printf '%s' "$login_password" > "$test_work/zot-password"
cat > "$test_work/login-test.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
. scripts/lab-timeout.sh
lab_timeout_init
. scripts/lab-zot-login.sh
set -x
lab_zot_login "$1"
EOF
set +e
login_output="$(/usr/bin/env -i PATH="$login_bin:$PATH" LAB_LOGIN_TEST_ENV=present \
  bash "$test_work/login-test.sh" "$test_work/zot-password" 2>&1)"
login_status=$?
set -e
if [ "$login_status" -ne 0 ]; then
  err "Zot login helper failed with status $login_status: $login_output"
fi
case "$login_output" in
  *"$login_password"*) err 'Zot password appeared in docker argv, environment or xtrace output' ;;
esac
case "$login_output" in
  *'<login> <zot.home.laenen.ai> <-u> <admin> <--password-stdin>'*) ;;
  *) err "Zot login did not use docker --password-stdin: $login_output" ;;
esac

if ! mise exec -- go run ./scripts/labguards commands \
  scripts/lab-build-push.sh scripts/lab-deploy.sh scripts/lab-baseline.sh scripts/lab-zot-login.sh \
  scripts/lab-finalize-measure.sh; then
  err 'a kubectl, docker or buildx invocation lacks its own timeout'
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
