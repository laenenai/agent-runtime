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

# ---------------------------------------------------------------- runtime lab
runtime_lab_dir=deploy/k8s/agent-runtime-lab
runtime_build=scripts/lab-runtime-build-push.sh
runtime_deploy=scripts/lab-runtime-deploy.sh
runtime_lab_manifest="$test_work/runtime-lab-rendered.yaml"
if ! kubectl kustomize "$runtime_lab_dir" > "$runtime_lab_manifest"; then
  err 'could not render the runtime-lab manifests'
else
  guard_out="$test_work/runtime-lab-guard.out"
  if mise exec -- go run ./scripts/labguards manifest "$runtime_lab_manifest" "$runtime_lab_dir" > "$guard_out" 2>&1; then
    # A passing guard means real digests are committed: nothing more to probe.
    :
  elif [ -s build/lab/runtime-image-digests.env ]; then
    err 'raw or rendered runtime-lab manifests violate their structural invariants while build state exists'
  else
    # Before the first build the committed kustomization holds placeholders:
    # the guard must refuse them, and every violation must be an undigested
    # image (the trailing "exit status 1" is go run's own trailer, not a
    # violation). Anything else is a real violation.
    digest_lines="$(grep 'image is not digest-pinned' "$guard_out" || true)"
    other_lines="$(grep -v 'image is not digest-pinned' "$guard_out" | grep -v '^exit status ' || true)"
    if [ -z "$digest_lines" ] || [ -n "$other_lines" ]; then
      err 'raw or rendered runtime-lab manifests violate invariants beyond the unbuilt placeholder digests'
    fi
  fi
fi

# The textual bans cover the generator inputs and the kustomization, which the
# guard's object audit never parses as raw files. openobserve-otlp is not
# banned here: the manifests consume the homelab-owned Secret through envFrom
# (the guard's env-only allow-list is what holds that line); the scripts
# below are what must never name it.
while IFS= read -r file; do
  # Comment lines are stripped first: the bans are about references and
  # values, and the manifests legitimately explain the ban in comments.
  for text in 'OPENBAO_TOKEN' 'DEV_AUTH' ':latest' 'namespace: sandboxd-lab' 'LITELLM_API_KEY' 'MCP_GATEWAY_URL' 'MCP_TARGETS'; do
    if grep -v '^[[:space:]]*#' "$file" | grep -Fq -- "$text"; then
      err "$file must not contain: $text"
    fi
  done
done < <(find "$runtime_lab_dir" -type f \( -name '*.yaml' -o -name '*.yml' \) ! -path '*/skills/*')

# The vendored skills must be byte-for-byte copies of the examples; a drift is
# a stale ConfigMap, so refresh the copy consciously.
while IFS= read -r pair; do
  [ -n "$pair" ] || continue
  from="${pair%%=*}"
  to="${pair#*=}"
  if ! cmp -s "skills/examples/$from" "$runtime_lab_dir/skills/$to"; then
    err "$runtime_lab_dir/skills/$to differs from skills/examples/$from; refresh the vendored copy"
  fi
done <<'EOF'
html-report/SKILL.md=html-report/SKILL.md
html-report/assets/report.html.j2=html-report/assets/report.html.j2
data-analyst/SKILL.md=data-analyst/SKILL.md
data-analyst/scripts/profile.py=data-analyst/scripts/profile.py
doc-converter/SKILL.md=doc-converter/SKILL.md
doc-converter/scripts/convert.py=doc-converter/scripts/convert.py
pdf-translate/SKILL.md=pdf-translate/SKILL.md
pdf-translate/scripts/assemble.py=pdf-translate/scripts/assemble.py
pdf-translate/scripts/pdf2md.py=pdf-translate/scripts/pdf2md.py
EOF

# The LoadBalancer address lives in exactly one file: the kustomize patch.
lb_ip_files="$(grep -rlF '192.168.10.253' "$runtime_lab_dir" || true)"
if [ "$lb_ip_files" != "$runtime_lab_dir/apigw-lb-ip.patch.yaml" ]; then
  err 'the LoadBalancer IP must appear in exactly one file: apigw-lb-ip.patch.yaml'
fi

# The PN55's LoadBalancer IPs come from Cilium LB-IPAM: the patch claims the
# address by annotation only — spec.loadBalancerIP is deprecated and must not
# come back — and pins externalTrafficPolicy.
for text in \
  'namespace: agent-runtime-lab' \
  'lbipam.cilium.io/ips: "192.168.10.253"' \
  'externalTrafficPolicy: Cluster' \
  'one place the address appears'; do
  require_literal "$runtime_lab_dir/apigw-lb-ip.patch.yaml" "$text"
done
forbid_literal "$runtime_lab_dir/apigw-lb-ip.patch.yaml" 'loadBalancerIP'

# The input age identity: one Secret (input-age-identity), staged 0600 by the
# existing stage init containers into both worker pods at the same path,
# with INPUT_AGE_IDENTITY_FILE naming it. The runtime publishes the
# recipient at /.well-known/age-recipient and apigw opens the inputs the app
# encrypted to that recipient, so both must read one identity, never
# per-process ephemerals; the labguards positive audit holds the rendered
# stream to it, and these pins hold the committed staging lines to it.
for file in "$runtime_lab_dir/runtime-deployment.yaml" "$runtime_lab_dir/apigw-deployment.yaml"; do
  for text in \
    'install -m 0600 /secrets/age/input-age-identity.key /etc/agent-runtime/keys/input-age-identity.key' \
    'name: INPUT_AGE_IDENTITY_FILE' \
    'value: /etc/agent-runtime/keys/input-age-identity.key' \
    'secretName: input-age-identity'; do
    require_literal "$file" "$text"
  done
done

# The builder is scripts/lab-build-push.sh's, and this script uses it strictly
# read-only: no Namespace apply, no buildx create/rm, no --bootstrap.
for text in \
  'lab_timeout_init' \
  '--builder pn55-lab' \
  '--platform linux/amd64' \
  'image=moby/buildkit:buildx-stable-1@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c' \
  'docker buildx inspect pn55-lab' \
  'run scripts/lab-build-push.sh first (it owns the builder)' \
  'get deployment pn55-lab0 -o json' \
  '--target runtime-image' \
  '--target apigw-image' \
  '--target toolsd-image' \
  '--target toolgw-image' \
  '--target ops-image' \
  '-f "$manifests/restate.Dockerfile" -t "$registry/restate:1.8.1"' \
  'runtime-image-digests.env' \
  'RUNTIME_IMAGE=' \
  'APIGW_IMAGE=' \
  'TOOLSD_IMAGE=' \
  'TOOLGW_IMAGE=' \
  'LAB_OPS_IMAGE=' \
  'RESTATE_IMAGE=' \
  '/^images:/{exit} {print}' \
  '--push'; do
  require_literal "$runtime_build" "$text"
done
for text in 'heavy-lock.sh' 'heavy_acquire' 'docker push' '--load' 'docker pull' '--from-literal' \
  'apply -f deploy/k8s/sandboxd/namespace.yaml' 'buildx create' 'buildx rm' '--bootstrap'; do
  forbid_literal "$runtime_build" "$text"
done

# The deploy script: bounded steps, the pn55 kubeconfig, the derived NATS
# credentials through pipes, the deploy parameter, and the deploy order.
# shellcheck disable=SC2016
for text in \
  'lab_timeout_init' \
  '--request-timeout=20s' \
  'KUBECONFIG="${KUBECONFIG:-$HOME/.talos/pn55/kubeconfig}"' \
  'namespace=agent-runtime-lab' \
  'LITELLM_URL is required in the environment' \
  'create_secret litellm-config' \
  'get secret nats-tls -o json' \
  'name: "nats-ca", namespace: $ns' \
  'get secret nats-accounts -o json' \
  'name: "nats-accounts", namespace: $ns' \
  '"NATS_RUNTIME_PASSWORD", "NATS_RUNTIME_KEYS_PASSWORD", "NATS_RUNTIME_SKILLS_PASSWORD"' \
  '"NATS_APIGW_PASSWORD", "NATS_GATEWAY_KEYS_PASSWORD", "NATS_TOOLGW_PASSWORD"' \
  '"NATS_TOOLGW_KEYS_PASSWORD", "NATS_ARTCTL_PASSWORD", "NATS_ARTCTL_KEYS_PASSWORD"' \
  'run scripts/lab-runtime-build-push.sh first' \
  'mise exec -- go run ./scripts/labguards manifest' \
  'delete job "$job" --ignore-not-found --wait=true' \
  'rollout status statefulset/restate' \
  'rollout status deployment/runtime' \
  'rollout status deployment/toolsd' \
  'rollout status deployment/apigw' \
  'patch job "$1" --type=json' \
  'wait --for=condition=complete "job/$1" --timeout=120s' \
  'date -u +%Y-%m-%dT%H:%M:%SZ' \
  'apply -f "$rendered"' \
  'get statefulset,deployments,jobs,pods -o wide' \
  'subjectAltName = DNS:agent-runtime.home.laenen.ai' \
  'create_secret input-age-identity' \
  'lab_run 60s mise exec -- go run ./scripts/lab-age-keygen "$secret_work/input-age-identity.key"' \
  'reusing the existing' \
  'delete every member together to regenerate'; do
  require_literal "$runtime_deploy" "$text"
done
# The LiteLLM model key is never a deploy parameter: it lives in OpenBao
# (litellm_key_ref: model-keys/lab-app) and no script or manifest may carry
# LITELLM_API_KEY. A Secret value never travels in argv: --from-literal is
# banned outright, so every value reaches kubectl through a 0600 file in the
# trap-cleaned work dir.
# toolgw ships no objects in R0: no toolgw Deployment may come back silently
# (the rollout wait and the TOOLGW_IMAGE digest check would both break), and
# the runtime's MCP settings that pointed at it stay unset.
for text in 'OPENBAO_TOKEN' 'set -x' 'kubectl config' '-o yaml" | cat' 'delete namespace' 'apply -f deploy/k8s/agent-runtime-lab/namespace' 'openobserve-otlp' '--from-literal' 'LITELLM_API_KEY' 'rollout status deployment/toolgw' 'TOOLGW_IMAGE'; do
  forbid_literal "$runtime_deploy" "$text"
done
forbid_literal "$runtime_lab_dir/kustomization.yaml" 'toolgw-deployment'
# The issuer and operator pins are deploy-time values: placeholders are the
# committed form, and nothing may pre-fill them.
require_literal "$runtime_lab_dir/issuers.yaml" 'client_cert_sha256: "@LAB_APP_CLIENT_CERT_SHA256@"'
require_literal "$runtime_lab_dir/operators.yaml" 'client_cert_sha256: "@OPERATOR_CLIENT_CERT_SHA256@"'
require_literal "$runtime_lab_dir/kustomization.yaml" 'digest: sha256:build-first'
# No namespace object ships: the kustomization is the only place the namespace
# is named for the set.
for file in "$runtime_lab_dir"/[a-z]*.yaml; do
  case "$file" in
    */kustomization.yaml) continue ;;
  esac
  if grep -Fq 'kind: Namespace' "$file"; then
    err "$file must not contain: kind: Namespace"
  fi
done


manifest=deploy/k8s/sandboxd/sandboxd-daemonset.yaml
require_literal "$manifest" 'name: openobserve-otlp'
require_literal "$manifest" 'optional: true'
require_literal "$manifest" 'name: OTEL_EXPORTER_OTLP_ENDPOINT'
require_literal "$manifest" 'value: https://openobserve.home.laenen.ai/api/default'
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

# The identity generator itself: scripts/lab-age-keygen writes exactly one
# identity to the file it is given and prints nothing — the identity never
# reaches stdout, stderr, argv or a log — and every run must generate a
# fresh identity. This fails when the helper is absent, when it prints
# anything, when its file is not an age identity, or when two runs agree.
age_key="$test_work/input-age-identity.key"
age_err="$test_work/age-generator.err"
set +e
age_output="$(mise exec -- go run ./scripts/lab-age-keygen "$age_key" 2>"$age_err" </dev/null)"
age_status=$?
set -e
age_stderr="$(cat "$age_err")"
if [ "$age_status" -ne 0 ]; then
  err "the age identity generator failed with status $age_status"
fi
if [ -n "$age_output" ] || [ -n "$age_stderr" ]; then
  err 'the age identity generator printed something; it must be silent'
fi
if [ -s "$age_key" ]; then
  case "$(head -n1 "$age_key")" in
    AGE-SECRET-KEY-1*) ;;
    *) err 'the generated file is not an age identity' ;;
  esac
else
  err 'the age identity generator wrote no identity file'
fi
age_identity="$(cat "$age_key" 2>/dev/null || true)"
if [ -n "$age_identity" ]; then
  case "$age_output$age_stderr" in
    *"$age_identity"*) err 'the age identity generator printed the identity' ;;
  esac
fi
if ! mise exec -- go run ./scripts/lab-age-keygen "$test_work/age-identity-second.key" >/dev/null 2>&1; then
  err 'the second age identity generation failed'
elif cmp -s "$age_key" "$test_work/age-identity-second.key"; then
  err 'two generator runs produced the same identity; every run must generate a fresh one'
fi

if ! mise exec -- go run ./scripts/labguards commands \
  scripts/lab-build-push.sh scripts/lab-deploy.sh scripts/lab-baseline.sh scripts/lab-zot-login.sh \
  scripts/lab-finalize-measure.sh scripts/lab-runtime-build-push.sh scripts/lab-runtime-deploy.sh; then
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
