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
  'reusing the existing' \
  '. scripts/lib/lab-deploy.sh || exit 1' \
  'lab_ensure_age_identity "$secret_work/input-age-identity.key"' \
  'mise exec -- go run ./scripts/lab-age-keygen "$secret_work/input-age-identity.key"'; do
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

# The deploy script's decision helpers live in scripts/lib/lab-deploy.sh so
# they can be run, not just string-pinned: the deploy script sources that
# same file, and the probes below source it here and drive the real functions
# with fixtures and stub tools only — no cluster, no real kubectl, no real
# generator, no key material printed.
runtime_lib=scripts/lib/lab-deploy.sh
# The extraction must not change the guarded behaviour: the moved decision
# lines keep their pins, against the lib that now owns them.
# shellcheck disable=SC2016
for text in \
  'delete every member together to regenerate' \
  'require_group input-age-identity' \
  'lab_run 60s "$@"' \
  'create_secret input-age-identity "f:input-age-identity.key=$dest"' \
  'reusing the existing input age identity' \
  'grep -Fq -- "image: $pinned" "$rendered"'; do
  require_literal "$runtime_lib" "$text"
done
for text in 'OPENBAO_TOKEN' 'set -x' 'kubectl config' '--from-literal' 'LITELLM_API_KEY' 'delete namespace'; do
  forbid_literal "$runtime_lib" "$text"
done
# The helpers must exist and source: bash 3.2 leaves a script whose `.`
# target is missing with status 0, so an unsourcable lib is made an explicit
# failure here — otherwise every probe below would silently not run under a
# green exit code.
if [ ! -f "$runtime_lib" ]; then
  err "$runtime_lib is missing: the deploy helpers must live there"
  exit 1
fi
# shellcheck source=/dev/null
. "$runtime_lib" || exit 1

# The rendered-digest decision: a rendered file that carries
# image: <repo>@<digest> for every pinned ref passes; a missing ref, a wrong
# digest, the committed build-first placeholder (whether the rendered file or
# the sourced digest env still carries it) and an unpinned ref each fail. The
# variables mirror scripts/lab-runtime-build-push.sh's digests env format.
digest_repo=zot.home.laenen.ai/agent-runtime
digest_tag=lab-r0
d_runtime=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
d_apigw=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
d_toolsd=sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
d_ops=sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd
d_restate=sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee
d_wrong=sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
RUNTIME_IMAGE="$digest_repo/runtime:$digest_tag@$d_runtime"
APIGW_IMAGE="$digest_repo/apigw:$digest_tag@$d_apigw"
TOOLSD_IMAGE="$digest_repo/toolsd:$digest_tag@$d_toolsd"
LAB_OPS_IMAGE="$digest_repo/lab-ops:$digest_tag@$d_ops"
RESTATE_IMAGE="$digest_repo/restate:1.8.1@$d_restate"
digest_vars=(RUNTIME_IMAGE APIGW_IMAGE TOOLSD_IMAGE LAB_OPS_IMAGE RESTATE_IMAGE)
digest_probe() {
  # digest_probe <pass|fail> <rendered>: runs the real digest check against
  # the rendered fixture and reports a disagreeing outcome through err(). The
  # check's own stderr is captured, so a green probe prints nothing.
  local want="$1" rendered="$2" out status
  set +e
  out="$(lab_rendered_digests_ok "$rendered" "${digest_vars[@]}" 2>&1)"
  status=$?
  set -e
  if [ "$want" = pass ] && [ "$status" -ne 0 ]; then
    err "the rendered-digest check refused a fully pinned rendered file: $out"
  elif [ "$want" = fail ] && [ "$status" -eq 0 ]; then
    err "the rendered-digest check accepted $(basename "$rendered")"
  fi
}
digest_pinned="$test_work/digests-pinned.yaml"
cat > "$digest_pinned" <<EOF
image: $digest_repo/runtime@$d_runtime
image: $digest_repo/apigw@$d_apigw
image: $digest_repo/toolsd@$d_toolsd
image: $digest_repo/lab-ops@$d_ops
image: $digest_repo/restate@$d_restate
EOF
digest_probe pass "$digest_pinned"
digest_missing="$test_work/digests-missing-ref.yaml"
grep -vF "image: $digest_repo/restate@" "$digest_pinned" > "$digest_missing"
digest_probe fail "$digest_missing"
digest_wrong="$test_work/digests-wrong-digest.yaml"
sed "s/$d_restate/$d_wrong/" "$digest_pinned" > "$digest_wrong"
digest_probe fail "$digest_wrong"
digest_placeholder="$test_work/digests-placeholder.yaml"
sed "s/$d_restate/sha256:build-first/" "$digest_pinned" > "$digest_placeholder"
digest_probe fail "$digest_placeholder"
RESTATE_IMAGE="$digest_repo/restate:1.8.1@sha256:build-first"
digest_probe fail "$digest_pinned"
RESTATE_IMAGE="$digest_repo/restate:1.8.1"
digest_probe fail "$digest_pinned"
RESTATE_IMAGE="$digest_repo/restate:1.8.1@$d_restate"

# The generated-group decision: with a stub kubectl on PATH that reports the
# input-age-identity Secret as existing, the generator must not run and no new
# identity file may be produced; with the stub reporting it missing, the
# generator must run exactly once. The stub kubectl answers from marker files
# and never contacts a cluster; the generator stub records its calls and
# writes a stand-in identity, so no real key material is ever involved.
age_stub_bin="$test_work/age-stub-bin"
age_stub_state="$test_work/age-stub-state"
age_probe_work="$test_work/age-probe"
mkdir -p "$age_stub_bin" "$age_stub_state" "$age_probe_work"
cat > "$age_stub_bin/kubectl" <<'EOF'
#!/usr/bin/env bash
# Test stub: answers the deploy helpers' kubectl steps from marker files in
# $LAB_KUBECTL_STUB_STATE. It never contacts a cluster.
set -euo pipefail
state="${LAB_KUBECTL_STUB_STATE:?LAB_KUBECTL_STUB_STATE is required}"
verb=
for arg in "$@"; do
  case "$arg" in
    get|create|apply) verb="$arg" ;;
  esac
done
case "$verb" in
  get)
    if [ "${LAB_KUBECTL_STUB_FAIL_GET:-}" = 1 ]; then
      echo 'kubectl stub: simulated API probe failure' >&2
      exit 1
    fi
    name=
    prev=
    for arg in "$@"; do
      if [ "$prev" = secret ]; then name="$arg"; fi
      prev="$arg"
    done
    case "$name" in
      ''|*[!a-z0-9-]*)
        echo 'kubectl stub: refusing an invalid secret name' >&2
        exit 1
        ;;
    esac
    if [ -e "$state/$name" ]; then
      echo "secret/$name"
    fi
    ;;
  create)
    echo 'apiVersion: v1'
    echo 'kind: Secret'
    ;;
  apply)
    cat >/dev/null
    if [ -n "${LAB_KUBECTL_STUB_APPLY_LOG:-}" ]; then
      touch "$LAB_KUBECTL_STUB_APPLY_LOG"
    fi
    ;;
  *)
    echo 'kubectl stub: unsupported invocation' >&2
    exit 1
    ;;
esac
EOF
chmod 700 "$age_stub_bin/kubectl"
cat > "$age_stub_bin/age-generator-stub" <<'EOF'
#!/usr/bin/env bash
# Test stub: records one line per call (never key material) and writes a
# stand-in identity so the create step has a file to read.
set -euo pipefail
calls="${AGE_GENERATOR_STUB_CALLS:?AGE_GENERATOR_STUB_CALLS is required}"
dest="${1:?the generator stub needs the destination path}"
printf 'generator call: %s\n' "$dest" >> "$calls"
printf 'AGE-SECRET-KEY-1STANDIN\n' > "$dest"
EOF
chmod 700 "$age_stub_bin/age-generator-stub"
cat > "$age_probe_work/age-identity-probe.sh" <<'EOF'
#!/usr/bin/env bash
# Behavioural probe for the deploy script's generated-group decision: it
# sources the real helpers and drives them with the stub kubectl and the stub
# generator only. No cluster, no real kubectl, no real key material.
set -euo pipefail
repo="$1"
stub_bin="$2"
state="$3"
work="$4"
cd "$repo"
export PATH="$stub_bin:$PATH"
export LAB_KUBECTL_STUB_STATE="$state"
export AGE_GENERATOR_STUB_CALLS="$work/generator-calls"
# shellcheck source=/dev/null
. scripts/lab-timeout.sh
lab_timeout_init
# shellcheck source=/dev/null
. scripts/lib/lab-deploy.sh
kube=(kubectl --kubeconfig "$work/absent-kubeconfig" --request-timeout=20s)
namespace=agent-runtime-lab
say() { :; }
umask 077

# The Secret exists: no generator call, no identity file.
rm -f "$AGE_GENERATOR_STUB_CALLS" "$work/existing-identity.key"
touch "$state/input-age-identity"
lab_ensure_age_identity "$work/existing-identity.key" \
  "$stub_bin/age-generator-stub" "$work/existing-identity.key"
if [ -e "$AGE_GENERATOR_STUB_CALLS" ]; then
  echo 'age identity probe: the generator ran although the Secret exists' >&2
  exit 1
fi
if [ -e "$work/existing-identity.key" ]; then
  echo 'age identity probe: an identity file was produced although the Secret exists' >&2
  exit 1
fi

# The Secret is missing: exactly one generator call, one identity file.
rm -f "$AGE_GENERATOR_STUB_CALLS" "$work/missing-identity.key" "$state/input-age-identity"
lab_ensure_age_identity "$work/missing-identity.key" \
  "$stub_bin/age-generator-stub" "$work/missing-identity.key"
if [ ! -s "$AGE_GENERATOR_STUB_CALLS" ]; then
  echo 'age identity probe: the generator did not run although the Secret is missing' >&2
  exit 1
fi
generator_calls="$(grep -c . "$AGE_GENERATOR_STUB_CALLS" || true)"
if [ "$generator_calls" -ne 1 ]; then
  echo "age identity probe: the generator ran $generator_calls times, want exactly one" >&2
  exit 1
fi
if [ ! -s "$work/missing-identity.key" ]; then
  echo 'age identity probe: the generator produced no identity file' >&2
  exit 1
fi
EOF
set +e
age_probe_output="$(bash "$age_probe_work/age-identity-probe.sh" \
  "$PWD" "$age_stub_bin" "$age_stub_state" "$age_probe_work" 2>&1)"
age_probe_status=$?
set -e
if [ "$age_probe_status" -ne 0 ]; then
  err "the input age identity generated-group probe failed: $age_probe_output"
fi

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
  scripts/lab-finalize-measure.sh scripts/lab-runtime-build-push.sh scripts/lab-runtime-deploy.sh \
  scripts/lab-apphost-build-push.sh scripts/lab-apphost-deploy.sh scripts/lab-apphost-smoke.sh \
  scripts/lab-apphost-restart.sh scripts/lib/lab-deploy.sh; then
  err 'a kubectl, docker or buildx invocation lacks its own timeout'
fi

# ---------------------------------------------------------------- apphost lab
apphost_lab_dir=deploy/k8s/apphost-lab
apphost_build=scripts/lab-apphost-build-push.sh
apphost_deploy=scripts/lab-apphost-deploy.sh
apphost_smoke=scripts/lab-apphost-smoke.sh
apphost_restart=scripts/lab-apphost-restart.sh
apphost_lab_manifest="$test_work/apphost-lab-rendered.yaml"
if ! kubectl kustomize "$apphost_lab_dir" > "$apphost_lab_manifest"; then
  err 'could not render the apphost-lab manifests offline'
else
  apphost_guard_out="$test_work/apphost-lab-guard.out"
  if mise exec -- go run ./scripts/labguards manifest "$apphost_lab_manifest" "$apphost_lab_dir" > "$apphost_guard_out" 2>&1; then
    :
  else
    # A fresh checkout intentionally carries only the image and generated-admin-
    # pin placeholders. Homelab values are real, and every other violation is a
    # real defect.
    apphost_guard_expected="$(grep -E 'image is not digest-pinned|forbidden setting @APPHOST_LAB_ADMIN_CLIENT_CERT_SHA256@' "$apphost_guard_out" || true)"
    apphost_guard_other="$(grep -vE 'image is not digest-pinned|forbidden setting @APPHOST_LAB_ADMIN_CLIENT_CERT_SHA256@' "$apphost_guard_out" | grep -v '^exit status ' || true)"
    if [ -z "$apphost_guard_expected" ] || [ -n "$apphost_guard_other" ]; then
      err "apphost-lab manifests violate invariants beyond their declared placeholders: $(cat "$apphost_guard_out")"
    fi
  fi
fi

require_literal "$apphost_lab_dir/apphost.Dockerfile" 'CGO_ENABLED=0 GOOS=linux GOARCH=amd64'
require_literal "$apphost_lab_dir/apphost.Dockerfile" '-X main.version=${VERSION}'
require_literal "$apphost_lab_dir/apphost.Dockerfile" 'gcr.io/distroless/static-debian12:nonroot@sha256:'
require_literal "$apphost_lab_dir/kustomization.yaml" 'namespace: apphost-lab'
require_literal "$apphost_lab_dir/kustomization.yaml" 'zot.home.laenen.ai/agent-runtime/apphost:lab-r1'
require_literal "$apphost_lab_dir/kustomization.yaml" 'digest: sha256:build-first'
require_literal "$apphost_lab_dir/apps.yaml" 'issuer: https://hdm.apphost.home.laenen.ai'
require_literal "$apphost_lab_dir/apps.yaml" 'deployment_id: agent-runtime:lab-pn55'
require_literal "$apphost_lab_dir/apps.yaml" 'jwks_url: https://runtime-lab.home.laenen.ai/.well-known/apphost-jwks.json'
require_literal "$apphost_lab_dir/admins.yaml" 'client_cert_sha256: "@APPHOST_LAB_ADMIN_CLIENT_CERT_SHA256@"'
require_literal "$apphost_lab_dir/admins.yaml" 'grants: {hdm: [publish, approve, stop, keys]}'
for text in 'apply -f deploy/k8s/apphost-lab/namespace' 'kind: Namespace' 'kind: Role' 'kind: ClusterRole'; do
  forbid_literal "$apphost_lab_dir/kustomization.yaml" "$text"
done

# shellcheck disable=SC2016
for text in \
  'lab_timeout_init' \
  '--builder pn55-lab' \
  '--platform linux/amd64' \
  '. scripts/lab-zot-login.sh' \
  'lab_zot_login "$HOME/.talos/pn55/zot-admin-password"' \
  '-f "$manifests/apphost.Dockerfile"' \
  'zot.home.laenen.ai/agent-runtime' \
  'tag=lab-r1' \
  'APPHOST_IMAGE=' \
  'build/lab/apphost' \
  '--push'; do
  require_literal "$apphost_build" "$text"
done
for text in 'docker push' '--load' 'docker pull' 'buildx create' 'buildx rm' '--bootstrap' 'heavy_acquire'; do
  forbid_literal "$apphost_build" "$text"
done

# shellcheck disable=SC2016
for text in \
  'lab_timeout_init' \
  '. scripts/lib/lab-deploy.sh || exit 1' \
  'umask 077' \
  'namespace=apphost-lab' \
  'build/lab/apphost' \
  'require_existing_secrets apphost-lab-pg apphost-lab-s3 openobserve-otlp apphost-hdm-tls' \
  'lab_ensure_generated_secret apphost-lab-page-key page-token.key' \
  'require_group apphost-lab-admin-tls' \
  'openssl rand -out "$secret_work/page-token.key" 32' \
  'create_secret apphost-lab-admin-tls' \
  'admin-client.key' \
  'lab-lead' \
  'sed "s/@APPHOST_LAB_ADMIN_CLIENT_CERT_SHA256@/$pin/g"' \
  'mise exec -- go run ./scripts/labguards manifest' \
  'lab_rendered_digests_ok "$rendered" APPHOST_IMAGE' \
  'rollout status deployment/apphost' \
  'date -u +%Y-%m-%dT%H:%M:%SZ' \
  'apply -f - < "$rendered"'; do
  require_literal "$apphost_deploy" "$text"
done
forbid_literal "$apphost_deploy" 'apply -f "$rendered"'
for text in \
  'create_secret apphost-lab-pg' \
  'create_secret apphost-lab-s3' \
  'create_secret apphost-hdm-tls' \
  'create_secret openobserve-otlp' \
  'apply -f deploy/k8s/apphost-lab/namespace' \
  'delete namespace' \
  'kubectl config' \
  '--from-literal' \
  'set -x'; do
  forbid_literal "$apphost_deploy" "$text"
done

# shellcheck disable=SC2016
for text in \
  'lab_timeout_init' \
  'namespace=apphost-lab' \
  'port-forward' \
  '/readyz' \
  '/admin/v1/whoami' \
  'admin-client.crt' \
  'admin-client.key' \
  'hdm.apphost.home.laenen.ai' \
  'unknown.apphost.home.laenen.ai' \
  '%{http_code}' \
  '--output /dev/null'; do
  require_literal "$apphost_smoke" "$text"
done
for text in '*TBD-homelab*' 'loadBalancerIP'; do
  forbid_literal "$apphost_smoke" "$text"
done
for file in "$apphost_build" "$apphost_deploy" "$apphost_smoke" "$apphost_restart"; do
  # shellcheck disable=SC2016
  require_literal "$file" 'KUBECONFIG="${KUBECONFIG:-$HOME/.talos/pn55/apphost-deployer.kubeconfig}"'
  if [ ! -x "$file" ]; then
    err "$file is not executable (mode 100755 required)"
  fi
  if ! shellcheck "$file"; then
    err "$file is not shellcheck clean"
  fi
done
for text in 'rollout restart deployment/apphost' 'rollout status deployment/apphost' 'namespace=apphost-lab'; do
  require_literal "$apphost_restart" "$text"
done
for text in 'create_secret apphost-lab-s3' 'patch secret apphost-lab-s3' 'delete secret apphost-hdm-tls'; do
  forbid_literal "$apphost_restart" "$text"
done
for task in 'lab:apphost:build-push' 'lab:apphost:deploy' 'lab:apphost:smoke' 'lab:apphost:restart'; do
  require_literal mise.toml "$task"
done

apphost_bad_default="$test_work/lab-apphost-bad-default.sh"
sed 's#apphost-deployer\.kubeconfig#kubeconfig#' "$apphost_deploy" > "$apphost_bad_default"
set +e
apphost_bad_default_output="$(mise exec -- go run ./scripts/labguards commands "$apphost_bad_default" 2>&1)"
apphost_bad_default_status=$?
set -e
if [ "$apphost_bad_default_status" -eq 0 ] || [[ "$apphost_bad_default_output" != *'scoped apphost-deployer kubeconfig'* ]]; then
  err 'a script with the unscoped apphost kubeconfig default was not refused correctly'
fi

apphost_secret_mutation="$test_work/lab-apphost-secret-mutation.sh"
cp "$apphost_deploy" "$apphost_secret_mutation"
cat >> "$apphost_secret_mutation" <<'EOF'
lab_run 30s "${kube[@]}" -n "$namespace" patch secret apphost-lab-s3 --type merge -p '{}'
EOF
set +e
apphost_secret_mutation_output="$(mise exec -- go run ./scripts/labguards commands "$apphost_secret_mutation" 2>&1)"
apphost_secret_mutation_status=$?
set -e
if [ "$apphost_secret_mutation_status" -eq 0 ] || [[ "$apphost_secret_mutation_output" != *'homelab-owned Secret'* ]]; then
  err 'a script that patches apphost-lab-s3 was not refused'
fi

# The deploy preflight and generate-only-if-missing decisions execute the real
# shared helpers against the kubectl stub above. No cluster or real key is used.
apphost_probe="$test_work/apphost-helper-probe.sh"
cat > "$apphost_probe" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
repo="$1"
state="$2"
work="$3"
cd "$repo"
export PATH="$work:$PATH"
export LAB_KUBECTL_STUB_STATE="$state"
export AGE_GENERATOR_STUB_CALLS="$work/generator-calls"
. scripts/lab-timeout.sh
lab_timeout_init
. scripts/lib/lab-deploy.sh
kube=(kubectl --kubeconfig "$work/absent-kubeconfig" --request-timeout=20s)
namespace=apphost-lab
say() { :; }
umask 077

# Every homelab-owned Secret must exist before the deploy can proceed; only
# existence is probed, never a Secret value.
touch "$state/apphost-lab-pg" "$state/apphost-lab-s3" \
  "$state/openobserve-otlp" "$state/apphost-hdm-tls"
if ! require_existing_secrets apphost-lab-pg apphost-lab-s3 openobserve-otlp apphost-hdm-tls; then
  echo 'apphost helper probe: complete homelab Secret inventory was refused' >&2
  exit 1
fi
rm "$state/apphost-lab-s3"
if require_existing_secrets apphost-lab-pg apphost-lab-s3 openobserve-otlp apphost-hdm-tls >/dev/null 2>&1; then
  echo 'apphost helper probe: a missing homelab Secret was accepted' >&2
  exit 1
fi

# An existing generated page-key Secret is preserved without invoking the
# generator. With it absent, exactly one generation and one stdin apply occurs.
touch "$state/apphost-lab-page-key"
lab_ensure_generated_secret apphost-lab-page-key page-token.key "$work/page-token.key" \
  "$work/age-generator-stub" "$work/page-token.key"
if [ -e "$AGE_GENERATOR_STUB_CALLS" ] || [ -e "$work/page-token.key" ]; then
  echo 'apphost helper probe: an existing generated Secret was replaced' >&2
  exit 1
fi
rm "$state/apphost-lab-page-key"
lab_ensure_generated_secret apphost-lab-page-key page-token.key "$work/page-token.key" \
  "$work/age-generator-stub" "$work/page-token.key"
if [ "$(grep -c . "$AGE_GENERATOR_STUB_CALLS" || true)" -ne 1 ] || [ ! -s "$work/page-token.key" ]; then
  echo 'apphost helper probe: a missing generated Secret was not created exactly once' >&2
  exit 1
fi

# A failed API probe is not a confirmed absence. It must stop before either the
# generator or apply, never regenerate a page key over an unreachable cluster.
rm -f "$AGE_GENERATOR_STUB_CALLS" "$work/probe-error.key" "$work/apply-called"
export LAB_KUBECTL_STUB_FAIL_GET=1
export LAB_KUBECTL_STUB_APPLY_LOG="$work/apply-called"
set +e
(
  lab_ensure_generated_secret apphost-lab-page-key page-token.key "$work/probe-error.key" \
    "$work/age-generator-stub" "$work/probe-error.key"
) >/dev/null 2>&1
probe_error_status=$?
set -e
unset LAB_KUBECTL_STUB_FAIL_GET LAB_KUBECTL_STUB_APPLY_LOG
if [ "$probe_error_status" -eq 0 ]; then
  echo 'apphost helper probe: an API failure was treated as a confirmed absence' >&2
  exit 1
fi
if [ -e "$AGE_GENERATOR_STUB_CALLS" ] || [ -e "$work/probe-error.key" ] || [ -e "$work/apply-called" ]; then
  echo 'apphost helper probe: an API failure ran the generator or apply' >&2
  exit 1
fi
EOF
chmod 700 "$apphost_probe"
mkdir -p "$test_work/apphost-probe"
ln -s "$age_stub_bin/kubectl" "$test_work/apphost-probe/kubectl"
ln -s "$age_stub_bin/age-generator-stub" "$test_work/apphost-probe/age-generator-stub"
set +e
apphost_probe_output="$(bash "$apphost_probe" "$PWD" "$age_stub_state" "$test_work/apphost-probe" 2>&1)"
apphost_probe_status=$?
set -e
if [ "$apphost_probe_status" -ne 0 ]; then
  err "apphost deploy helper probes failed: $apphost_probe_output"
fi

# Private-key permissions are behaviour, not just source text. Execute a copy of
# the real deploy flow in an isolated checkout with stand-in keys and stub tools.
# The kubectl stub checks private files as they are consumed, before the later
# re-run chmod can repair them; the assertions appended to the copy run before
# the EXIT trap removes secret_work. The second run starts with 0644 admin keys
# to prove that redeploying existing material repairs every one of them.
apphost_private_mode_root="$test_work/apphost-private-mode-probes"
apphost_private_mode_bin="$apphost_private_mode_root/bin"
mkdir -p "$apphost_private_mode_bin"
cat > "$apphost_private_mode_bin/kubectl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
state="${LAB_KUBECTL_STUB_STATE:?LAB_KUBECTL_STUB_STATE is required}"
mode() {
  if stat -f %Lp "$1" >/dev/null 2>&1; then
    stat -f %Lp "$1"
  else
    stat -c %a "$1"
  fi
}
verb=
for arg in "$@"; do
  case "$arg" in
    get|create|apply|kustomize|rollout) verb="$arg" ;;
  esac
done
case "$verb" in
  get)
    name=
    prev=
    for arg in "$@"; do
      if [ "$prev" = secret ]; then name="$arg"; fi
      prev="$arg"
    done
    if [ -n "$name" ] && [ -e "$state/$name" ]; then
      echo "secret/$name"
    fi
    ;;
  create)
    for arg in "$@"; do
      case "$arg" in
        --from-file=*.key=*)
          file="${arg##*=}"
          actual="$(mode "$file")"
          if [ "$actual" != 600 ]; then
            echo "kubectl stub: $file has mode $actual during Secret creation, want 600" >&2
            exit 1
          fi
          ;;
      esac
    done
    echo 'apiVersion: v1'
    echo 'kind: Secret'
    ;;
  apply)
    cat >/dev/null
    ;;
  kustomize)
    echo 'client_cert_sha256: "@APPHOST_LAB_ADMIN_CLIENT_CERT_SHA256@"'
    echo 'image: zot.home.laenen.ai/agent-runtime/apphost@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    ;;
  rollout)
    ;;
  *)
    echo 'kubectl private-mode stub: unsupported invocation' >&2
    exit 1
    ;;
esac
EOF
cat > "$apphost_private_mode_bin/openssl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
command_name="${1:?openssl private-mode stub needs a command}"
out=
prev=
for arg in "$@"; do
  if [ "$prev" = -out ]; then out="$arg"; fi
  prev="$arg"
done
if [ "$command_name" = x509 ] && [ -z "$out" ]; then
  printf 'stand-in DER certificate\n'
elif [ -n "$out" ]; then
  printf 'stand-in %s output\n' "$command_name" > "$out"
else
  echo 'openssl private-mode stub: unsupported invocation' >&2
  exit 1
fi
EOF
cat > "$apphost_private_mode_bin/mise" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = which ]; then
  cd "$LAB_REAL_MISE_ROOT"
  exec "$LAB_REAL_MISE" "$@"
fi
if [ "${1:-}" = exec ]; then
  exit 0
fi
echo 'mise private-mode stub: unsupported invocation' >&2
exit 1
EOF
chmod 700 "$apphost_private_mode_bin/kubectl" "$apphost_private_mode_bin/openssl" "$apphost_private_mode_bin/mise"

apphost_private_mode_runner="$apphost_private_mode_root/run.sh"
cat > "$apphost_private_mode_runner" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
repo="$1"
scenario="$2"
root="$3"
stub_bin="$4"
real_mise="$5"
case "$scenario" in
  generation|re-run) ;;
  *) echo 'apphost private-mode probe: unknown scenario' >&2; exit 1 ;;
esac
mkdir -p "$root/scripts" "$root/state" "$root/build/lab/apphost"
cp "$repo/scripts/lab-apphost-deploy.sh" "$root/scripts/lab-apphost-deploy.sh"
ln -s "$repo/scripts/lab-timeout.sh" "$root/scripts/lab-timeout.sh"
ln -s "$repo/scripts/lib" "$root/scripts/lib"
printf 'stand-in kubeconfig\n' > "$root/kubeconfig"
work="$root/build/lab/apphost"
printf '%s\n' "APPHOST_IMAGE='zot.home.laenen.ai/agent-runtime/apphost:lab-r1@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'" > "$work/apphost-image-digests.env"
touch "$root/state/apphost-lab-pg" "$root/state/apphost-lab-s3" \
  "$root/state/openobserve-otlp" "$root/state/apphost-hdm-tls"
if [ "$scenario" = re-run ]; then
  touch "$root/state/apphost-lab-admin-tls"
  for file in admin-ca.key admin-ca.crt admin-server.key admin-server.crt admin-client.key admin-client.crt; do
    printf 'stand-in admin material\n' > "$work/$file"
  done
  chmod 0644 "$work/admin-ca.key" "$work/admin-server.key" "$work/admin-client.key"
fi
cat >> "$root/scripts/lab-apphost-deploy.sh" <<'ASSERTIONS'
apphost_private_mode() {
  if stat -f %Lp "$1" >/dev/null 2>&1; then
    stat -f %Lp "$1"
  else
    stat -c %a "$1"
  fi
}
apphost_expect_mode() {
  local file="$1" expected="$2" actual
  actual="$(apphost_private_mode "$file")"
  if [ "$actual" != "$expected" ]; then
    echo "apphost private-mode probe: $file has final mode $actual, want $expected" >&2
    exit 1
  fi
}
for file in admin-ca.key admin-server.key admin-client.key; do
  apphost_expect_mode "$work/$file" 600
done
apphost_expect_mode "$secret_work/page-token.key" 600
apphost_expect_mode "$work" 700
apphost_expect_mode "$secret_work" 700
ASSERTIONS
export PATH="$stub_bin:$PATH"
export LAB_KUBECTL_STUB_STATE="$root/state"
export LAB_REAL_MISE="$real_mise"
export LAB_REAL_MISE_ROOT="$repo"
export KUBECONFIG="$root/kubeconfig"
export OPENSSL_BIN="$stub_bin/openssl"
bash "$root/scripts/lab-apphost-deploy.sh"
EOF
chmod 700 "$apphost_private_mode_runner"
for scenario in generation re-run; do
  set +e
  apphost_private_mode_output="$(bash "$apphost_private_mode_runner" \
    "$PWD" "$scenario" "$apphost_private_mode_root/$scenario" \
    "$apphost_private_mode_bin" "$(command -v mise)" 2>&1)"
  apphost_private_mode_status=$?
  set -e
  if [ "$apphost_private_mode_status" -ne 0 ]; then
    err "apphost deploy $scenario private-mode probe failed: $apphost_private_mode_output"
  fi
done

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
