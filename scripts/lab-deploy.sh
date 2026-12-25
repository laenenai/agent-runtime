#!/usr/bin/env bash
# Deploy the sandboxd product manifests to the isolated lab namespace. Existing
# credentials are preserved; new Secrets are generated locally and sent through
# stdin without ever being rendered to the terminal.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=/dev/null
. scripts/lab-timeout.sh
lab_timeout_init
umask 077

KUBECONFIG="${KUBECONFIG:-$HOME/.talos/pn55/kubeconfig}"
kube=(kubectl --kubeconfig "$KUBECONFIG" --request-timeout=20s)
namespace=sandboxd-lab
work="$PWD/build/lab"
digests="$work/image-digests.env"
if [ ! -s "$KUBECONFIG" ]; then
  echo "lab deploy: kubeconfig is missing" >&2
  exit 1
fi
if [ ! -s "$digests" ]; then
  echo "lab deploy: run scripts/lab-build-push.sh first" >&2
  exit 1
fi
# shellcheck source=/dev/null
. "$digests"

mkdir -p "$work/rendered"
secret_work="$(mktemp -d "${TMPDIR:-/tmp}/sandboxd-lab-secrets.XXXXXX")"
chmod 700 "$secret_work"
cleanup() { rm -rf "$secret_work"; }
trap cleanup EXIT
for tool in kubectl openssl jq; do
  command -v "$tool" >/dev/null 2>&1 || { echo "lab deploy: $tool is required" >&2; exit 1; }
done

lab_run 60s "${kube[@]}" apply -f deploy/k8s/sandboxd/namespace.yaml

nats_tls_name="$(lab_run 30s "${kube[@]}" -n "$namespace" get secret nats-tls -o name --ignore-not-found)"
if [ -z "$nats_tls_name" ]; then
  openssl genrsa -out "$secret_work/ca.key" 2048 >/dev/null 2>&1
  openssl req -x509 -new -key "$secret_work/ca.key" -sha256 -days 3650 \
    -subj "/CN=agent-runtime-sandboxd-lab-ca" -out "$secret_work/ca.pem"
  openssl genrsa -out "$secret_work/server.key" 2048 >/dev/null 2>&1
  openssl req -new -key "$secret_work/server.key" -subj "/CN=nats" -out "$secret_work/server.csr"
  cat > "$secret_work/server.ext" <<'EOF'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:nats,DNS:nats.sandboxd-lab,DNS:nats.sandboxd-lab.svc,DNS:localhost,IP:127.0.0.1
EOF
  openssl x509 -req -in "$secret_work/server.csr" -CA "$secret_work/ca.pem" \
    -CAkey "$secret_work/ca.key" -CAcreateserial -out "$secret_work/server.pem" \
    -days 825 -sha256 -extfile "$secret_work/server.ext" >/dev/null 2>&1
  lab_run 30s "${kube[@]}" -n "$namespace" create secret generic nats-tls \
    --from-file=tls.crt="$secret_work/server.pem" \
    --from-file=tls.key="$secret_work/server.key" \
    --from-file=ca.pem="$secret_work/ca.pem" \
    --dry-run=client -o yaml | lab_run 60s "${kube[@]}" apply -f - >/dev/null
fi

nats_accounts_name="$(lab_run 30s "${kube[@]}" -n "$namespace" get secret nats-accounts -o name --ignore-not-found)"
if [ -z "$nats_accounts_name" ]; then
  account_args=()
  for identity in RUNTIME APIGW ARTCTL TOOLGW BRIDGE GATEWAYCTL NODE_DEV_1 NODE_A NODE_B RUNTIME_SKILLS RUNTIME_KEYS GATEWAY_KEYS ARTCTL_KEYS TOOLGW_KEYS GATEWAYCTL_KEYS READINESS_DEV_1; do
    key="NATS_${identity}_PASSWORD"
    # NATS expands the password into line-oriented config syntax; a trailing
    # file newline is removed there but preserved in a Kubernetes env value.
    printf '%s' "$(openssl rand -hex 32)" > "$secret_work/$key"
    account_args+=(--from-file="$key=$secret_work/$key")
  done
  lab_run 30s "${kube[@]}" -n "$namespace" create secret generic nats-accounts \
    "${account_args[@]}" --dry-run=client -o yaml | lab_run 60s "${kube[@]}" apply -f - >/dev/null
fi
# Add KEYS identities to pre-existing deployments without replacing any
# established credentials. Their absence would prevent the new config loading.
for identity in RUNTIME_KEYS GATEWAY_KEYS ARTCTL_KEYS TOOLGW_KEYS GATEWAYCTL_KEYS; do
  key="NATS_${identity}_PASSWORD"
  state="$(lab_run 30s "${kube[@]}" -n "$namespace" get secret nats-accounts \
    -o go-template="{{if index .data \"$key\"}}present{{end}}")"
  if [ "$state" != present ]; then
    printf '%s' "$(openssl rand -hex 32)" > "$secret_work/$key"
    lab_run 30s "${kube[@]}" -n "$namespace" create secret generic nats-accounts \
      --from-file="$key=$secret_work/$key" --dry-run=client -o json | jq -c '{data: .data}' | \
      lab_run 60s "${kube[@]}" -n "$namespace" patch secret nats-accounts \
        --type=merge --patch-file=/dev/stdin >/dev/null
  fi
done
# Add the dedicated readiness credential to pre-existing deployments without
# reading, replacing, or printing any of their established credentials.
readiness_key=NATS_READINESS_DEV_1_PASSWORD
readiness_state="$(lab_run 30s "${kube[@]}" -n "$namespace" get secret nats-accounts \
  -o go-template='{{if index .data "NATS_READINESS_DEV_1_PASSWORD"}}present{{end}}')"
if [ "$readiness_state" != present ]; then
  printf '%s' "$(openssl rand -hex 32)" > "$secret_work/$readiness_key"
  lab_run 30s "${kube[@]}" -n "$namespace" create secret generic nats-accounts \
    --from-file="$readiness_key=$secret_work/$readiness_key" \
    --dry-run=client -o json | jq -c '{data: .data}' | \
    lab_run 60s "${kube[@]}" -n "$namespace" patch secret nats-accounts \
      --type=merge --patch-file=/dev/stdin >/dev/null
fi
nats_jetstream_name="$(lab_run 30s "${kube[@]}" -n "$namespace" get secret nats-jetstream -o name --ignore-not-found)"
if [ -z "$nats_jetstream_name" ]; then
  printf 'k%s' "$(openssl rand -hex 32)" > "$secret_work/JS_KEY"
  lab_run 30s "${kube[@]}" -n "$namespace" create secret generic nats-jetstream \
    --from-file=JS_KEY="$secret_work/JS_KEY" --dry-run=client -o yaml | \
    lab_run 60s "${kube[@]}" apply -f - >/dev/null
fi

render() {
  lab_run 30s "${kube[@]}" kustomize deploy/k8s/sandboxd
}
# The immutable one-shot Jobs must be absent before an apply carrying a new
# mode or image digest; otherwise that first apply itself is rejected. The
# finalize-measure Job is created by its own measure script with a rendered
# digest, so a redeploy after a rebuild must clear it too.
lab_run 90s "${kube[@]}" -n "$namespace" delete job sandboxd-lab-driver --ignore-not-found --wait=true >/dev/null
lab_run 90s "${kube[@]}" -n "$namespace" delete job finalize-measure --ignore-not-found --wait=true >/dev/null
render > "$work/rendered/manifests.yaml"
lab_run 60s "${kube[@]}" apply -f "$work/rendered/manifests.yaml"
# envFrom and the fixed-name ConfigMap do not alter the StatefulSet pod
# template. Restart so updated account passwords/config are actually loaded.
lab_run 30s "${kube[@]}" -n "$namespace" rollout restart statefulset/nats
lab_run 200s "${kube[@]}" -n "$namespace" rollout status statefulset/nats --timeout=180s

# Provision before the node reports ready. The suspended Job's provision args
# already match the rendered manifest; only suspension needs patching.
lab_run 60s "${kube[@]}" -n "$namespace" patch job sandboxd-lab-driver --type=json -p '[
  {"op":"replace","path":"/spec/template/spec/containers/0/args","value":["provision"]},
  {"op":"replace","path":"/spec/suspend","value":false}
]' >/dev/null
lab_run 140s "${kube[@]}" -n "$namespace" wait --for=condition=complete job/sandboxd-lab-driver --timeout=120s
lab_run 260s "${kube[@]}" -n "$namespace" rollout status daemonset/sandboxd --timeout=240s
lab_run 140s "${kube[@]}" -n "$namespace" wait --for=condition=ready pod -l app.kubernetes.io/name=sandboxd --timeout=120s
lab_run 30s "${kube[@]}" -n "$namespace" get statefulset,daemonset,pods -o wide
