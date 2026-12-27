#!/usr/bin/env bash
# Deploy the runtime lab's product manifests to the agent-runtime-lab namespace
# on the pn55 lab cluster. The namespace is homelab Flux territory: this script
# never creates or modifies the Namespace, any RBAC binding, the
# agent-runtime-lab-s3 Secret or the openbao-ca ConfigMap; it references them
# only.
#
# It derives the runtime's NATS credentials and CA from the sandboxd-lab
# Secrets and generates this lab's own key and certificate material, always
# through kubectl stdin: no secret value is ever rendered to the terminal, and
# existing Secrets are preserved across redeploys. Deleting one member of a
# generated group is refused: delete the whole group to rotate it.
#
# Every cluster step carries its own deadline and prints a UTC timestamp.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=/dev/null
. scripts/lab-timeout.sh
lab_timeout_init
umask 077

KUBECONFIG="${KUBECONFIG:-$HOME/.talos/pn55/kubeconfig}"
kube=(kubectl --kubeconfig "$KUBECONFIG" --request-timeout=20s)
namespace=agent-runtime-lab
source_namespace=sandboxd-lab
work="$PWD/build/lab"
digests="$work/runtime-image-digests.env"
rendered="$work/rendered/runtime-manifests.yaml"

if [ ! -s "$KUBECONFIG" ]; then
  echo "lab runtime deploy: kubeconfig is missing" >&2
  exit 1
fi
if [ ! -s "$digests" ]; then
  echo "lab runtime deploy: run scripts/lab-runtime-build-push.sh first" >&2
  exit 1
fi
# shellcheck source=/dev/null
. "$digests"
if [ -z "${LITELLM_URL:-}" ]; then
  echo "lab runtime deploy: LITELLM_URL is required in the environment (deploy parameter; it is never committed)" >&2
  exit 1
fi
for tool in kubectl openssl jq sha256sum python3 mise; do
  command -v "$tool" >/dev/null 2>&1 || { echo "lab runtime deploy: $tool is required" >&2; exit 1; }
done

# Ed25519 key generation (caller keys, tool signing key, the Restate identity)
# needs OpenSSL 3 or newer; macOS ships LibreSSL as /usr/bin/openssl, so the
# binary is resolved the same way scripts/dev-certs.sh resolves it.
openssl_bin="${OPENSSL_BIN:-}"
if [ -z "$openssl_bin" ]; then
  for candidate in \
    "$(command -v openssl 2>/dev/null || true)" \
    /opt/homebrew/bin/openssl \
    /usr/local/bin/openssl \
    /opt/homebrew/opt/openssl@3/bin/openssl \
    /usr/local/opt/openssl@3/bin/openssl; do
    if [ -n "$candidate" ] && [ -x "$candidate" ] && "$candidate" version 2>/dev/null | grep -qE '^OpenSSL ([3-9])\.'; then
      openssl_bin="$candidate"
      break
    fi
  done
fi
if [ -z "$openssl_bin" ]; then
  echo "lab runtime deploy: OpenSSL 3+ is required for the Ed25519 keys (macOS: brew install openssl@3, or set OPENSSL_BIN)" >&2
  exit 1
fi

mkdir -p "$work/rendered"
secret_work="$(mktemp -d "${TMPDIR:-/tmp}/agent-runtime-lab-secrets.XXXXXX")"
chmod 700 "$secret_work"
trap 'rm -rf "$secret_work"' EXIT

stamp() { date -u +%Y-%m-%dT%H:%M:%SZ; }
say() { echo "[$(stamp)] lab runtime deploy: $*"; }

# secret_exists reports whether the namespace already holds secret $1.
secret_exists() {
  local found
  found="$(lab_run 30s "${kube[@]}" -n "$namespace" get secret "$1" -o name --ignore-not-found)"
  [ -n "$found" ]
}

# require_group refuses a partially generated group: an existing member means
# the group was provisioned once and must be deleted whole to rotate.
require_group() {
  local present=0 absent=0 name
  for name in "$@"; do
    if secret_exists "$name"; then
      present=$((present + 1))
    else
      absent=$((absent + 1))
    fi
  done
  if [ "$present" -ne 0 ] && [ "$absent" -ne 0 ]; then
    echo "lab runtime deploy: refusing a partial group ($*); delete every member together to regenerate" >&2
    exit 1
  fi
  [ "$present" -eq 0 ]
}

# create_secret applies one Secret through stdin, from files only: a Secret
# value never travels in argv, not even inside a kubectl invocation. File
# arguments carry an f: marker (key=path), env-file arguments an e: marker
# (one KEY=VALUE line per entry). Every file lives in the trap-cleaned work
# dir and is 0600 by the umask.
create_secret() {
  local name="$1"
  shift
  local args=()
  local arg
  for arg in "$@"; do
    case "$arg" in
      f:*) args+=(--from-file="${arg#f:}") ;;
      e:*) args+=(--from-env-file="${arg#e:}") ;;
      *)
        echo "lab runtime deploy: create_secret $name: unmarked argument" >&2
        exit 1
        ;;
    esac
  done
  lab_run 30s "${kube[@]}" -n "$namespace" create secret generic "$name" \
    "${args[@]}" --dry-run=client -o yaml | lab_run 60s "${kube[@]}" apply -f - >/dev/null
}

# ---------------------------------------------------------------- deploy params
say "storing the LiteLLM deploy parameter (the value is never printed)"
# The model key is not a deploy parameter: the lab-app issuer entry's
# litellm_key_ref names model-keys/lab-app, which the runtime reads from
# OpenBao with its own identity. Only the URL travels, through a 0600 file in
# the trap-cleaned work dir.
printf 'LITELLM_URL=%s\n' "$LITELLM_URL" > "$secret_work/litellm-config.env"
create_secret litellm-config "e:$secret_work/litellm-config.env"

# ---------------------------------------------------------------- NATS identity
# The runtime reuses the sandboxd lab's NATS (TLS, CORE/KEYS/SKILLS accounts).
# The credentials and the CA are derived from the sandboxd-lab Secrets into
# this namespace, value by value through the pipe, never printed, never
# modified on the source side.
say "deriving the NATS CA and identity credentials from $source_namespace"
lab_run 30s "${kube[@]}" -n "$source_namespace" get secret nats-tls -o json \
  | jq --arg ns "$namespace" \
    '{apiVersion: "v1", kind: "Secret", metadata: {name: "nats-ca", namespace: $ns}, type: "Opaque",
      data: {"ca.pem": .data["ca.pem"]}}' \
  | lab_run 60s "${kube[@]}" apply -f - >/dev/null
lab_run 30s "${kube[@]}" -n "$source_namespace" get secret nats-accounts -o json \
  | jq --arg ns "$namespace" \
    '[.data | with_entries(select(.key as $k |
        ["NATS_RUNTIME_PASSWORD", "NATS_RUNTIME_KEYS_PASSWORD", "NATS_RUNTIME_SKILLS_PASSWORD",
         "NATS_APIGW_PASSWORD", "NATS_GATEWAY_KEYS_PASSWORD", "NATS_TOOLGW_PASSWORD",
         "NATS_TOOLGW_KEYS_PASSWORD", "NATS_ARTCTL_PASSWORD", "NATS_ARTCTL_KEYS_PASSWORD"]
        | index($k)))]
    | {apiVersion: "v1", kind: "Secret", metadata: {name: "nats-accounts", namespace: $ns}, type: "Opaque", data: .[0]}' \
  | lab_run 60s "${kube[@]}" apply -f - >/dev/null
nats_keys="$(lab_run 30s "${kube[@]}" -n "$namespace" get secret nats-accounts -o json \
  | jq -r '[.data | keys[] | select(startswith("NATS_"))] | length')"
if [ "$nats_keys" != "9" ]; then
  echo "lab runtime deploy: the derived nats-accounts Secret holds $nats_keys identities, want 9" >&2
  exit 1
fi

# ---------------------------------------------------------------- lab CA + pins
# One lab CA backs the apigw server certificate and the operator and lab-app
# client certificates. The CA private key leaves no trace in the cluster or the
# working tree: the group is generated once and preserved whole.
if require_group apigw-tls lab-pins lab-operator-client lab-app-client; then
  say "generating the lab CA, the apigw server certificate and the client certificates"
  "$openssl_bin" genrsa -out "$secret_work/ca.key" 2048 >/dev/null 2>&1
  "$openssl_bin" req -x509 -new -key "$secret_work/ca.key" -sha256 -days 3650 \
    -subj "/CN=agent-runtime-lab-ca" -out "$secret_work/ca.pem"
  "$openssl_bin" genrsa -out "$secret_work/server.key" 2048 >/dev/null 2>&1
  "$openssl_bin" req -new -key "$secret_work/server.key" -subj "/CN=agent-runtime.home.laenen.ai" \
    -out "$secret_work/server.csr"
  cat > "$secret_work/server.ext" <<'EOF'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:agent-runtime.home.laenen.ai
EOF
  "$openssl_bin" x509 -req -in "$secret_work/server.csr" -CA "$secret_work/ca.pem" \
    -CAkey "$secret_work/ca.key" -CAcreateserial -out "$secret_work/tls.crt" \
    -days 825 -sha256 -extfile "$secret_work/server.ext" >/dev/null 2>&1
  issue_client_cert() {
    "$openssl_bin" genrsa -out "$secret_work/$1.key" 2048 >/dev/null 2>&1
    "$openssl_bin" req -new -key "$secret_work/$1.key" -subj "/CN=$1" -out "$secret_work/$1.csr"
    cat > "$secret_work/$1.ext" <<'EOF'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = clientAuth
EOF
    "$openssl_bin" x509 -req -in "$secret_work/$1.csr" -CA "$secret_work/ca.pem" \
      -CAkey "$secret_work/ca.key" -CAcreateserial -out "$secret_work/$1.crt" \
      -days 825 -sha256 -extfile "$secret_work/$1.ext" >/dev/null 2>&1
  }
  issue_client_cert lab-operator
  issue_client_cert lab-app
  cert_pin() { "$openssl_bin" x509 -in "$1" -outform DER | sha256sum | awk '{print $1}'; }
  # The pins are public material, but the no-argv rule is absolute: every
  # Secret value reaches kubectl through a file.
  printf '%s' "$(cert_pin "$secret_work/lab-operator.crt")" > "$secret_work/operator_client_cert_sha256"
  printf '%s' "$(cert_pin "$secret_work/lab-app.crt")" > "$secret_work/lab_app_client_cert_sha256"
  create_secret apigw-tls \
    "f:tls.crt=$secret_work/tls.crt" \
    "f:tls.key=$secret_work/server.key" \
    "f:ca.crt=$secret_work/ca.pem"
  create_secret lab-pins \
    "f:operator_client_cert_sha256=$secret_work/operator_client_cert_sha256" \
    "f:lab_app_client_cert_sha256=$secret_work/lab_app_client_cert_sha256"
  # The client pairs stay in the namespace for the operator and the lab test
  # app to present; they are the only copy.
  create_secret lab-operator-client \
    "f:tls.crt=$secret_work/lab-operator.crt" \
    "f:tls.key=$secret_work/lab-operator.key"
  create_secret lab-app-client \
    "f:tls.crt=$secret_work/lab-app.crt" \
    "f:tls.key=$secret_work/lab-app.key"
else
  say "reusing the existing lab CA and certificates"
fi

# ---------------------------------------------------------------- restate identity
if require_group restate-identity restate-identity-public; then
  say "generating the Restate request-identity key pair"
  "$openssl_bin" genpkey -algorithm ed25519 -out "$secret_work/identity.pem"
  # Restate expects "publickeyv1_" plus the base58 encoding of the raw 32-byte
  # Ed25519 public key; the DER SubjectPublicKeyInfo is 44 bytes, so its last
  # 32 bytes are the key.
  public_key="$(
    "$openssl_bin" pkey -in "$secret_work/identity.pem" -pubout -outform DER 2>/dev/null |
      tail -c 32 |
      python3 -c '
import sys
alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
data = sys.stdin.buffer.read()
if len(data) != 32:
    raise SystemExit("expected a 32-byte Ed25519 public key")
zeros = 0
for b in data:
    if b != 0:
        break
    zeros += 1
n = int.from_bytes(data, "big")
out = ""
while n:
    n, rem = divmod(n, 58)
    out = alphabet[rem] + out
print("1" * zeros + out)
'
  )"
  printf '%s' "publickeyv1_$public_key" > "$secret_work/restate-identity-publickey"
  create_secret restate-identity "f:identity.pem=$secret_work/identity.pem"
  create_secret restate-identity-public "f:publickey=$secret_work/restate-identity-publickey"
else
  say "reusing the existing Restate identity"
fi

# ---------------------------------------------------------------- caller keys
if require_group caller-keys-apigw caller-keys-runtime caller-keys-bridge caller-registry; then
  say "generating the caller keys and the caller registry"
  for role in apigw runtime bridge; do
    "$openssl_bin" genpkey -algorithm ed25519 -out "$secret_work/caller-$role.pem"
  done
  caller_x() {
    "$openssl_bin" pkey -in "$1" -pubout -outform DER 2>/dev/null |
      tail -c 32 |
      base64 | tr '+/' '-_' | tr -d '='
  }
  # The full production registry: every (caller, handler) pair the runtime's
  # requiredCallers names, so the gates behave exactly as in production even
  # while RUNTIME_ENV on the runtime stays unset.
  cat > "$secret_work/caller-registry.json" <<EOF
{"callers":{
  "apigw":{"keys":{"lab-apigw-1":"$(caller_x "$secret_work/caller-apigw.pem")"},"allow":["RunSignalsGate/Transition","AppControl/Cancel","AppControl/EndThread","ThreadGate/Send","ThreadGate/End","ThreadGate/CreateThread","ThreadGate/PutSettings","ThreadGate/Claim","ThreadGate/Capabilities","ThreadGate/Settings","ThreadGate/Owner","RunGate/Cancel","ApprovalDeliveryGate/Deliver"]},
  "runtime-internal":{"keys":{"lab-runtime-1":"$(caller_x "$secret_work/caller-runtime.pem")"},"allow":["RunSignalsGate/Transition","SandboxGate/StopCommand","RunGate/Cancel","RunGate/Abandon","RunSignalsGate/QueueState"]},
  "bridge":{"keys":{"lab-bridge-1":"$(caller_x "$secret_work/caller-bridge.pem")"},"allow":["SandboxGate/DeliverResult","SandboxGate/GetAssignment"]}
}}
EOF
  create_secret caller-keys-apigw "f:caller-apigw.pem=$secret_work/caller-apigw.pem"
  create_secret caller-keys-runtime "f:caller-runtime.pem=$secret_work/caller-runtime.pem"
  create_secret caller-keys-bridge "f:caller-bridge.pem=$secret_work/caller-bridge.pem"
  create_secret caller-registry "f:caller-registry.json=$secret_work/caller-registry.json"
else
  say "reusing the existing caller keys and registry"
fi

# ---------------------------------------------------------------- tool signing key
if require_group tool-signing-key; then
  say "generating the tool signing key"
  "$openssl_bin" genpkey -algorithm ed25519 -out "$secret_work/tool-signing.pem"
  create_secret tool-signing-key "f:tool-signing.pem=$secret_work/tool-signing.pem"
else
  say "reusing the existing tool signing key"
fi

# ---------------------------------------------------------------- input age identity
# One age identity opens the inputs the app encrypted to the runtime's
# recipient: the runtime publishes that recipient at
# /.well-known/age-recipient and apigw stages and opens the files, so both
# processes must read the same identity — two per-process ephemerals would
# leave every encrypted input unopenable at the gateway, and neither would
# survive a restart. The identity is generated once and preserved across
# redeploys, like the other groups. age-keygen is not a declared mise tool,
# so it comes from the repo's own go helper, which writes it straight into
# a 0600 file in the trap-cleaned work dir: never printed, never argv.
if require_group input-age-identity; then
  say "generating the input age identity"
  lab_run 60s mise exec -- go run ./scripts/lab-age-keygen "$secret_work/input-age-identity.key"
  create_secret input-age-identity "f:input-age-identity.key=$secret_work/input-age-identity.key"
else
  say "reusing the existing input age identity"
fi

# ---------------------------------------------------------------- render + guard
say "rendering the manifests"
lab_run 30s "${kube[@]}" kustomize deploy/k8s/agent-runtime-lab > "$rendered"
# The committed kustomization must carry exactly the digests of the last build.
for var in RUNTIME_IMAGE APIGW_IMAGE TOOLSD_IMAGE LAB_OPS_IMAGE RESTATE_IMAGE; do
  ref="${!var}"
  case "$ref" in
    *@sha256:*) ;;
    *) echo "lab runtime deploy: $var is not digest-pinned" >&2; exit 1 ;;
  esac
  # kustomize renders a digest-pinned image as <repo>@<digest>, dropping the
  # tag, so compare the repository and digest, not the build's tag@digest.
  repo="${ref%%@*}"
  repo="${repo%:*}"
  pinned="$repo@${ref#*@}"
  if ! grep -Fq -- "image: $pinned" "$rendered"; then
    echo "lab runtime deploy: the rendered manifests do not carry $var; run scripts/lab-runtime-build-push.sh and commit the kustomization" >&2
    exit 1
  fi
done
say "running the manifest guard"
if ! lab_run 2m mise exec -- go run ./scripts/labguards manifest "$rendered" deploy/k8s/agent-runtime-lab; then
  echo 'lab runtime deploy: raw or rendered manifests violate their structural invariants' >&2
  exit 1
fi

# ---------------------------------------------------------------- apply
# The immutable one-shot Jobs must be absent before an apply carrying new
# image digests; a completed Job's frozen template would reject it.
for job in apply-issuers apply-tools register-restate; do
  lab_run 90s "${kube[@]}" -n "$namespace" delete job "$job" --ignore-not-found --wait=true >/dev/null
done
say "applying the manifests"
lab_run 60s "${kube[@]}" apply -f "$rendered"

unsuspend() {
  lab_run 60s "${kube[@]}" -n "$namespace" patch job "$1" --type=json \
    -p '[{"op":"replace","path":"/spec/suspend","value":false}]' >/dev/null
  lab_run 140s "${kube[@]}" -n "$namespace" wait --for=condition=complete "job/$1" --timeout=120s
}

# The issuer entry must exist before the runtime can pass its non-empty
# registry startup check; artctl creates the issuers bucket when missing.
say "applying the issuer registry"
unsuspend apply-issuers

say "waiting for restate"
lab_run 240s "${kube[@]}" -n "$namespace" rollout status statefulset/restate --timeout=180s
say "waiting for runtime"
lab_run 300s "${kube[@]}" -n "$namespace" rollout status deployment/runtime --timeout=240s
say "waiting for toolsd"
lab_run 200s "${kube[@]}" -n "$namespace" rollout status deployment/toolsd --timeout=180s
say "waiting for apigw"
lab_run 200s "${kube[@]}" -n "$namespace" rollout status deployment/apigw --timeout=180s

# tool_providers exists once the runtime's EnsureStreams has run; the grants
# are validated against the issuer entry applied above.
say "applying the tool providers"
unsuspend apply-tools

say "registering the runtime endpoint with restate"
unsuspend register-restate

# Every Deployment this set ships was waited for above, and any rollout
# failure fails the script (set -e). toolgw arrives when `serve toolgw` is
# registered in cmd/agent-runtime (backlog): until then there is no toolgw
# object to wait for.
say "final status"
lab_run 30s "${kube[@]}" -n "$namespace" get statefulset,deployments,jobs,pods -o wide
