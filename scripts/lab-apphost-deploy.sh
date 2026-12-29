#!/usr/bin/env bash
# Deploy apphost to the homelab-owned apphost-lab namespace. The homelab Secrets
# are existence-checked, never read and never created or patched. Lab-owned
# Secrets are generated once and preserved; Secret values travel only through
# files and kubectl stdin. Local admin keys stay under build/lab/apphost with
# mode 0600. Every cluster operation has a deadline and status has a UTC stamp.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=/dev/null
. scripts/lab-timeout.sh
lab_timeout_init
# shellcheck source=/dev/null
. scripts/lib/lab-deploy.sh || exit 1
umask 077

KUBECONFIG="${KUBECONFIG:-$HOME/.talos/pn55/apphost-deployer.kubeconfig}"
kube=(kubectl --kubeconfig "$KUBECONFIG" --request-timeout=20s)
namespace=apphost-lab
work="$PWD/build/lab/apphost"
digests="$work/apphost-image-digests.env"
rendered="$work/rendered/apphost-manifests.yaml"
rendered_base="$work/rendered/apphost-manifests.base.yaml"

if [ ! -s "$KUBECONFIG" ]; then
  echo "lab apphost deploy: kubeconfig is missing" >&2
  exit 1
fi
if [ ! -s "$digests" ]; then
  echo "lab apphost deploy: run scripts/lab-apphost-build-push.sh first" >&2
  exit 1
fi
# shellcheck source=/dev/null
. "$digests"
for tool in kubectl openssl sha256sum mise; do
  command -v "$tool" >/dev/null 2>&1 || { echo "lab apphost deploy: $tool is required" >&2; exit 1; }
done
mkdir -p "$work/rendered"
chmod 700 "$work"
secret_work="$(mktemp -d "$work/secrets.XXXXXX")"
chmod 700 "$secret_work"
trap 'rm -rf "$secret_work"' EXIT
stamp() { date -u +%Y-%m-%dT%H:%M:%SZ; }
say() { echo "[$(stamp)] lab apphost deploy: $*"; }

# Presence only. In particular this never reads database_url, credentials.json,
# hdm's tls.key or the OTLP headers and never applies an object under these names.
say "checking the homelab Secret inventory"
require_existing_secrets apphost-lab-pg apphost-lab-s3 openobserve-otlp apphost-hdm-tls

# The page-token key survives redeploys. The shared helper executes no generator
# and performs no apply when this Secret already exists.
lab_ensure_generated_secret apphost-lab-page-key page-token.key "$secret_work/page-token.key" \
  openssl rand -out "$secret_work/page-token.key" 32

admin_files=(admin-ca.key admin-ca.crt admin-server.key admin-server.crt admin-client.key admin-client.crt)
admin_local_complete() {
  local file
  for file in "${admin_files[@]}"; do
    [ -s "$work/$file" ] || return 1
  done
}
admin_local_absent() {
  local file
  for file in "${admin_files[@]}"; do
    if [ -e "$work/$file" ]; then
      return 1
    fi
  done
}
generate_admin_material() {
  "$openssl_bin" genrsa -out "$work/admin-ca.key" 2048 >/dev/null 2>&1
  "$openssl_bin" req -x509 -new -key "$work/admin-ca.key" -sha256 -days 3650 \
    -subj "/CN=apphost-lab-admin-ca" -out "$work/admin-ca.crt"

  "$openssl_bin" genrsa -out "$work/admin-server.key" 2048 >/dev/null 2>&1
  "$openssl_bin" req -new -key "$work/admin-server.key" -subj "/CN=apphost-admin" \
    -out "$secret_work/admin-server.csr"
  cat > "$secret_work/admin-server.ext" <<'EOF'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:apphost-admin,DNS:localhost,IP:127.0.0.1
EOF
  "$openssl_bin" x509 -req -in "$secret_work/admin-server.csr" \
    -CA "$work/admin-ca.crt" -CAkey "$work/admin-ca.key" -CAcreateserial \
    -out "$work/admin-server.crt" -days 825 -sha256 \
    -extfile "$secret_work/admin-server.ext" >/dev/null 2>&1

  "$openssl_bin" genrsa -out "$work/admin-client.key" 2048 >/dev/null 2>&1
  "$openssl_bin" req -new -key "$work/admin-client.key" -subj "/CN=lab-lead" \
    -out "$secret_work/admin-client.csr"
  cat > "$secret_work/admin-client.ext" <<'EOF'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = clientAuth
EOF
  "$openssl_bin" x509 -req -in "$secret_work/admin-client.csr" \
    -CA "$work/admin-ca.crt" -CAkey "$work/admin-ca.key" \
    -out "$work/admin-client.crt" -days 825 -sha256 \
    -extfile "$secret_work/admin-client.ext" >/dev/null 2>&1
  chmod 0600 "$work/admin-ca.key" "$work/admin-server.key" "$work/admin-client.key"
  chmod 0644 "$work/admin-ca.crt" "$work/admin-server.crt" "$work/admin-client.crt"
}

openssl_bin="${OPENSSL_BIN:-openssl}"
if require_group apphost-lab-admin-tls; then
  if admin_local_absent; then
    say "generating the local admin CA and server and client certificates"
    generate_admin_material
  elif admin_local_complete; then
    say "reusing local admin material to restore the missing generated Secret"
  else
    echo "lab apphost deploy: local admin material is incomplete; restore or remove the whole build/lab/apphost admin group" >&2
    exit 1
  fi
  create_secret apphost-lab-admin-tls \
    "f:tls.crt=$work/admin-server.crt" \
    "f:tls.key=$work/admin-server.key" \
    "f:ca.crt=$work/admin-ca.crt"
else
  if ! admin_local_complete; then
    echo "lab apphost deploy: apphost-lab-admin-tls exists but its local admin group is incomplete; restore build/lab/apphost before redeploying" >&2
    exit 1
  fi
  say "reusing the existing apphost-lab-admin-tls and local admin certificates"
fi
if [ ! -s "$work/admin-client.key" ] || [ ! -s "$work/admin-client.crt" ]; then
  echo "lab apphost deploy: the local admin client pair is unavailable" >&2
  exit 1
fi
chmod 0600 "$work/admin-ca.key" "$work/admin-server.key" "$work/admin-client.key"

cert_pin() { "$openssl_bin" x509 -in "$1" -outform DER | sha256sum | awk '{print $1}'; }
pin="$(cert_pin "$work/admin-client.crt")"
case "$pin" in
  *[!0-9a-f]*|'') echo "lab apphost deploy: could not compute the admin client certificate pin" >&2; exit 1 ;;
esac
if [ "${#pin}" -ne 64 ]; then
  echo "lab apphost deploy: could not compute the admin client certificate pin" >&2
  exit 1
fi
say "rendering the lab-lead admin pin into apphost-admins"
lab_run 30s "${kube[@]}" kustomize deploy/k8s/apphost-lab > "$rendered_base"
sed "s/@APPHOST_LAB_ADMIN_CLIENT_CERT_SHA256@/$pin/g" "$rendered_base" > "$rendered"
if grep -Fq '@APPHOST_LAB_ADMIN_CLIENT_CERT_SHA256@' "$rendered"; then
  echo "lab apphost deploy: the generated admin pin placeholder remains" >&2
  exit 1
fi
if ! lab_rendered_digests_ok "$rendered" APPHOST_IMAGE; then
  exit 1
fi
say "running the manifest guard"
if ! lab_run 2m mise exec -- go run ./scripts/labguards manifest "$rendered" deploy/k8s/apphost-lab; then
  echo 'lab apphost deploy: raw or rendered manifests violate their structural invariants or contain placeholders' >&2
  exit 1
fi

say "applying the guarded manifests to apphost-lab"
lab_run 60s "${kube[@]}" apply -f - < "$rendered"
say "waiting for apphost"
lab_run 300s "${kube[@]}" -n "$namespace" rollout status deployment/apphost --timeout=240s
say "final status"
lab_run 30s "${kube[@]}" -n "$namespace" get deployments,pods -o wide
