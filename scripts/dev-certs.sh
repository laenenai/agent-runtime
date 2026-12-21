#!/usr/bin/env bash
# Generate the development TLS certificates and the Restate request-identity
# key into build/dev/certs/ (git-ignored).
#
# The files are idempotent: an existing key is never replaced, because Restate
# and every connected client must keep trusting the same identity across a
# restart. Delete the directory to rotate everything.
#
# Files:
#   ca.pem, ca-key.pem                 self-signed CA
#   server.pem, server-key.pem         NATS listener for "nats", "localhost"
#                                      and 127.0.0.1
#   restate-identity.pem               Ed25519 private key for Restate request
#                                      signing (mode 0600)
#   restate-identity.pub               "publickeyv1_..." given to cmd/runtime
#   tool-signing.pem                   Ed25519 key for runtime-issued tool
#                                      tokens (mode 0600)
#   tool-jwks.json                     its public key set, mounted read-only
#                                      into agentgateway (public)
#   caller-apigw.pem                   Ed25519 key cmd/apigw signs its
#                                      Restate handler calls with (mode 0600)
#   caller-runtime.pem                 the same for cmd/runtime's own
#                                      goroutines (role runtime-internal)
#   caller-bridge.pem                  the same for cmd/bridge's result
#                                      delivery (role bridge)
#   caller-registry.json               the caller registry cmd/runtime
#                                      verifies every public handler (the
#                                      gates and AppControl) against
#                                      (public keys only)
set -euo pipefail

cd "$(dirname "$0")/.."

certs_dir="build/dev/certs"
mkdir -p "$certs_dir"
chmod 700 "$certs_dir"

openssl_bin="${OPENSSL_BIN:-}"
if [[ -z $openssl_bin ]]; then
  for candidate in \
    "$(command -v openssl 2>/dev/null || true)" \
    /opt/homebrew/bin/openssl \
    /usr/local/bin/openssl \
    /opt/homebrew/opt/openssl@3/bin/openssl \
    /usr/local/opt/openssl@3/bin/openssl; do
    if [[ -n $candidate && -x $candidate ]] && "$candidate" version 2>/dev/null | grep -qE '^OpenSSL ([3-9])\.'; then
      openssl_bin="$candidate"
      break
    fi
  done
fi
if [[ -z $openssl_bin ]]; then
  echo "dev-certs: OpenSSL 3+ is required (macOS: brew install openssl@3, then retry)" >&2
  exit 1
fi

# --- CA --------------------------------------------------------------------

if [[ ! -s "$certs_dir/ca.pem" || ! -s "$certs_dir/ca-key.pem" ]]; then
  (
    umask 077
    "$openssl_bin" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
      -out "$certs_dir/ca-key.pem"
  )
  "$openssl_bin" req -x509 -new -key "$certs_dir/ca-key.pem" -sha256 -days 3650 \
    -subj "/CN=agent-runtime-dev-ca" -out "$certs_dir/ca.pem"
fi

# --- NATS server certificate ----------------------------------------------

if [[ ! -s "$certs_dir/server.pem" || ! -s "$certs_dir/server-key.pem" ]]; then
  (
    umask 077
    "$openssl_bin" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
      -out "$certs_dir/server-key.pem"
  )
  csr="$(mktemp "${TMPDIR:-/tmp}/agent-runtime-csr.XXXXXX")"
  ext="$(mktemp "${TMPDIR:-/tmp}/agent-runtime-ext.XXXXXX")"
  trap 'rm -f "$csr" "$ext"' EXIT
  "$openssl_bin" req -new -key "$certs_dir/server-key.pem" -subj "/CN=nats" -out "$csr"
  cat >"$ext" <<'EOF'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:nats,DNS:localhost,IP:127.0.0.1
EOF
  "$openssl_bin" x509 -req -in "$csr" -CA "$certs_dir/ca.pem" \
    -CAkey "$certs_dir/ca-key.pem" -CAcreateserial \
    -out "$certs_dir/server.pem" -days 825 -sha256 -extfile "$ext"
  rm -f "$csr" "$ext"
  trap - EXIT
fi

# --- Restate request identity ---------------------------------------------

if [[ ! -s "$certs_dir/restate-identity.pem" ]]; then
  (
    umask 077
    "$openssl_bin" genpkey -algorithm ed25519 -out "$certs_dir/restate-identity.pem"
  )
fi

# Restate expects "publickeyv1_" plus the base58 encoding of the raw 32-byte
# Ed25519 public key. The DER SubjectPublicKeyInfo is 44 bytes, so its last 32
# bytes are the key.
public_key="$(
  "$openssl_bin" pkey -in "$certs_dir/restate-identity.pem" -pubout -outform DER 2>/dev/null |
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

chmod 600 "$certs_dir/ca-key.pem" "$certs_dir/server-key.pem" "$certs_dir/restate-identity.pem"
chmod 644 "$certs_dir/ca.pem" "$certs_dir/server.pem"
printf 'publickeyv1_%s\n' "$public_key" >"$certs_dir/restate-identity.pub"
chmod 644 "$certs_dir/restate-identity.pub"

# --- Tool-token signing key ------------------------------------------------
#
# The runtime signs one short-lived token per MCP call with this Ed25519 key.
# agentgateway validates the token against tool-jwks.json, mounted read-only.
# The key is never printed and never leaves the git-ignored certs directory;
# only the public key set is published.

if [[ ! -s "$certs_dir/tool-signing.pem" ]]; then
  (
    umask 077
    "$openssl_bin" genpkey -algorithm ed25519 -out "$certs_dir/tool-signing.pem"
  )
fi
chmod 600 "$certs_dir/tool-signing.pem"

tool_pub_x="$(
  "$openssl_bin" pkey -in "$certs_dir/tool-signing.pem" -pubout -outform DER 2>/dev/null |
    tail -c 32 |
    base64 | tr '+/' '-_' | tr -d '='
)"
# RFC 7638 thumbprint, the same kid toolauth.KeyID computes in Go.
tool_kid="$(
  python3 - "$tool_pub_x" <<'PY'
import base64, hashlib, json, sys
x = sys.argv[1]
canonical = json.dumps({"crv": "Ed25519", "kty": "OKP", "x": x}, separators=(",", ":"), sort_keys=True)
print(base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).rstrip(b"=").decode())
PY
)"
cat >"$certs_dir/tool-jwks.json" <<EOF
{"keys":[{"kty":"OKP","crv":"Ed25519","x":"$tool_pub_x","kid":"$tool_kid","alg":"EdDSA","use":"sig"}]}
EOF
chmod 644 "$certs_dir/tool-jwks.json"

# Caller keys (docs/runbooks/caller-keys.md): one Ed25519 key per caller role,
# separate from the tool signing key. The private keys stay in the certs
# directory and are never printed; the registry holds only public keys.
caller_x() {
  "$openssl_bin" pkey -in "$1" -pubout -outform DER 2>/dev/null |
    tail -c 32 |
    base64 | tr '+/' '-_' | tr -d '='
}
for role in apigw runtime bridge; do
  if [[ ! -s "$certs_dir/caller-$role.pem" ]]; then
    (
      umask 077
      "$openssl_bin" genpkey -algorithm ed25519 -out "$certs_dir/caller-$role.pem"
    )
  fi
  chmod 600 "$certs_dir/caller-$role.pem"
done
cat >"$certs_dir/caller-registry.json" <<EOF
{"callers":{
  "apigw":{"keys":{"dev-apigw-1":"$(caller_x "$certs_dir/caller-apigw.pem")"},"allow":["RunSignalsGate/Transition","AppControl/Cancel","AppControl/EndThread","ThreadGate/Send","ThreadGate/End","ThreadGate/CreateThread","ThreadGate/PutSettings","ThreadGate/Claim","ThreadGate/Capabilities","ThreadGate/Settings","ThreadGate/Owner","RunGate/Cancel","ApprovalDeliveryGate/Deliver"]},
  "runtime-internal":{"keys":{"dev-runtime-1":"$(caller_x "$certs_dir/caller-runtime.pem")"},"allow":["RunSignalsGate/Transition","SandboxGate/StopCommand","RunGate/Cancel","RunGate/Abandon","RunSignalsGate/QueueState"]},
  "bridge":{"keys":{"dev-bridge-1":"$(caller_x "$certs_dir/caller-bridge.pem")"},"allow":["SandboxGate/DeliverResult","SandboxGate/GetAssignment"]}
}}
EOF
chmod 644 "$certs_dir/caller-registry.json"

echo "dev-certs: wrote TLS material and Restate identity to $certs_dir"
