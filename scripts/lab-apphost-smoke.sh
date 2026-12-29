#!/usr/bin/env bash
# Offline-authored, online-only-when-run apphost lab smoke test. Health and
# admin traffic use bounded kubectl port-forwards. Responses are discarded and
# only status codes control the result; no bodies, headers or key material print.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=/dev/null
. scripts/lab-timeout.sh
lab_timeout_init
umask 077

KUBECONFIG="${KUBECONFIG:-$HOME/.talos/pn55/apphost-deployer.kubeconfig}"
kube=(kubectl --kubeconfig "$KUBECONFIG" --request-timeout=20s)
namespace=apphost-lab
work="$PWD/build/lab/apphost"
health_pid=
admin_pid=
cleanup() {
  if [ -n "$health_pid" ]; then
    kill "$health_pid" >/dev/null 2>&1 || true
    wait "$health_pid" >/dev/null 2>&1 || true
  fi
  if [ -n "$admin_pid" ]; then
    kill "$admin_pid" >/dev/null 2>&1 || true
    wait "$admin_pid" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM

if [ ! -s "$KUBECONFIG" ]; then
  echo "lab apphost smoke: kubeconfig is missing" >&2
  exit 1
fi
for tool in kubectl curl openssl python3; do
  command -v "$tool" >/dev/null 2>&1 || { echo "lab apphost smoke: $tool is required" >&2; exit 1; }
done
for file in admin-ca.crt admin-client.crt admin-client.key; do
  if [ ! -s "$work/$file" ]; then
    echo "lab apphost smoke: run scripts/lab-apphost-deploy.sh first; local admin material is incomplete" >&2
    exit 1
  fi
done
lb_ip="$(sed -n 's/.*lbipam\.cilium\.io\/ips: "\([^"]*\)".*/\1/p' deploy/k8s/apphost-lab/apphost-lb-ip.patch.yaml)"
if [ "$lb_ip" != "192.168.10.254" ]; then
  echo "lab apphost smoke: the LoadBalancer address does not match 192.168.10.254" >&2
  exit 1
fi

free_port() {
  lab_run 5s python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}
health_port="$(free_port)"
admin_port="$(free_port)"
lab_run 180s "${kube[@]}" -n "$namespace" port-forward deployment/apphost \
  "$health_port:9090" --address 127.0.0.1 > "$work/smoke-health-port-forward.log" 2>&1 &
health_pid=$!
lab_run 180s "${kube[@]}" -n "$namespace" port-forward service/apphost-admin \
  "$admin_port:9443" --address 127.0.0.1 > "$work/smoke-admin-port-forward.log" 2>&1 &
admin_pid=$!

ready_code=000
for ((attempt = 0; attempt < 30; attempt++)); do
  ready_code="$(lab_run 3s curl --silent --show-error --output /dev/null \
    --write-out '%{http_code}' "http://127.0.0.1:$health_port/readyz" 2>/dev/null || true)"
  if [ "$ready_code" = 200 ]; then
    break
  fi
  lab_run 2s sleep 1
done
if [ "$ready_code" != 200 ]; then
  echo "lab apphost smoke: /readyz did not return 200" >&2
  exit 1
fi

admin_code=000
for ((attempt = 0; attempt < 30; attempt++)); do
  admin_code="$(lab_run 3s curl --silent --show-error --output /dev/null \
    --write-out '%{http_code}' --request POST --header 'Content-Type: application/json' --data '{}' \
    --cacert "$work/admin-ca.crt" --cert "$work/admin-client.crt" --key "$work/admin-client.key" \
    --resolve "apphost-admin:$admin_port:127.0.0.1" \
    "https://apphost-admin:$admin_port/admin/v1/whoami" 2>/dev/null || true)"
  if [ "$admin_code" = 200 ]; then
    break
  fi
  lab_run 2s sleep 1
done
if [ "$admin_code" != 200 ]; then
  echo "lab apphost smoke: pinned-client /admin/v1/whoami did not return 200" >&2
  exit 1
fi

set +e
no_cert_code="$(lab_run 10s curl --silent --show-error --output /dev/null \
  --write-out '%{http_code}' --request POST --header 'Content-Type: application/json' --data '{}' \
  --cacert "$work/admin-ca.crt" --resolve "apphost-admin:$admin_port:127.0.0.1" \
  "https://apphost-admin:$admin_port/admin/v1/whoami" 2>/dev/null)"
no_cert_status=$?
set -e
if [ "$no_cert_code" = 200 ] || { [ "$no_cert_status" -eq 0 ] && [ "$no_cert_code" != 401 ] && [ "$no_cert_code" != 403 ]; }; then
  echo "lab apphost smoke: admin request without a client certificate was accepted" >&2
  exit 1
fi

# curl, not `openssl s_client`: macOS ships LibreSSL, whose s_client lacks
# -brief, and a command that always fails would make the unknown-SNI check
# pass vacuously. --resolve pins the LB address while sending the SNI; the
# known name must verify against the public chain (the server itself allows
# only TLS 1.3), and the
# unknown name must fail in the TLS handshake itself (curl exit 35).
set +e
known_sni_code="$(lab_run 15s curl --silent --output /dev/null \
  --resolve "hdm.apphost.home.laenen.ai:443:$lb_ip" \
  --write-out '%{http_code}' https://hdm.apphost.home.laenen.ai/ 2>/dev/null)"
known_sni_status=$?
lab_run 15s curl --silent --output /dev/null --insecure \
  --resolve "unknown.apphost.home.laenen.ai:443:$lb_ip" \
  https://unknown.apphost.home.laenen.ai/ >/dev/null 2>&1
unknown_sni_status=$?
set -e
if [ "$known_sni_status" -ne 0 ] || [ "$known_sni_code" = 000 ]; then
  echo "lab apphost smoke: the hdm SNI TLS handshake failed" >&2
  exit 1
fi
if [ "$unknown_sni_status" -ne 35 ]; then
  echo "lab apphost smoke: an unknown SNI did not fail its TLS handshake" >&2
  exit 1
fi

echo "lab apphost smoke: ready=200 admin_with_cert=200 admin_without_cert=refused known_sni=ok unknown_sni=refused"
