#!/usr/bin/env bash
# Restart apphost after homelab renews apphost-hdm-tls: the process loads its
# leaf certificate at start and does not hot-reload it. This touches no Secret.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=/dev/null
. scripts/lab-timeout.sh
lab_timeout_init

KUBECONFIG="${KUBECONFIG:-$HOME/.talos/pn55/apphost-deployer.kubeconfig}"
kube=(kubectl --kubeconfig "$KUBECONFIG" --request-timeout=20s)
namespace=apphost-lab

if [ ! -s "$KUBECONFIG" ]; then
  echo "lab apphost restart: kubeconfig is missing" >&2
  exit 1
fi
# Singleton form recognised by labguards without treating the probe as network I/O.
# shellcheck disable=SC2043
for tool in kubectl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "lab apphost restart: $tool is required" >&2; exit 1; }
done

lab_run 60s "${kube[@]}" -n "$namespace" rollout restart deployment/apphost
lab_run 300s "${kube[@]}" -n "$namespace" rollout status deployment/apphost --timeout=240s
