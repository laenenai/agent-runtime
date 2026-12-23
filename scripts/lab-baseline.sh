#!/usr/bin/env bash
# Run the unchanged Firecracker tests, 30 cold starts and three bounded
# known-failure experiments. Every workload is confined to sandboxd-lab.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=/dev/null
. scripts/lab-timeout.sh
lab_timeout_init
KUBECONFIG="${KUBECONFIG:-$HOME/.talos/pn55/kubeconfig}"
kube=(kubectl --kubeconfig "$KUBECONFIG" --request-timeout=20s)
namespace=sandboxd-lab
work="$PWD/build/lab"
results="$work/results/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$results" "$work/rendered"
# shellcheck source=/dev/null
. "$work/image-digests.env"

rendered="$work/rendered/manifests.yaml"
"${kube[@]}" kustomize deploy/k8s/sandboxd | sed \
  -e "s|zot.home.laenen.ai/agent-runtime/sandboxd-images:lab-l0|$SANDBOXD_IMAGES_IMAGE|g" \
  -e "s|zot.home.laenen.ai/agent-runtime/sandboxd:lab-l0|$SANDBOXD_IMAGE|g" \
  -e "s|zot.home.laenen.ai/agent-runtime/nats:2.15.3-alpine|$NATS_IMAGE|g" > "$rendered"

wait_job() {
  local timeout="$1" phase start=$SECONDS
  while (( SECONDS - start < timeout )); do
    phase="$(lab_run 30s "${kube[@]}" -n "$namespace" get job sandboxd-lab-driver -o jsonpath='{.status.succeeded}/{.status.failed}' 2>/dev/null || true)"
    case "$phase" in
      1/*) return 0 ;;
      */[1-9]*) return 1 ;;
    esac
    sleep 2
  done
  echo "lab baseline: driver wait timed out after ${timeout}s" >&2
  return 124
}

run_driver() {
  local mode="$1" timeout="$2" pod phase
  lab_run 90s "${kube[@]}" -n "$namespace" delete job sandboxd-lab-driver --ignore-not-found --wait=true >/dev/null || return
  lab_run 60s "${kube[@]}" apply -f "$rendered" >/dev/null || return
  if [ "$mode" = conformance ]; then
    lab_run 60s "${kube[@]}" -n "$namespace" patch job sandboxd-lab-driver --type=json -p "[
      {\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/command\",\"value\":[\"/usr/local/bin/node.test\"]},
      {\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/args\",\"value\":[\"-test.v\",\"-test.count=1\",\"-test.timeout=14m\",\"-test.run=TestFirecracker\"]},
      {\"op\":\"replace\",\"path\":\"/spec/activeDeadlineSeconds\",\"value\":$timeout},
      {\"op\":\"replace\",\"path\":\"/spec/suspend\",\"value\":false}
    ]" >/dev/null || return
  else
    lab_run 60s "${kube[@]}" -n "$namespace" patch job sandboxd-lab-driver --type=json -p "[
      {\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/args\",\"value\":[\"$mode\"]},
      {\"op\":\"replace\",\"path\":\"/spec/activeDeadlineSeconds\",\"value\":$timeout},
      {\"op\":\"replace\",\"path\":\"/spec/suspend\",\"value\":false}
    ]" >/dev/null || return
  fi
  phase=0
  wait_job "$timeout" || phase=$?
  pod="$(lab_run 30s "${kube[@]}" -n "$namespace" get pods -l job-name=sandboxd-lab-driver -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
  if [ -n "$pod" ]; then
    lab_run 30s "${kube[@]}" -n "$namespace" logs "$pod" > "$results/$mode.log" 2>&1 || true
  else
    printf 'lab baseline: no driver pod found for %s\n' "$mode" > "$results/$mode.log"
    echo "lab baseline: no driver pod found for $mode" >&2
  fi
  printf '%s\n' "$phase" > "$results/$mode.exit"
  echo "lab baseline: $mode exit=$phase log=$results/$mode.log"
  return "$phase"
}

wait_sandboxd() {
  lab_run 170s "${kube[@]}" -n "$namespace" wait --for=condition=ready pod \
    -l app.kubernetes.io/name=sandboxd --timeout=150s >/dev/null
}

run_driver provision 120
run_driver conformance 900 || true
run_driver cold-start 900 || true
run_driver promise1 240 || true
wait_sandboxd
run_driver promise9 240 || true
wait_sandboxd
run_driver f1 240 || true
wait_sandboxd

# Structured JSON result lines are safe to summarize: the experiments contain
# synthetic output only and never print credentials or guest file content.
grep -h '^{' "$results"/*.log > "$results/summary.jsonl" || true
cat "$results/summary.jsonl"
lab_run 30s "${kube[@]}" -n "$namespace" get statefulset,daemonset,pods -o wide
echo "lab baseline: evidence in $results"
