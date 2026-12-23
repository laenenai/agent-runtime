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

# Invoked indirectly by the signal trap below.
# shellcheck disable=SC2329
cleanup_driver() {
  trap - INT TERM
  # Deleting the pod delivers SIGTERM to the signal-aware driver. Foreground
  # deletion then bounds the wait while it destroys its synthetic VMs.
  lab_run 150s "${kube[@]}" -n "$namespace" delete job sandboxd-lab-driver \
    --ignore-not-found --cascade=foreground --wait=true >/dev/null 2>&1 || true
  exit 143
}
trap cleanup_driver INT TERM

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
  local mode="$1" timeout="$2" pod phase=0 job_manifest args_expr
  case "$mode" in
    provision | conformance | cold-start | promise1 | promise9 | f1) ;;
    *) echo "lab baseline: unknown driver mode $mode" >&2; return 2 ;;
  esac
  args_expr="s|args: \[\"provision\"\]|args: [\"$mode\"]|"

  # A running Job's pod template is immutable. Render the final template before
  # creation instead of applying the base template and patching it per mode.
  job_manifest="$work/rendered/driver-$mode.yaml"
  if ! sed \
    -e "s|zot.home.laenen.ai/agent-runtime/sandboxd-images:lab-l0|$SANDBOXD_IMAGES_IMAGE|g" \
    -e "s|zot.home.laenen.ai/agent-runtime/sandboxd:lab-l0|$SANDBOXD_IMAGE|g" \
    -e "s|activeDeadlineSeconds: 900|activeDeadlineSeconds: $timeout|" \
    -e 's|suspend: true|suspend: false|' \
    -e "$args_expr" \
    deploy/k8s/sandboxd/test-driver-job.yaml > "$job_manifest"; then
    printf 'lab baseline: render failed for %s\n' "$mode" > "$results/$mode.log"
    printf '1\n' > "$results/$mode.exit"
    return 1
  fi

  lab_run 90s "${kube[@]}" -n "$namespace" delete job sandboxd-lab-driver --ignore-not-found --wait=true >/dev/null || phase=$?
  if [ "$phase" -eq 0 ]; then
    lab_run 60s "${kube[@]}" create -f "$job_manifest" >/dev/null || phase=$?
  fi
  if [ "$phase" -ne 0 ]; then
    printf 'lab baseline: driver preparation failed for %s with status %d\n' "$mode" "$phase" > "$results/$mode.log"
    printf '%s\n' "$phase" > "$results/$mode.exit"
    echo "lab baseline: $mode preparation failed with status $phase" >&2
    return "$phase"
  fi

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

failed_stages=0
run_mode() {
  local mode="$1" timeout="$2" phase
  phase=0
  run_driver "$mode" "$timeout" || phase=$?
  if [ "$phase" -ne 0 ]; then
    failed_stages=$((failed_stages + 1))
  fi
}

run_mode provision 120
run_mode conformance 900
run_mode cold-start 900
run_mode promise1 240
wait_sandboxd
run_mode promise9 240
wait_sandboxd
run_mode f1 240
wait_sandboxd

# Structured JSON result lines are safe to summarize: the experiments contain
# synthetic output only and never print credentials or guest file content.
grep -h '^{' "$results"/*.log > "$results/summary.jsonl" || true
cat "$results/summary.jsonl"
lab_run 30s "${kube[@]}" -n "$namespace" get statefulset,daemonset,pods -o wide
echo "lab baseline: evidence in $results"
if [ "$failed_stages" -ne 0 ]; then
  echo "lab baseline: $failed_stages required stage(s) failed or did not run" >&2
fi
exit "$failed_stages"
