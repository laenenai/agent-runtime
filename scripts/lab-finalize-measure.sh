#!/usr/bin/env bash
# Measure staged finalize (stage-* publish -> digest verify -> ws-* Put ->
# stage purge) on the lab NATS in sandboxd-lab: one 100 MiB sanity run and
# three 500 MiB runs, each a fresh one-shot Job over the digest-pinned
# finalize-measure image. Every step is bounded by lab_run and stamped in UTC;
# results land in build/lab/results/<timestamp>-finalize/. The Job uses the
# lab runtime identity from the existing Secret and never prints it.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=/dev/null
. scripts/lab-timeout.sh
lab_timeout_init
KUBECONFIG="${KUBECONFIG:-$HOME/.talos/pn55/kubeconfig}"
kube=(kubectl --kubeconfig "$KUBECONFIG" --request-timeout=20s)
namespace=sandboxd-lab
work="$PWD/build/lab"
results="$work/results/$(date -u +%Y%m%dT%H%M%SZ)-finalize"
mkdir -p "$results" "$work/rendered"
# shellcheck source=/dev/null
. "$work/image-digests.env"

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$results/steps.log"; }

# Invoked indirectly by the signal trap below.
# shellcheck disable=SC2329
cleanup_job() {
  trap - INT TERM
  log "signal: deleting job finalize-measure"
  lab_run 150s "${kube[@]}" -n "$namespace" delete job finalize-measure \
    --ignore-not-found --cascade=foreground --wait=true >/dev/null 2>&1 || true
  exit 143
}
trap cleanup_job INT TERM

# wait_measure polls the Job's terminal status within one outer bound; each
# poll read carries its own deadline. 0 is success, 1 a failed Job, 124 a
# timeout.
wait_measure() {
  local timeout="$1" phase start=$SECONDS
  while (( SECONDS - start < timeout )); do
    phase="$(lab_run 30s "${kube[@]}" -n "$namespace" get job finalize-measure \
      -o jsonpath='{.status.succeeded}/{.status.failed}' 2>/dev/null || true)"
    case "$phase" in
      1/*) return 0 ;;
      */[1-9]*) return 1 ;;
    esac
    sleep 2
  done
  echo "finalize measure: job wait timed out after ${timeout}s" >&2
  return 124
}

# run_measure renders the final immutable Job template (digest-pinned image,
# run's MiB value, unsuspended), replaces any earlier Job, waits for its
# terminal state within the 20-minute step bound and records its log, exit
# status and UTC stamps.
run_measure() {
  local mib="$1" run="$2" phase=0 pod job_manifest
  job_manifest="$work/rendered/finalize-measure-${mib}mib-run${run}.yaml"
  sed \
    -e "s|zot.home.laenen.ai/agent-runtime/finalize-measure:lab-l0|$FINALIZE_MEASURE_IMAGE|g" \
    -e 's|suspend: true|suspend: false|' \
    -e "s|value: \"500\"|value: \"$mib\"|" \
    deploy/k8s/sandboxd/finalize-measure-job.yaml > "$job_manifest"
  grep -q "value: \"$mib\"$" "$job_manifest" || {
    echo "finalize measure: render failed for ${mib} MiB run $run" >&2
    return 2
  }
  log "${mib} MiB run $run: delete previous job"
  lab_run 90s "${kube[@]}" -n "$namespace" delete job finalize-measure \
    --ignore-not-found --wait=true >/dev/null || phase=$?
  if [ "$phase" -eq 0 ]; then
    log "${mib} MiB run $run: create job"
    lab_run 60s "${kube[@]}" -n "$namespace" create -f "$job_manifest" >/dev/null || phase=$?
  fi
  if [ "$phase" -eq 0 ]; then
    log "${mib} MiB run $run: wait (outer bound 20m)"
    wait_measure 1200 || phase=$?
  fi
  pod="$(lab_run 30s "${kube[@]}" -n "$namespace" get pods -l job-name=finalize-measure \
    -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
  if [ -n "$pod" ]; then
    log "${mib} MiB run $run: read pod logs ($pod)"
    lab_run 30s "${kube[@]}" -n "$namespace" logs "$pod" > "$results/finalize-${mib}mib-run${run}.log" 2>&1 || true
  else
    printf 'finalize measure: no pod found for %s MiB run %s\n' "$mib" "$run" \
      > "$results/finalize-${mib}mib-run${run}.log"
    echo "finalize measure: no pod found for ${mib} MiB run $run" >&2
  fi
  printf '%s\n' "$phase" > "$results/finalize-${mib}mib-run${run}.exit"
  log "${mib} MiB run $run: exit=$phase"
  return "$phase"
}

failed_runs=0
run_one() {
  local mib="$1" run="$2" phase
  phase=0
  run_measure "$mib" "$run" || phase=$?
  if [ "$phase" -ne 0 ]; then
    failed_runs=$((failed_runs + 1))
  fi
}

log "finalize measure: start; image=$FINALIZE_MEASURE_IMAGE"
run_one 100 1
run_one 500 1
run_one 500 2
run_one 500 3

log "cleanup: deleting job finalize-measure"
lab_run 90s "${kube[@]}" -n "$namespace" delete job finalize-measure \
  --ignore-not-found --cascade=foreground --wait=true >/dev/null
log "cleanup: confirm final state"
lab_run 30s "${kube[@]}" -n "$namespace" get job finalize-measure --ignore-not-found \
  > "$results/final-job.txt" || true
lab_run 30s "${kube[@]}" -n "$namespace" get pods -l job-name=finalize-measure \
  > "$results/final-pods.txt" || true
lab_run 30s "${kube[@]}" -n "$namespace" get statefulset,daemonset,pods -o wide \
  > "$results/final-state.txt"

grep -h 'finalize-measure: {' "$results"/finalize-*.log > "$results/summary.jsonl" || true
cat "$results/summary.jsonl"
cat "$results/final-job.txt" "$results/final-pods.txt"
log "finalize measure: $failed_runs run(s) failed; evidence in $results"
exit "$failed_runs"
