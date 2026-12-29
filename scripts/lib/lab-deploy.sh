# Shared decision helpers for scripts/lab-runtime-deploy.sh: the deploy script
# sources this file instead of inlining the decisions, so scripts/
# lab_scripts_test.sh can source it too and drive the real functions with
# stub tools. Sourced, never executed. The deploy script owns the flow and
# defines the globals these functions read at call time — lab_run from
# scripts/lab-timeout.sh, the kube array, the namespace and say — so the
# probes can substitute a stub kubectl and a stub generator.
# shellcheck shell=bash

# secret_exists is tri-state: 0 means present, 1 means confirmed absent, and 2
# means the API probe failed. Callers must never turn a probe failure into a
# generation decision. Values are never requested or printed.
secret_exists() {
  local found
  if ! found="$(lab_run 30s "${kube[@]}" -n "$namespace" get secret "$1" -o name --ignore-not-found)"; then
    return 2
  fi
  [ -n "$found" ]
}

# require_group refuses a partially generated group: an existing member means
# the group was provisioned once and must be deleted whole to rotate.
require_group() {
  local present=0 absent=0 name status
  for name in "$@"; do
    if secret_exists "$name"; then
      present=$((present + 1))
    else
      status=$?
      if [ "$status" -ne 1 ]; then
        echo "lab runtime deploy: could not verify the generated Secret group ($*); refusing to regenerate after an API probe error" >&2
        exit 1
      fi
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

# require_existing_secrets checks only the presence of each named homelab-owned
# Secret. Values are never fetched: secret_exists asks kubectl for -o name.
require_existing_secrets() {
  local name status
  for name in "$@"; do
    if secret_exists "$name"; then
      continue
    else
      status=$?
    fi
    if [ "$status" -eq 1 ]; then
      echo "lab deploy: required homelab Secret $name is missing in $namespace" >&2
      return 1
    fi
    echo "lab deploy: could not verify the homelab Secret inventory in $namespace" >&2
    return 1
  done
}

# lab_ensure_generated_secret <name> <key> <dest> <generator command...>
# Generate and apply one lab-owned Secret only when the group is absent. The
# generator writes dest locally; create_secret carries it to kubectl by file and
# stdin. Existing Secrets are preserved without running the generator again.
lab_ensure_generated_secret() {
  local name="$1" key="$2" dest="$3"
  shift 3
  if require_group "$name"; then
    say "generating $name"
    lab_run 60s "$@"
    create_secret "$name" "f:$key=$dest"
  else
    say "reusing the existing $name"
  fi
}

# lab_ensure_age_identity <dest> <generator command...>
# The input age identity's generate-only-if-missing decision. When the
# input-age-identity Secret is missing, generate the identity through the
# given command into the 0600 file at dest and store that file through
# create_secret; when the Secret exists, reuse it. Regenerating despite an
# existing Secret would orphan every input the app already encrypted to the
# published recipient, so the decision never re-runs the generator for an
# existing identity.
lab_ensure_age_identity() {
  local dest="$1"
  shift
  if require_group input-age-identity; then
    say "generating the input age identity"
    lab_run 60s "$@"
    create_secret input-age-identity "f:input-age-identity.key=$dest"
  else
    say "reusing the existing input age identity"
  fi
}

# lab_rendered_digests_ok <rendered> <image variable>...
# Requires every named image variable to carry a real digest pin — the
# committed sha256:build-first placeholder is not one — and the rendered
# manifests to carry image: <repo>@<digest> for it. kustomize renders a
# digest-pinned image as <repo>@<digest>, dropping the tag, so the repository
# and the digest are compared, not the build's tag@digest.
lab_rendered_digests_ok() {
  local rendered="$1"
  shift
  local var ref repo pinned
  for var in "$@"; do
    ref="${!var}"
    case "$ref" in
      *@sha256:build-first)
        echo "lab runtime deploy: $var still carries the build-first placeholder; run scripts/lab-runtime-build-push.sh and commit the kustomization" >&2
        return 1
        ;;
      *@sha256:*) ;;
      *)
        echo "lab runtime deploy: $var is not digest-pinned" >&2
        return 1
        ;;
    esac
    repo="${ref%%@*}"
    repo="${repo%:*}"
    pinned="$repo@${ref#*@}"
    if ! grep -Fq -- "image: $pinned" "$rendered"; then
      echo "lab runtime deploy: the rendered manifests do not carry $var; run scripts/lab-runtime-build-push.sh and commit the kustomization" >&2
      return 1
    fi
  done
}
