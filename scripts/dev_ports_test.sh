#!/usr/bin/env bash
# Proves the dev stack's default host ports are unique and outside Kin's list,
# that scripts/ports.sh lists every port variable dev.sh and compose.yaml
# read (with the same default), and that dev.sh refuses a port in Kin's list
# before starting anything. Run by `mise run check`.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
# shellcheck source=scripts/ports.sh
source scripts/ports.sh

fail=0
err() {
  echo "FAIL: $*" >&2
  fail=1
}

# 1. ports.sh: every default unique and outside Kin's list.
declare -a seen=()
for entry in "${AR_PORTS[@]}"; do
  read -r var def <<<"$entry"
  if is_kin_port "$def"; then
    err "${var} defaults to ${def}, a Kin port"
  fi
  for s in "${seen[@]+"${seen[@]}"}"; do
    if [[ $s == "$def" ]]; then
      err "${var} default ${def} is not unique"
    fi
  done
  seen+=("$def")
done

# 2. Every ${AR_*_PORT:-N} default in dev.sh, compose.yaml and the scripts that
# bind or reach the stack matches ports.sh, and no file binds a literal host
# port outside those variables.
files=(scripts/dev.sh deploy/dev/compose.yaml scripts/observe-verify.sh scripts/observe-dashboards.sh)
while IFS= read -r ref; do
  var="${ref%%:-*}"
  var="${var#\$\{}"
  def="${ref##*:-}"
  def="${def%\}}"
  want=""
  for entry in "${AR_PORTS[@]}"; do
    read -r v d <<<"$entry"
    [[ $v == "$var" ]] && want="$d"
  done
  if [[ -z $want ]]; then
    err "${var} (default ${def}) is not listed in scripts/ports.sh"
  elif [[ $want != "$def" ]]; then
    err "${var} defaults to ${def} in a script but ${want} in scripts/ports.sh"
  fi
  if is_kin_port "$def"; then
    err "${var} defaults to ${def}, a Kin port"
  fi
done < <(grep -ohE '\$\{AR_[A-Z_]+_PORT:-[0-9]+\}' "${files[@]}" | sort -u)
# compose host bindings must all go through a variable.
if grep -nE '^\s*-\s*"127\.0\.0\.1:[0-9]+:' deploy/dev/compose.yaml; then
  err "compose.yaml binds a literal host port; use an AR_*_PORT variable"
fi

# 3. dev.sh refuses a port in Kin's list and starts nothing: docker, mise and
# go are stubs that record any call.
tmp="$(mktemp -d "${TMPDIR:-/tmp}/dev-ports-test.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
for tool in docker mise go; do
  printf '#!/bin/sh\necho "%s $*" >>"%s/calls"\nexit 0\n' "$tool" "$tmp" >"$tmp/bin/$tool"
  chmod +x "$tmp/bin/$tool"
done
status=0
out="$(PATH="$tmp/bin:$PATH" AR_OPENOBSERVE_PORT=15080 bash scripts/dev.sh 2>&1)" || status=$?
if ((status == 0)); then
  err "dev.sh with AR_OPENOBSERVE_PORT=15080 did not refuse"
fi
if [[ $out != *15080* || $out != *AR_OPENOBSERVE_PORT* ]]; then
  err "dev.sh's refusal does not name the port and its variable: ${out}"
fi
if [[ -s $tmp/calls ]]; then
  err "dev.sh started something before refusing: $(cat "$tmp/calls")"
fi

if ((fail)); then
  exit 1
fi
echo "dev_ports_test: ok"
