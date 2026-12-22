#!/usr/bin/env bash
# Proves the dev runtime never offers a tool it will refuse: every tool the dev
# stack's MCP targets declare (toolsd's proto tool names and the notes server's
# tools) is in dev.sh's BASELINE_TOOLS, the tenant baseline the runtime checks
# before it calls a tool. A write tool there still asks for approval first.
# Run by `mise run check`.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

fail=0
err() {
  echo "FAIL: $*" >&2
  fail=1
}

baseline="$(sed -n 's/^[[:space:]]*BASELINE_TOOLS=\([^[:space:]]*\).*/\1/p' scripts/dev.sh)"
if [[ -z $baseline ]]; then
  err "scripts/dev.sh sets no BASELINE_TOOLS"
fi
IFS=',' read -r -a permitted <<<"$baseline"

targets="$(sed -n 's/^[[:space:]]*MCP_TARGETS=\([^[:space:]]*\).*/\1/p' scripts/dev.sh)"
if [[ $targets != "notes,tools" ]]; then
  err "MCP_TARGETS is \"$targets\"; this check knows the notes and tools targets only — teach it the new one"
fi

offered=()
# toolsd (target "tools"): every MCP tool name in its protos.
while IFS= read -r name; do
  offered+=("$name")
done < <(sed -n 's/.*(mcp\.v1\.tool_name) = "\([^"]*\)".*/\1/p' proto/laenenai/tools/v1/*.proto)
# The notes server (target "notes").
while IFS= read -r name; do
  offered+=("$name")
done < <(sed -n 's/^[[:space:]]*Name:[[:space:]]*"\(notes\.[^"]*\)".*/\1/p' deploy/dev/mcp/notes/main.go)

if ((${#offered[@]} < 2)); then
  err "found only ${#offered[@]} offered tools; the extraction is broken"
fi

for tool in "${offered[@]}"; do
  found=0
  for p in "${permitted[@]}"; do
    if [[ $p == "$tool" ]]; then
      found=1
      break
    fi
  done
  if ((found == 0)); then
    err "the dev runtime offers $tool, but BASELINE_TOOLS in scripts/dev.sh does not permit it"
  fi
done

# dev-reset must use the controls owner: runtime is denied KV_controls stream
# deletion, so reset would abort before compose down. Both app-control buckets
# must be deleted or stale cancels survive the reset.
reset="$(<scripts/dev-reset.sh)"
if [[ $reset != *'NATS_USER="${NATS_USER:-apigw}"'* ||
  $reset != *'NATS_PASSWORD="${NATS_PASSWORD:-dev-apigw-password}"'* ]]; then
  err "dev-reset does not default to the apigw identity that manages controls"
fi
for bucket in KVControls KVAppCancels; do
  if [[ $reset != *"js.DeleteKeyValue(ctx, natsx.${bucket})"* ]]; then
    err "dev-reset does not delete natsx.${bucket}"
  fi
done

if ((fail)); then
  exit 1
fi
echo "dev_tools_test: ok (${#offered[@]} offered tools permitted)"
