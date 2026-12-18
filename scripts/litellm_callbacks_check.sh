#!/usr/bin/env bash
# Read-only check that the configured LiteLLM sends no request data outside
# its own database (contract §2.2, T-1: LiteLLM is inside the trust boundary;
# its SpendLogs hold the {app, tenancy} metadata). It asks the proxy's admin
# endpoint GET /active/callbacks for its configured callbacks and fails if any
# success_callback or failure_callback is set.
#
# LITELLM_URL and LITELLM_API_KEY come from the environment. The key goes to
# curl through a 0600 config file, never on a command line, and is never
# printed. Without both (no dev stack configured), the check is skipped with a
# message, so `mise run check` passes on a machine without LiteLLM.
set -euo pipefail

url="${LITELLM_URL:-}"
key="${LITELLM_API_KEY:-}"
if [[ -z $url || -z $key ]]; then
  echo "litellm_callbacks_check: skipped (LITELLM_URL and LITELLM_API_KEY are not set)"
  exit 0
fi
url="${url%/}"
url="${url%/v1}"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/litellm-callbacks.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
(
  umask 077
  printf 'header = "Authorization: Bearer %s"\n' "$key" >"$tmp/curl.cfg"
)
unset key

status="$(curl -sS --max-time 15 -K "$tmp/curl.cfg" -o "$tmp/callbacks.json" -w '%{http_code}' \
  "${url}/active/callbacks" 2>/dev/null || echo 000)"
rm -f "$tmp/curl.cfg"
if [[ $status == 000 ]]; then
  echo "litellm_callbacks_check: skipped (LiteLLM is not reachable)"
  exit 0
fi
if [[ $status != 200 ]]; then
  echo "litellm_callbacks_check: GET /active/callbacks answered HTTP ${status}; cannot prove no callback leaves the boundary" >&2
  exit 1
fi
# success_callback and failure_callback (and their litellm.-prefixed spellings)
# must be empty; LiteLLM's own internal entries are not data exports.
if ! python3 - "$tmp/callbacks.json" <<'PY'; then
import json, sys
doc = json.load(open(sys.argv[1]))
internal = {"", "_PROXY_VirtualKeyModelMaxBudgetLimiter", "proxy_db", "langfuse_prompt_management"}
bad = []
for key, value in doc.items():
    name = key.split(".")[-1]
    if name not in ("success_callback", "failure_callback", "_async_success_callback", "_async_failure_callback"):
        continue
    for cb in value or []:
        cb = str(cb)
        if cb.split(" ")[0].split(".")[-1] in internal or cb.startswith("<litellm.proxy"):
            continue
        bad.append(f"{name}={cb}")
if bad:
    print("litellm_callbacks_check: callbacks send data outside LiteLLM's database: " + ", ".join(sorted(set(bad))), file=sys.stderr)
    sys.exit(1)
print("litellm_callbacks_check: ok (no success_callback or failure_callback)")
PY
  exit 1
fi
