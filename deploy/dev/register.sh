#!/usr/bin/env bash
# Register the local runtime endpoint with the dev Restate server.
#
# Run after `mise run dev-up` and `go run ./cmd/runtime`. The URI is the host
# address as seen from inside the Restate container, which is why it is
# host.docker.internal and not localhost. use_http_11 is required because the
# SDK endpoint is a plain HTTP/1.1 server, and force makes re-running this
# script idempotent.
set -euo pipefail

admin_url="${RESTATE_ADMIN_URL:-http://localhost:19070}"
runtime_url="${RUNTIME_URL:-http://host.docker.internal:9080}"

curl --fail --silent --show-error \
  --request POST \
  --header 'content-type: application/json' \
  --data "{\"uri\":\"${runtime_url}\",\"force\":true,\"use_http_11\":true}" \
  "${admin_url}/deployments"
echo
