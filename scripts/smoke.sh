#!/usr/bin/env bash
# End-to-end smoke test of the walking skeleton.
#
# Needs the dev stack running (see README): Restate + NATS (mise run dev-up),
# cmd/runtime (registered), cmd/bridge, cmd/sandboxd, cmd/devissuer and cmd/apigw.
# It asks the dev issuer for a run token (one per request: the gateway refuses a
# reused jti), uploads a CSV, asks a question whose answer the agent can only get
# by running code in the sandbox, and checks the final answer.
set -euo pipefail

api="${APIGW_URL:-http://localhost:8088}"
issuer="${DEV_ISSUER_URL:-http://127.0.0.1:18090}"
thread="smoke$RANDOM"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# token mints one run token for this smoke run's thread. The token is a
# credential: it goes into the request header below and is never printed.
token() {
  curl -fsS -X POST "$issuer/token" -H 'Content-Type: application/json' \
    -d "{\"user\":\"dev\",\"tenant\":\"dev\",\"space\":\"dev\",\"thread\":\"$thread\"}" | jq -r .token
}

# 1000 rows, 250 per region, in a shuffled order so the count is not visible
# from the first lines of the file.
{
  echo "region,amount"
  for i in $(seq 1 1000); do
    case $((i % 4)) in 0) r=north ;; 1) r=south ;; 2) r=east ;; 3) r=west ;; esac
    echo "$r,$((i * 7 % 101))"
  done
} > "$work/sample.csv"

content="$(base64 < "$work/sample.csv" | tr -d '\n')"
curl_api() {
  buf curl --schema proto --protocol connect \
    -H "Authorization: Bearer $(token)" "$@"
}

send="$(curl_api --data "{\"thread_id\":\"$thread\",\"message\":\"How many rows per region are in sample.csv? Answer as region=count pairs.\",\"dev_files\":[{\"name\":\"sample.csv\",\"content\":\"$content\"}]}" \
  "$api/laenenai.agentruntime.v1.ThreadService/SendMessage")"
run_id="$(jq -r .runId <<<"$send")"
echo "run: $run_id"

# WatchRun streams JSON messages until RUN_FINISHED or RUN_ERROR.
curl_api --data "{\"run_id\":\"$run_id\"}" \
  "$api/laenenai.agentruntime.v1.RunService/WatchRun" > "$work/events.json"

jq -r '.type + "  " + (.payloadJson // "" | .[0:140])' "$work/events.json" | grep -v TEXT_MESSAGE_CONTENT || true

final="$(jq -rs 'map(select(.type == "RUN_FINISHED"))[0].payloadJson // ""' "$work/events.json")"
if [[ -z "$final" ]]; then
  echo "FAIL: run did not finish" >&2
  exit 1
fi
answer="$(jq -r .final <<<"$final" | tr -d ' *`')"
for want in north=250 south=250 east=250 west=250; do
  if ! grep -q "$want" <<<"$answer"; then
    echo "FAIL: answer lacks $want: $answer" >&2
    exit 1
  fi
done
echo "PASS: $answer"
