#!/usr/bin/env bash
# End-to-end verification of the dev telemetry export: send one Kin-style
# SendMessage through the dev issuer and prove the trace, its span attributes and
# its logs reached agent-runtime's own OpenObserve with no forbidden key or
# canary value.
#
# It starts and stops nothing, and only reads from OpenObserve. By default it
# checks our instance (127.0.0.1:${AR_OPENOBSERVE_PORT:-15180}, credentials from
# the git-ignored deploy/dev/openobserve/.credentials). With
# OBSERVE_FORWARD_KIN=1 (the stack started with the forward-kin collector) it
# also checks that the same trace id reached Kin's instance (read-only, port
# KIN_OPENOBSERVE_PORT, default 15080), so cross-boundary trace links can be
# followed. The presence/absence key lists come from
# internal/telemetry/cmd/keys, the same lists the Go canary tests use.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

obs_port="${AR_OPENOBSERVE_PORT:-15180}"
obs_org="${AR_OPENOBSERVE_ORG:-default}"
obs_creds="deploy/dev/openobserve/.credentials"
if [[ ! -r $obs_creds ]]; then
  echo "observe: no ${obs_creds}; start the dev stack first: mise run dev" >&2
  exit 2
fi
# shellcheck source=/dev/null
source "$obs_creds"
obs_user="$AR_OPENOBSERVE_USER"
obs_pass="$AR_OPENOBSERVE_PASSWORD"
obs_base="http://127.0.0.1:${obs_port}"
if [[ $obs_port == 15080 ]]; then
  echo "observe: AR_OPENOBSERVE_PORT=15080 is Kin's instance, not ours" >&2
  exit 2
fi

issuer="${AR_DEV_ISSUER_URL:-http://127.0.0.1:${AR_DEV_ISSUER_PORT:-18095}}"
api="${AR_APIGW_URL:-http://127.0.0.1:${AR_APIGW_PORT:-8088}}"
bound_seconds="${OBSERVE_BOUND_SECONDS:-60}"

if ! curl -fsS --max-time 5 "${obs_base}/healthz" >/dev/null 2>&1; then
  echo "observe: our OpenObserve is not answering on ${obs_base}; start the dev stack: mise run dev" >&2
  exit 2
fi
if [[ ${OBSERVE_FORWARD_KIN:-} == 1 ]]; then
  kin_base="http://127.0.0.1:${KIN_OPENOBSERVE_PORT:-15080}"
  if ! curl -fsS --max-time 5 "${kin_base}/healthz" >/dev/null 2>&1; then
    echo "observe: OBSERVE_FORWARD_KIN=1 but Kin's OpenObserve is not answering on ${kin_base}" >&2
    exit 2
  fi
fi

if ! curl -fsS --max-time 5 "${issuer}/.well-known/jwks.json" >/dev/null 2>&1; then
  echo "observe: the dev stack is not up (no dev issuer at ${issuer}); start it with: mise run dev" >&2
  exit 1
fi
if ! curl -sS --max-time 5 -o /dev/null -X POST \
  "${api}/laenenai.agentruntime.v1.ThreadService/ListModels" \
  -H 'Content-Type: application/json' --data '{}' >/dev/null 2>&1; then
  echo "observe: the dev stack is not up (no gateway at ${api}); start it with: mise run dev" >&2
  exit 1
fi

tmp="$(mktemp -d "${TMPDIR:-/tmp}/observe-verify.XXXXXX")"
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT

random_hex="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
canary="CANARY-OBS-${random_hex}"
thread="thr-obs-${random_hex}"
tenant="obs${random_hex}"
space="sp${random_hex}"
user="usr${random_hex}"

# 1. Kin signs the thread's settings document. The ctx value is a canary and
# must never leave the process in telemetry.
jq -n --arg thread "$thread" --arg tenant "$tenant" --arg space "$space" \
  --arg owner "$user" --arg canary "$canary" \
  '{thread:$thread, tenant:$tenant, space:$space, owner:$owner, settings_version:1, ctx:{flowdoc:$canary}}' \
  >"$tmp/settings_req.json"
if ! curl -fsS --max-time 30 -X POST "${issuer}/settings" \
  -H 'Content-Type: application/json' --data-binary @"$tmp/settings_req.json" \
  >"$tmp/settings_resp.json"; then
  echo "observe: the dev issuer refused the settings request" >&2
  exit 1
fi
settings="$(jq -er '.settings' "$tmp/settings_resp.json" 2>/dev/null)" || {
  echo "observe: the dev issuer returned no settings document" >&2
  exit 1
}

# 2. CreateThread verifies the Kin-signed settings document.
jq -n --arg settings "$settings" '{settings:$settings}' >"$tmp/create_req.json"
create_status="$(curl -sS --max-time 30 -o "$tmp/create_resp.json" -w '%{http_code}' \
  -X POST "${api}/laenenai.agentruntime.threads.v1.ThreadService/CreateThread" \
  -H 'Content-Type: application/json' -H 'Connect-Protocol-Version: 1' \
  --data-binary @"$tmp/create_req.json")"
if [[ $create_status != 200 ]]; then
  echo "observe: CreateThread answered HTTP ${create_status}" >&2
  exit 1
fi
settings_version="$(jq -er '.settingsVersion // 1' "$tmp/create_resp.json" 2>/dev/null)" || settings_version=1

# 3. The dev file's canonical input-manifest digest and its base64 content. The
# name is a canary; the content is not sensitive.
read -r file_b64 file_sha inputs_digest <<<"$(python3 - "$canary" <<'PY'
import base64, hashlib, json, sys
canary = sys.argv[1]
content = b"observe verify file\n"
b64 = base64.b64encode(content).decode()
sha = hashlib.sha256(content).hexdigest()
manifest = {
    "v": 1,
    "inputs": [{
        "set": "dev",
        "name": canary + ".txt",
        "sha256": sha,
        "label": {"level": "public", "compartments": []},
    }],
}
canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
print(b64, sha, "sha256:" + hashlib.sha256(canonical.encode()).hexdigest())
PY
)"

# 4. Mint one message token committing to the input manifest and decode its jti
# (the run's correlation id). The token itself is a credential and is never
# printed.
jq -n --arg user "$user" --arg tenant "$tenant" --arg space "$space" \
  --arg thread "$thread" --argjson version "$settings_version" --arg inputs "$inputs_digest" \
  '{user:$user, tenant:$tenant, space:$space, thread:$thread, settings_version:$version, inputs:$inputs}' \
  >"$tmp/message_req.json"
if ! curl -fsS --max-time 30 -X POST "${issuer}/message" \
  -H 'Content-Type: application/json' --data-binary @"$tmp/message_req.json" \
  >"$tmp/message_resp.json"; then
  echo "observe: the dev issuer refused the message token" >&2
  exit 1
fi
message_token="$(jq -er '.token' "$tmp/message_resp.json" 2>/dev/null)" || {
  echo "observe: the dev issuer returned no message token" >&2
  exit 1
}
jti="$(python3 - "$message_token" <<'PY'
import base64, json, sys
part = sys.argv[1].split(".")[1]
part += "=" * (-len(part) % 4)
print(json.loads(base64.urlsafe_b64decode(part))["jti"])
PY
)" || {
  echo "observe: the message token carries no jti" >&2
  exit 1
}
unset message_token

# 5. Send one Kin-style SendMessage: one user message (a canary) and one dev
# file whose name is a canary.
jq -n --arg thread "$thread" --arg canary "$canary" --arg name "${canary}.txt" \
  --arg content "$file_b64" \
  '{threadId:$thread, messages:[{id:"m-1", role:"user", content:$canary}], devFiles:[{name:$name, content:$content, level:"public"}]}' \
  >"$tmp/send_req.json"
# Read the token from a curl config file so it never appears in a process list.
printf 'header = "Authorization: Bearer %s"\n' "$(jq -r '.token' "$tmp/message_resp.json")" >"$tmp/curl.cfg"
send_status="$(curl -sS --max-time 60 -o "$tmp/send_resp.json" -w '%{http_code}' \
  -K "$tmp/curl.cfg" \
  -X POST "${api}/laenenai.agentruntime.v1.ThreadService/SendMessage" \
  -H 'Content-Type: application/json' -H 'Connect-Protocol-Version: 1' \
  --data-binary @"$tmp/send_req.json")"
rm -f "$tmp/curl.cfg" "$tmp/message_resp.json"
if [[ $send_status != 200 ]]; then
  echo "observe: SendMessage answered HTTP ${send_status}" >&2
  exit 1
fi
run_id="$(jq -er '.runId' "$tmp/send_resp.json" 2>/dev/null)" || {
  echo "observe: SendMessage returned no run id" >&2
  exit 1
}
echo "observe: sent one Kin-style SendMessage (run ${run_id}, correlation ${jti})"

# 6. Poll OpenObserve's _search API for the trace and then the logs, and assert
# the required spans and attributes arrived and no forbidden key or canary did.
keys_json="$(mise exec -- go run ./internal/telemetry/cmd/keys)"
export OBSERVE_BASE="$obs_base" OBSERVE_ORG="$obs_org" \
  OBSERVE_USER="$obs_user" OBSERVE_PASS="$obs_pass" \
  OBSERVE_BOUND_SECONDS="$bound_seconds" \
  MUST_APPEAR="$(jq -r '.must_appear | join(",")' <<<"$keys_json")" \
  MUST_NEVER_APPEAR="$(jq -r '.must_never_appear | join(",")' <<<"$keys_json")" \
  OBSERVE_JTI="$jti" OBSERVE_CANARY="$canary" OBSERVE_RUN_ID="$run_id" \
  OBSERVE_TRACE_FILE="$tmp/trace_id"
python3 - <<'PY'
import base64
import json
import os
import time
import urllib.error
import urllib.request

base = os.environ["OBSERVE_BASE"]
org = os.environ["OBSERVE_ORG"]
user = os.environ["OBSERVE_USER"]
password = os.environ["OBSERVE_PASS"]
jti = os.environ["OBSERVE_JTI"]
canary = os.environ["OBSERVE_CANARY"]
run_id = os.environ["OBSERVE_RUN_ID"]
must_appear = [k for k in os.environ["MUST_APPEAR"].split(",") if k]
must_never = [k for k in os.environ["MUST_NEVER_APPEAR"].split(",") if k]
bound = int(os.environ.get("OBSERVE_BOUND_SECONDS", "60"))
our_services = (
    "agent-runtime-apigw",
    "agent-runtime-runtime",
    "agent-runtime-sandboxd",
    "agent-runtime-toolsd",
    "agent-runtime-devissuer",
    "agent-runtime-bridge",
)
services_sql = ", ".join(f"'{name}'" for name in our_services)
auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def normalize(key):
    return key.replace(".", "_").replace("-", "_")


def search(kind, sql):
    now = time.time_ns() // 1_000
    body = json.dumps({
        "query": {
            "sql": sql,
            "start_time": now - 300_000_000,
            "end_time": now + 60_000_000,
            "from": 0,
            "size": 500,
        },
        "search_type": "other",
    }).encode()
    req = urllib.request.Request(
        f"{base}/api/{org}/_search?type={kind}",
        data=body,
        headers={"content-type": "application/json", "authorization": auth},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            return json.loads(res.read())
    except urllib.error.HTTPError as err:
        # OpenObserve answers a query error (such as code 20004, a field the
        # stream's schema does not have yet) with a JSON body; keep it so the
        # caller can tell "no such field" from "no records".
        try:
            body = json.loads(err.read())
        except Exception:
            body = {}
        return body if isinstance(body, dict) else {}
    except Exception:
        return {}


def search_hits(kind, sql):
    """Hits of one query. A field the stream has never seen (code 20004) means
    no record carries it yet, which is no hits, not an error."""
    res = search(kind, sql)
    if res.get("code") == 20004:
        return []
    return res.get("hits") or []


def values(hit):
    out = {}
    for key, value in hit.items():
        out[normalize(key)] = value
    return out


def has_key(hit, key):
    v = values(hit)
    n = normalize(key)
    return n in v and v[n] not in (None, "")


def all_keys(obj):
    found = set()
    if isinstance(obj, dict):
        for key, value in obj.items():
            found.add(normalize(key))
            found |= all_keys(value)
    elif isinstance(obj, list):
        for item in obj:
            found |= all_keys(item)
    return found


def forbidden_hits(hits, where):
    for hit in hits:
        present = all_keys(hit)
        bad_keys = sorted(normalize(k) for k in must_never if normalize(k) in present)
        if bad_keys:
            raise AssertionError(f"{where}: forbidden key(s) reached OpenObserve: {bad_keys}")
        if canary in json.dumps(hit, ensure_ascii=False):
            raise AssertionError(f"{where}: canary {canary} reached OpenObserve")

def service_names(hit):
    v = values(hit)
    name = v.get("service_name")
    return "" if name is None else str(name)


def has_required(names, hits):
    return all(
        any(values(h).get("operation_name") == name
            and service_names(h).startswith("agent-runtime-")
            for h in hits)
        for name in names
    )


deadline = time.time() + bound
trace_id = ""
run_span = None
trace_hits = []
last_traces = {}
while time.time() < deadline:
    # Only the run span and the gateway's RPC span carry correlation_id, so
    # find the trace from the run span first, then look at its whole span tree.
    last_traces = search("traces", f"SELECT * FROM \"default\" WHERE correlation_id = '{jti}'")
    correlated = last_traces.get("hits") or []
    for hit in correlated:
        values_ = values(hit)
        if values_.get("operation_name") != "run":
            continue
        if not service_names(hit).startswith("agent-runtime-"):
            continue
        if str(values_.get("correlation_id")) != jti:
            continue
        tid = values_.get("trace_id")
        if not tid:
            continue
        tid = str(tid)
        whole = search("traces", f"SELECT * FROM \"default\" WHERE trace_id = '{tid}'")
        hits = whole.get("hits") or correlated
        if not has_required(("run", "run.step", "llm.chat"), hits):
            continue
        trace_id = tid
        trace_hits = hits
        run_span = hit
        break
    if trace_id:
        break
    time.sleep(1)

if not trace_id:
    names = sorted({str(values(h).get("operation_name")) for h in (last_traces.get("hits") or [])})
    raise SystemExit(
        "observe: no trace with spans run, run.step and llm.chat from agent-runtime-* "
        f"arrived within {bound}s (last operation names: {names})"
    )

run_values = values(run_span)
if str(run_values.get("correlation_id")) != jti:
    raise SystemExit(
        f"observe: run span correlation_id = {run_values.get('correlation_id')!r}, want the token jti {jti!r}"
    )
# run_id and correlation_id belong on the run span; rpc.method is the gateway's
# RPC span attribute, so the remaining MustAppear keys may sit on another span of
# the same trace.
missing_run = [k for k in must_appear if k != "rpc.method" and not has_key(run_span, k)]
if missing_run:
    raise SystemExit(f"observe: run span is missing MustAppear key(s): {missing_run}")
missing_trace = [k for k in must_appear if not any(has_key(h, k) for h in trace_hits)]
if missing_trace:
    raise SystemExit(f"observe: trace is missing MustAppear key(s): {missing_trace}")

forbidden_hits(trace_hits, "trace spans")

# Check every recent span of our services as well, not only the verified trace.
recent_traces = search(
    "traces",
    f"SELECT * FROM \"default\" WHERE service_name IN ({services_sql})",
)
forbidden_hits(recent_traces.get("hits") or [], "recent spans")

# Poll the logs stream until at least one record is linked to the trace, by
# trace_id or by correlation_id. Each is its own query: OpenObserve refuses a
# query naming a field the stream has never received (code 20004), and an OR
# over both would fail as a whole while only one of them exists.
linked = []
logs_deadline = time.time() + bound
while time.time() < logs_deadline:
    by_trace = search_hits("logs", f"SELECT * FROM \"default\" WHERE trace_id = '{trace_id}'")
    by_correlation = search_hits("logs", f"SELECT * FROM \"default\" WHERE correlation_id = '{jti}'")
    seen = set()
    linked = []
    for hit in by_trace + by_correlation:
        key = json.dumps(hit, sort_keys=True)
        if key not in seen:
            seen.add(key)
            linked.append(hit)
    if linked:
        break
    time.sleep(1)
if not linked:
    raise SystemExit(
        f"observe: no log record linked to trace {trace_id} (by trace_id) or to "
        f"correlation {jti} (by correlation_id) arrived within {bound}s"
    )
forbidden_hits(linked, "linked logs")

# Every recent record of our services must be clean too, linked or not.
recent_logs = search_hits("logs", f"SELECT * FROM \"default\" WHERE service_name IN ({services_sql})")
forbidden_hits(recent_logs, "recent logs")

with open(os.environ["OBSERVE_TRACE_FILE"], "w") as f:
    f.write(trace_id)
print(
    f"observe: verified trace {trace_id} (run {run_id}, correlation {jti}) "
    f"with {len(trace_hits)} span(s), {len(linked)} linked log record(s) "
    f"and {len(recent_logs)} recent log record(s) checked"
)
PY

# 7. With forwarding, the same trace id must be in Kin's instance too. Read-only:
# one search, never a write.
if [[ ${OBSERVE_FORWARD_KIN:-} == 1 ]]; then
  KIN_BASE="$kin_base" KIN_ORG="${KIN_OPENOBSERVE_ORG:-default}" \
    KIN_USER="${KIN_OPENOBSERVE_USER:-root@example.com}" \
    KIN_PASS="${KIN_OPENOBSERVE_PASSWORD:-Complexpass!123}" \
    TRACE_ID="$(cat "$tmp/trace_id")" OBSERVE_BOUND_SECONDS="$bound_seconds" python3 - <<'PY'
import base64, json, os, time, urllib.request
base, org, trace_id = os.environ["KIN_BASE"], os.environ["KIN_ORG"], os.environ["TRACE_ID"]
auth = "Basic " + base64.b64encode(f"{os.environ['KIN_USER']}:{os.environ['KIN_PASS']}".encode()).decode()
deadline = time.time() + int(os.environ["OBSERVE_BOUND_SECONDS"])
while time.time() < deadline:
    now = time.time_ns() // 1_000
    body = json.dumps({"query": {"sql": f"SELECT trace_id FROM \"default\" WHERE trace_id = '{trace_id}'",
                                 "start_time": now - 300_000_000, "end_time": now + 60_000_000,
                                 "from": 0, "size": 1}, "search_type": "other"}).encode()
    req = urllib.request.Request(f"{base}/api/{org}/_search?type=traces", data=body, method="POST",
                                 headers={"content-type": "application/json", "authorization": auth})
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            if json.loads(res.read()).get("hits"):
                print(f"observe: trace {trace_id} is also in Kin's OpenObserve")
                raise SystemExit(0)
    except SystemExit:
        raise
    except Exception:
        pass
    time.sleep(1)
raise SystemExit(f"observe: trace {trace_id} did not reach Kin's OpenObserve through the collector")
PY
fi
