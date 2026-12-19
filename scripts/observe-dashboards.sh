#!/usr/bin/env bash
# The runtime's OpenObserve dashboards (deploy/observe/dashboards/*.json).
#
#   observe-dashboards.sh check   offline: parse every dashboard and run the
#                                 Go reference tests (metrics exist, labels on
#                                 the allow-list, neutral: service agent-runtime*
#                                 and the runtime's labels only)
#   observe-dashboards.sh load    import them into an OpenObserve through its
#                                 dashboards API, into one folder, updating a
#                                 dashboard of the same title instead of adding
#                                 a second one
#
# load's target defaults to our local instance and is a setting for any other
# deployment:
#   OBSERVE_DASHBOARDS_URL     default http://127.0.0.1:${AR_OPENOBSERVE_PORT:-15180}
#   OBSERVE_DASHBOARDS_ORG     default "default"
#   OBSERVE_DASHBOARDS_FOLDER  default "agent-runtime"
#   OBSERVE_DASHBOARDS_USER / OBSERVE_DASHBOARDS_PASSWORD
#                              default: the generated dev credentials in
#                              deploy/dev/openobserve/.credentials
# It never writes to Kin's instance: a target on port 15080, or equal to Kin's
# configured address (KIN_OPENOBSERVE_URL, default http://127.0.0.1:15080), is
# refused before any request, whatever else is set. Credentials are never
# printed.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

dir="deploy/observe/dashboards"

case "${1:-}" in
check)
  for f in "$dir"/*.json; do
    if ! jq -e . "$f" >/dev/null; then
      echo "dashboards: $f is not valid JSON" >&2
      exit 1
    fi
  done
  mise exec -- go test ./internal/telemetry/ -run '^(TestDashboardMetricsExist|TestDashboardsNeutral)$' -count=1
  ;;
load)
  url="${OBSERVE_DASHBOARDS_URL:-http://127.0.0.1:${AR_OPENOBSERVE_PORT:-15180}}"
  org="${OBSERVE_DASHBOARDS_ORG:-default}"
  folder="${OBSERVE_DASHBOARDS_FOLDER:-agent-runtime}"
  kin_url="${KIN_OPENOBSERVE_URL:-http://127.0.0.1:${KIN_OPENOBSERVE_PORT:-15080}}"
  echo "dashboards: target ${url} (org ${org}, folder ${folder})"

  # The refusal runs before anything else touches the network.
  if ! python3 - "$url" "$kin_url" <<'PY'; then
import sys
from urllib.parse import urlsplit

def norm(u):
    s = urlsplit(u)
    port = s.port or (443 if s.scheme == "https" else 80)
    host = (s.hostname or "").lower()
    if host in ("localhost", "::1") or host.startswith("127."):
        host = "loopback"
    return s.scheme.lower(), host, port

target, kin = norm(sys.argv[1]), norm(sys.argv[2])
if target[2] == 15080:
    print("dashboards: refused: port 15080 is Kin's OpenObserve; agent-runtime never writes to it", file=sys.stderr)
    sys.exit(1)
if target == kin:
    print("dashboards: refused: the target is Kin's configured OpenObserve; agent-runtime never writes to it", file=sys.stderr)
    sys.exit(1)
PY
    exit 1
  fi

  user="${OBSERVE_DASHBOARDS_USER:-}"
  pass="${OBSERVE_DASHBOARDS_PASSWORD:-}"
  if [[ -z $user || -z $pass ]]; then
    creds="deploy/dev/openobserve/.credentials"
    if [[ ! -r $creds ]]; then
      echo "dashboards: no credentials: set OBSERVE_DASHBOARDS_USER and OBSERVE_DASHBOARDS_PASSWORD, or start the dev stack (mise run dev) to generate ${creds}" >&2
      exit 1
    fi
    # shellcheck source=/dev/null
    source "$creds"
    user="$AR_OPENOBSERVE_USER"
    pass="$AR_OPENOBSERVE_PASSWORD"
  fi
  OBSERVE_URL="$url" OBSERVE_ORG="$org" OBSERVE_FOLDER="$folder" \
    OBSERVE_USER="$user" OBSERVE_PASS="$pass" OBSERVE_DIR="$dir" python3 - <<'PY'
import base64
import glob
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

base = os.environ["OBSERVE_URL"].rstrip("/")
org = urllib.parse.quote(os.environ["OBSERVE_ORG"], safe="")
folder_name = os.environ["OBSERVE_FOLDER"]
auth = "Basic " + base64.b64encode(
    f"{os.environ['OBSERVE_USER']}:{os.environ['OBSERVE_PASS']}".encode()).decode()


def call(method, path, body=None, missing_ok=False):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, method=method, headers={
        "authorization": auth, "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as res:
            raw = res.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        if missing_ok and err.code == 404:
            return None
        # The body is OpenObserve's error message; it carries no credential.
        detail = err.read().decode(errors="replace")[:300]
        sys.exit(f"dashboards: {method} {path} answered {err.code}: {detail}")
    except urllib.error.URLError as err:
        sys.exit(f"dashboards: {method} {path} failed: {err.reason}")


# OpenObserve v0.14+ serves dashboard folders at /api/v2/{org}/folders/dashboards;
# older versions at /api/{org}/folders.
folders_path = f"/api/v2/{org}/folders/dashboards"
listing = call("GET", folders_path, missing_ok=True)
if listing is None:
    folders_path = f"/api/{org}/folders"
    listing = call("GET", folders_path)
folders = (listing or {}).get("list", [])
folder = next((f for f in folders if f.get("name") == folder_name), None)
if folder is None:
    folder = call("POST", folders_path, {"name": folder_name, "description": "agent-runtime dashboards"})
    print(f"dashboards: created folder {folder_name}")
folder_id = folder.get("folderId") or folder.get("folder_id")
if not folder_id:
    sys.exit("dashboards: OpenObserve returned no folder id")

existing = {}
listing = call("GET", f"/api/{org}/dashboards?folder={urllib.parse.quote(folder_id)}")
for d in listing.get("dashboards", []):
    inner = d
    for key in ("v5", "v4", "v3", "v2", "v1"):
        if isinstance(d.get(key), dict):
            inner = d[key]
            break
    title = inner.get("title") or d.get("title")
    dash_id = inner.get("dashboardId") or d.get("dashboard_id")
    if title and dash_id:
        existing[title] = (dash_id, d.get("hash", ""))

for path in sorted(glob.glob(os.path.join(os.environ["OBSERVE_DIR"], "*.json"))):
    with open(path) as f:
        dash = json.load(f)
    title = dash["title"]
    q = f"folder={urllib.parse.quote(folder_id)}"
    if title in existing:
        dash_id, hash_ = existing[title]
        dash["dashboardId"] = dash_id
        call("PUT", f"/api/{org}/dashboards/{urllib.parse.quote(dash_id)}?{q}&hash={urllib.parse.quote(str(hash_))}", dash)
        print(f"dashboards: updated {title}")
    else:
        call("POST", f"/api/{org}/dashboards?{q}", dash)
        print(f"dashboards: created {title}")
PY
  ;;
*)
  echo "usage: scripts/observe-dashboards.sh check|load" >&2
  exit 2
  ;;
esac
