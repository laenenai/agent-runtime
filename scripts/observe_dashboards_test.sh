#!/usr/bin/env bash
# Proves scripts/observe-dashboards.sh load never writes to Kin's OpenObserve:
# a target on port 15080, or equal to Kin's configured address, is refused and
# no request is made. A stub server on a free port stands in for "Kin's
# configured address"; for the port-15080 case it is the HTTP proxy every
# request of the loader would go through, so a request is seen there and Kin's
# real instance is never contacted. Run by `mise run check`.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

tmp="$(mktemp -d "${TMPDIR:-/tmp}/observe-dashboards-test.XXXXXX")"
stub_pid=""
cleanup() {
  if [[ -n $stub_pid ]]; then
    kill "$stub_pid" 2>/dev/null || true
    wait "$stub_pid" 2>/dev/null || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

# The stub records every request line (proxied or direct) and answers 200 {}.
python3 - "$tmp/port" "$tmp/requests" <<'PY' &
import http.server, sys
port_file, log_file = sys.argv[1], sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def _any(self):
        with open(log_file, "a") as f:
            f.write(f"{self.command} {self.path}\n")
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"list":[],"dashboards":[]}')
    do_GET = do_POST = do_PUT = do_CONNECT = _any
    def log_message(self, *a):
        pass
srv = http.server.HTTPServer(("127.0.0.1", 0), H)
with open(port_file, "w") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
PY
stub_pid=$!
for _ in $(seq 1 50); do
  [[ -s $tmp/port ]] && break
  sleep 0.1
done
port="$(cat "$tmp/port")"
: >"$tmp/requests"

fail=0
# expect_refused NAME ENV...: runs the loader with ENV and asserts it exits
# non-zero, says "refused", and the stub saw no request.
expect_refused() {
  local name="$1"
  shift
  local out status=0
  out="$(env -i PATH="$PATH" HOME="$HOME" \
    OBSERVE_DASHBOARDS_USER=test OBSERVE_DASHBOARDS_PASSWORD=test-password \
    "$@" bash scripts/observe-dashboards.sh load 2>&1)" || status=$?
  if ((status == 0)) || [[ $out != *refused* ]]; then
    echo "FAIL ${name}: loader was not refused (status ${status}): ${out}" >&2
    fail=1
  fi
  if [[ -s $tmp/requests ]]; then
    echo "FAIL ${name}: a request was made: $(cat "$tmp/requests")" >&2
    fail=1
    : >"$tmp/requests"
  fi
}

# Port 15080 on any host, every request proxied to the stub.
expect_refused "port 15080" \
  OBSERVE_DASHBOARDS_URL="http://kin-openobserve.invalid:15080" \
  KIN_OPENOBSERVE_URL="http://127.0.0.1:${port}" \
  http_proxy="http://127.0.0.1:${port}" HTTP_PROXY="http://127.0.0.1:${port}" no_proxy="" NO_PROXY=""
expect_refused "port 15080 on loopback" \
  OBSERVE_DASHBOARDS_URL="http://localhost:15080/" \
  KIN_OPENOBSERVE_URL="http://127.0.0.1:${port}" \
  http_proxy="http://127.0.0.1:${port}" HTTP_PROXY="http://127.0.0.1:${port}" no_proxy="" NO_PROXY=""
# Kin's configured address on another port: the stub itself.
expect_refused "Kin's configured address" \
  OBSERVE_DASHBOARDS_URL="http://localhost:${port}" \
  KIN_OPENOBSERVE_URL="http://127.0.0.1:${port}"

# Control: another target is not refused and does reach its server, so the
# checks above would see a request if one were made.
out="$(env -i PATH="$PATH" HOME="$HOME" \
  OBSERVE_DASHBOARDS_USER=test OBSERVE_DASHBOARDS_PASSWORD=test-password \
  OBSERVE_DASHBOARDS_URL="http://127.0.0.1:${port}" KIN_OPENOBSERVE_URL="http://127.0.0.1:1" \
  bash scripts/observe-dashboards.sh load 2>&1)" || true
if [[ ! -s $tmp/requests ]]; then
  echo "FAIL control: the loader made no request to an allowed target: ${out}" >&2
  fail=1
fi

if ((fail)); then
  exit 1
fi
echo "observe_dashboards_test: ok"
