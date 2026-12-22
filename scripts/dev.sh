#!/usr/bin/env bash
# One-command dev stack: Restate and NATS in docker, then the five Go
# processes supervised from this shell.
#
# The model gateway is the LiteLLM the team already uses with opencode. Its API
# key is resolved from the environment or opencode's own config and is passed
# only in the runtime process's environment: never on a command line, never in
# a log line, never printed.
#
# Infra containers are left running when this script stops, because restarting
# them costs more than the Go processes; `mise run dev-down` stops them.
set -euo pipefail

cd "$(dirname "$0")/.."

# --- ports -----------------------------------------------------------------
#
# Every host port this stack binds, and Kin's reserved list, live in
# scripts/ports.sh. A port in Kin's list, or held by a process that is not one
# of this stack's own containers, refuses the start before anything runs.
# shellcheck source=scripts/ports.sh
source scripts/ports.sh
if ! check_kin_ports; then
  exit 1
fi
if ! check_ports_free; then
  exit 1
fi

# RESET=1 discards all dev data before the stack starts; see mise run dev:reset.
if [[ ${RESET:-} == 1 ]]; then
  bash scripts/dev-reset.sh
fi

# --- development secrets ---------------------------------------------------
#
# Certificates and the Restate request-identity key are generated once under
# build/dev/certs (git-ignored). JS_KEY encrypts JetStream at rest and is
# generated once into build/dev/secrets/js.key with mode 0600. Neither value is
# ever printed.
bash scripts/dev-certs.sh

certs_dir="build/dev/certs"
secrets_dir="build/dev/secrets"
mkdir -p "$secrets_dir"
chmod 700 "$secrets_dir"
js_key_file="$secrets_dir/js.key"
if [[ ! -s $js_key_file ]]; then
  (
    umask 077
    head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n' >"$js_key_file"
  )
fi
chmod 600 "$js_key_file"
# nats-server parses environment variables in its config as values: a hex key
# that starts with a digit is read as a number and the server refuses to start.
# A fixed letter prefix makes it a string and keeps the key stable across
# restarts (JetStream data is encrypted with it).
export JS_KEY="k$(cat "$js_key_file")"
# The bearer token the restate-exporter presents to the restate-query-proxy
# (R3 Task 16e): generated once, mode 0600, git-ignored, never printed. Both
# read it at start, so a new token needs both restarted.
query_proxy_token_file="$secrets_dir/restate-query-proxy.token"
if [[ ! -s $query_proxy_token_file ]]; then
  (
    umask 077
    head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n' >"$query_proxy_token_file"
  )
fi
chmod 600 "$query_proxy_token_file"
identity_public_key="$(cat "$certs_dir/restate-identity.pub")"

nats_ca="$certs_dir/ca.pem"
# These dev-only passwords must match deploy/dev/nats/nats.conf.
nats_runtime_password="dev-runtime-password"
nats_apigw_password="dev-apigw-password"
nats_bridge_password="dev-bridge-password"
nats_node_password="dev-node-password"
nats_artctl_password="dev-artctl-password"
nats_runtime_keys_password="dev-runtime-keys-password"
nats_gateway_keys_password="dev-gateway-keys-password"
nats_artctl_keys_password="dev-artctl-keys-password"
# The shared skill store's identity, alone in the SKILLS account.
nats_runtime_skills_password="dev-runtime-skills-password"

# --- telemetry -------------------------------------------------------------
#
# Telemetry goes to agent-runtime's own OpenObserve (compose service
# openobserve, 127.0.0.1:${AR_OPENOBSERVE_PORT:-15180}). Its dev-only root
# credentials are generated once into deploy/dev/openobserve/.credentials
# (mode 0600, git-ignored) and never printed. With OBSERVE_FORWARD_KIN=1 every
# exporter points at an OpenTelemetry Collector (profile forward-kin) that fans
# each signal out to ours and to Kin's OpenObserve (KIN_OPENOBSERVE_*; Kin's dev
# defaults otherwise). Without it nothing is sent to Kin's instance.
#
# The standard OTEL_* variables are for the Go processes; agentgateway's
# exporter takes a full /v1/traces URL and a CEL-quoted header value, so it gets
# its own pair.
obs_port="$(ar_port AR_OPENOBSERVE_PORT)"
obs_org="${AR_OPENOBSERVE_ORG:-default}"
obs_creds="deploy/dev/openobserve/.credentials"
if [[ ! -s $obs_creds ]]; then
  mkdir -p "$(dirname "$obs_creds")"
  (
    umask 077
    # OpenObserve wants upper, lower, digit and symbol; the random part is the
    # secret.
    obs_random="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)"
    printf 'AR_OPENOBSERVE_USER=%s\nAR_OPENOBSERVE_PASSWORD=%s\n' \
      "dev@agent-runtime.local" "Ar1!${obs_random}" >"$obs_creds"
  )
fi
chmod 600 "$obs_creds"
# shellcheck source=/dev/null
source "$obs_creds"
export AR_OPENOBSERVE_USER AR_OPENOBSERVE_PASSWORD AR_OPENOBSERVE_ORG="$obs_org"
obs_basic="$(printf '%s:%s' "$AR_OPENOBSERVE_USER" "$AR_OPENOBSERVE_PASSWORD" | base64 | tr -d '\n')"

compose_profiles=()
if [[ ${OBSERVE_FORWARD_KIN:-} == 1 ]]; then
  compose_profiles=(--profile forward-kin)
  kin_obs_port="${KIN_OPENOBSERVE_PORT:-15080}"
  kin_obs_org="${KIN_OPENOBSERVE_ORG:-default}"
  kin_basic="$(printf '%s:%s' "${KIN_OPENOBSERVE_USER:-root@example.com}" \
    "${KIN_OPENOBSERVE_PASSWORD:-Complexpass!123}" | base64 | tr -d '\n')"
  collector_port="$(ar_port AR_OTEL_COLLECTOR_PORT)"
  export AR_OURS_AUTH="Basic ${obs_basic}" \
    AR_KIN_AUTH="Basic ${kin_basic}" \
    AR_KIN_ENDPOINT="http://host.docker.internal:${kin_obs_port}/api/${kin_obs_org}"
  otel_endpoint="http://127.0.0.1:${collector_port}"
  otel_headers=""
  agentgateway_otel_endpoint="http://otel-collector:4318/v1/traces"
  agentgateway_otel_headers=""
  echo "telemetry: ours (127.0.0.1:${obs_port}) and Kin's (127.0.0.1:${kin_obs_port}) through the collector on 127.0.0.1:${collector_port}"
else
  otel_endpoint="http://127.0.0.1:${obs_port}/api/${obs_org}"
  otel_headers="Authorization=Basic ${obs_basic}"
  agentgateway_otel_endpoint="http://openobserve:5080/api/${obs_org}/v1/traces"
  agentgateway_otel_headers="Authorization=\"Basic ${obs_basic}\""
  echo "telemetry: our OpenObserve on 127.0.0.1:${obs_port}"
fi
export OTEL_EXPORTER_OTLP_ENDPOINT="$otel_endpoint" \
  OTEL_EXPORTER_OTLP_PROTOCOL="http/protobuf" \
  OTEL_EXPORTER_OTLP_HEADERS="$otel_headers" \
  OTEL_LOGS_EXPORTER="otlp" \
  AR_AGENTGATEWAY_OTEL_ENDPOINT="$agentgateway_otel_endpoint" \
  AR_AGENTGATEWAY_OTEL_HEADERS="$agentgateway_otel_headers"

# await_openobserve: waits up to 60 s for our OpenObserve's /healthz.
await_openobserve() {
  local deadline=$((SECONDS + 60))
  while ((SECONDS < deadline)); do
    if curl -fsS --max-time 2 "http://127.0.0.1:${obs_port}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "dev: our OpenObserve did not answer /healthz on 127.0.0.1:${obs_port} within 60s — see: docker compose -f deploy/dev/compose.yaml logs openobserve" >&2
  return 1
}

# `mise run dev-up` starts just the containers; it still needs the same
# certificates and encryption key, so it comes through this path rather than
# asking the developer to reproduce the generation by hand.
if [[ ${1:-} == "--infra-only" ]]; then
  echo "infra: docker compose up -d --build"
  docker compose -f deploy/dev/compose.yaml ${compose_profiles[@]+"${compose_profiles[@]}"} up -d --build
  await_openobserve
  exit 0
fi

nats_port="${AR_NATS_PORT:-14222}"
ingress_port="${AR_RESTATE_INGRESS_PORT:-18080}"
admin_port="${AR_RESTATE_ADMIN_PORT:-19070}"
searxng_port="${AR_SEARXNG_PORT:-18888}"
runtime_port="$(ar_port AR_RUNTIME_PORT)"
apigw_port="$(ar_port AR_APIGW_PORT)"
runtime_addr=":${runtime_port}"
apigw_addr=":${apigw_port}"
# The restate-query-proxy listens on loopback only; it alone holds the Restate
# admin URL (R3 Task 16e, docs/runbooks/restate.md).
query_proxy_port="$(ar_port AR_RESTATE_QUERY_PROXY_PORT)"
query_proxy_addr="127.0.0.1:${query_proxy_port}"
# The restate-ingress-guard (R3 Task 16h) is the default-deny edge in front
# of the Restate ingress: it forwards only the signed gates and no /restate/*
# route. Loopback, plain HTTP in dev. Restate's own ingress port stays bound
# to 127.0.0.1 (deploy/dev/compose.yaml).
guard_port="$(ar_port AR_RESTATE_INGRESS_GUARD_PORT)"
guard_addr="127.0.0.1:${guard_port}"
guard_url="http://${guard_addr}"
logs="build/dev/logs"

nats_url="nats://127.0.0.1:${nats_port}"
ingress_url="http://127.0.0.1:${ingress_port}"
searxng_url="http://127.0.0.1:${searxng_port}"
# OpenBao transit wraps the per-thread workspace DEKs. The dev root token is
# the same disposable placeholder deploy/dev/compose.yaml starts with; it is
# passed only in the runtime's and the gateway's environments and never
# printed.
openbao_url="http://127.0.0.1:${AR_OPENBAO_PORT:-18210}"
openbao_token="dev-root-token"
gateway_url="http://127.0.0.1:${AR_AGENTGATEWAY_PORT:-13000}/mcp"
# The dev issuer plays the app: it mints the run tokens the CLI sends and
# publishes the JWKS apigw verifies them against.
devissuer_addr="127.0.0.1:${AR_DEV_ISSUER_PORT:-18095}"
issuer_url="http://${devissuer_addr}"

# --- model gateway settings ------------------------------------------------

litellm_url="${LITELLM_URL:-}"
litellm_key="${LITELLM_API_KEY:-}"
model="${MODEL:-deepseek-ai/DeepSeek-V4.1-Flash}"
config="${OPENCODE_CONFIG_FILE:-$HOME/.config/opencode/opencode.json}"

if [[ -z $litellm_url ]]; then
  if [[ -r $config ]]; then
    litellm_url="$(jq -r '.provider.litellm.options.baseURL // empty' "$config")"
    if [[ -z $litellm_key ]]; then
      litellm_key="$(jq -r '.provider.litellm.options.apiKey // empty' "$config")"
    fi
  fi
fi

if [[ -z $litellm_url ]]; then
  echo "dev: no LiteLLM URL. Set LITELLM_URL and LITELLM_API_KEY, or point OPENCODE_CONFIG_FILE at an opencode config with .provider.litellm.options.baseURL." >&2
  exit 1
fi

# The runtime's allowlist is every model the litellm provider defines, with
# MODEL first so the named model stays the default. Without a readable config
# the allowlist is just MODEL, which keeps the single-model stack working.
models_csv="$model"
if [[ -r $config ]]; then
  extra="$(jq -r --arg m "$model" \
    '(.provider.litellm.models // {}) | keys[] | select(. != $m)' \
    "$config" 2>/dev/null | paste -sd, -)"
  if [[ -n $extra ]]; then
    models_csv="$model,$extra"
  fi
fi

# The key is now in `litellm_key`. Drop it from this shell's environment so
# only the runtime subshell below exports it; bridge, sandboxd and apigw must
# not inherit it (their environments are readable outside this process).
unset LITELLM_API_KEY

# The runtime's OpenAI-compatible client appends /v1 itself.
if [[ $litellm_url == */v1 ]]; then
  litellm_url="${litellm_url%/v1}"
fi

url_host="${litellm_url#*://}"
url_host="${url_host%%/*}"
# A URL may carry userinfo; it is a credential and never printed.
url_host="${url_host##*@}"
echo "llm:   ${url_host}  ·  model: ${model}  ·  allowlist: ${models_csv}"

# --- children and cleanup --------------------------------------------------

children=()
names=()
stopping=0

stop_children() {
  local i deadline alive
  for ((i = 0; i < ${#children[@]}; i++)); do
    kill -TERM "${children[$i]}" 2>/dev/null || true
  done
  deadline=$((SECONDS + 5))
  while ((SECONDS < deadline)); do
    alive=0
    for ((i = 0; i < ${#children[@]}; i++)); do
      if kill -0 "${children[$i]}" 2>/dev/null; then
        alive=1
      fi
    done
    if ((alive == 0)); then
      break
    fi
    sleep 0.1
  done
  for ((i = 0; i < ${#children[@]}; i++)); do
    kill -KILL "${children[$i]}" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}

cleanup() {
  stop_children
  if ((stopping == 1)); then
    echo "stopped — Restate and NATS are still up; mise run dev-down stops them"
  fi
}
trap cleanup EXIT

# Let the trap own Ctrl+C: children in the foreground process group get the
# same SIGINT from the terminal and shut themselves down.
on_signal() {
  stopping=1
  exit 0
}
trap on_signal INT TERM

spawn() { # name command...
  local name="$1"
  shift
  : >"$logs/$name.log"
  OTEL_SERVICE_NAME="agent-runtime-${name}" "$@" >>"$logs/$name.log" 2>&1 &
  children+=("$!")
  names+=("$name")
}

# drop_admin_env: unsets every RESTATE_ADMIN* variable in the calling
# (sub)shell. Only the restate-query-proxy may hold the admin URL.
drop_admin_env() {
  local v
  for v in $(compgen -e); do
    if [[ $v == RESTATE_ADMIN* ]]; then
      unset "$v"
    fi
  done
}

proc_pid() { # name
  local i
  for ((i = 0; i < ${#names[@]}; i++)); do
    if [[ ${names[$i]} == "$1" ]]; then
      echo "${children[$i]}"
      return 0
    fi
  done
  return 1
}

port_open() { # port
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

# await_port PORT TIMEOUT [NAME]: waits for a local listener. With NAME, also
# gives up at once if that child has already exited, naming its log.
await_port() {
  local port="$1" timeout="$2" name="${3:-}" pid deadline
  deadline=$((SECONDS + timeout))
  while ((SECONDS < deadline)); do
    if port_open "$port"; then
      return 0
    fi
    if [[ -n $name ]]; then
      pid="$(proc_pid "$name")"
      if ! kill -0 "$pid" 2>/dev/null; then
        echo "$name exited — see $logs/$name.log" >&2
        exit 1
      fi
    fi
    sleep 0.2
  done
  return 1
}

# --- infra -----------------------------------------------------------------

# The rendered gateway config is not checked in. On a fresh checkout write the
# empty-deny-list baseline first, so agentgateway has a file to start from
# before gatewayctl's first render; an existing file is left alone.
mise exec -- go run ./cmd/gatewayctl -baseline \
  -template deploy/dev/agentgateway/config.tmpl.yaml \
  -out deploy/dev/agentgateway/config.yaml

echo "infra: docker compose up -d --build"
docker compose -f deploy/dev/compose.yaml ${compose_profiles[@]+"${compose_profiles[@]}"} up -d --build
if ! await_openobserve; then
  exit 1
fi
# gatewayctl renders the gateway's config.yaml from config.tmpl.yaml at
# start-up, and a running gateway only reloads a file whose contents changed.
# Recreate both on every start so a changed template is rendered and applied.
docker compose -f deploy/dev/compose.yaml up -d --no-deps --force-recreate gatewayctl agentgateway

if ! await_port "$nats_port" 30; then
  echo "dev: NATS did not accept connections on 127.0.0.1:${nats_port} within 30s — see: docker compose -f deploy/dev/compose.yaml logs nats" >&2
  exit 1
fi
if ! await_port "$admin_port" 30; then
  echo "dev: Restate admin did not accept connections on 127.0.0.1:${admin_port} within 30s — see: docker compose -f deploy/dev/compose.yaml logs restate" >&2
  exit 1
fi
if ! await_port "${AR_OPENBAO_PORT:-18210}" 30; then
  echo "dev: OpenBao did not listen on ${openbao_url} within 30s — see: docker compose -f deploy/dev/compose.yaml logs openbao" >&2
  exit 1
fi
# The runtime creates a tenant's transit key on first use, so the transit mount
# itself has to exist before the first workspace write. openbao-init makes it,
# and a grep on the mount list is the readiness signal that says so.
openbao_deadline=$((SECONDS + 30))
while ((SECONDS < openbao_deadline)); do
  mounts="$(curl -fsS -H "X-Vault-Token: $openbao_token" "$openbao_url/v1/sys/mounts" 2>/dev/null || true)"
  if grep -q '"transit/"' <<<"$mounts" && grep -q '"runtime/"' <<<"$mounts" && grep -q '"model-keys/"' <<<"$mounts"; then
    break
  fi
  sleep 0.3
done
if ((SECONDS >= openbao_deadline)); then
  echo "dev: OpenBao never showed the transit, runtime and model-keys mounts — see: docker compose -f deploy/dev/compose.yaml logs openbao-init" >&2
  exit 1
fi
# MCP is optional: the runtime retries discovery, so a slow gateway only delays
# the MCP tools rather than failing the stack.
if ! await_port "${AR_AGENTGATEWAY_PORT:-13000}" 30; then
  echo "dev: agentgateway did not listen on 127.0.0.1:${AR_AGENTGATEWAY_PORT:-13000} within 30s — MCP tools will be missing until discovery succeeds" >&2
fi

if ! docker image inspect agent-sandbox-base:dev >/dev/null 2>&1; then
  echo "image: agent-sandbox-base:dev missing, building it"
  IMAGE_TAG=dev bash images/docker-image.sh
fi
if ! docker image inspect agent-sandbox-docs:dev >/dev/null 2>&1; then
  echo "image: agent-sandbox-docs:dev missing, building it"
  IMAGE_TAG=dev bash images/docker-image.sh docs
elif ! grep -q '^NODE_PATH=' <<<"$(docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' agent-sandbox-docs:dev)"; then
  # Built before the vendored skills' tools (Node, pnpm, the web-artifact
  # template) were added: those skills would fail in it. Rebuilding takes
  # minutes, so it is the developer's call.
  echo "image: agent-sandbox-docs:dev predates images/docs/Dockerfile's Node tooling; skills/vendor/anthropic needs it — rebuild with: mise run image-docker -- docs" >&2
fi

# --- build -----------------------------------------------------------------

mkdir -p build/bin "$logs"
echo "build: build/bin/"
build_targets=(./cmd/runtime ./cmd/bridge ./cmd/sandboxd ./cmd/apigw ./cmd/devissuer ./cmd/agent-runtime)
# cmd/artctl arrives with the chat CLI; build it here once it exists so one
# command keeps the whole dev toolchain current.
if [[ -d cmd/artctl ]]; then
  build_targets+=(./cmd/artctl)
fi
mise exec -- go build -o build/bin/ "${build_targets[@]}"

# Every model call carries a keyed tenancy tag (contract T-1); its secret is
# created once in OpenBao by artctl, the only writer, and never printed. A
# runtime without it refuses every model call (model_key_unavailable).
if ! (
  export OPENBAO_ADDR="$openbao_url" OPENBAO_TOKEN="$openbao_token"
  build/bin/artctl tenancy-tag init
) >>"$logs/artctl.log" 2>&1; then
  echo "dev: creating the tenancy-tag secret failed — see $logs/artctl.log" >&2
  exit 1
fi

# --- start -----------------------------------------------------------------

echo "start: restate-ingress-guard, runtime, bridge, sandboxd, devissuer, apigw, restate-query-proxy, restate-exporter"

# The ingress guard first: it holds only the ingress URL, never an admin
# setting (it refuses one).
(
  drop_admin_env
  export RESTATE_INGRESS_GUARD_ADDR="$guard_addr" \
    RESTATE_INGRESS_GUARD_UPSTREAM="$ingress_url"
  exec build/bin/agent-runtime serve restate-ingress-guard
) >>"$logs/restate-ingress-guard.log" 2>&1 &
children+=("$!")
names+=(restate-ingress-guard)
if ! await_port "$guard_port" 30 restate-ingress-guard; then
  echo "dev: restate-ingress-guard did not listen on ${guard_addr} within 30s — see $logs/restate-ingress-guard.log" >&2
  exit 1
fi

# Kin threads only run a model whose class (local | public) is known. In dev
# every LiteLLM model is classed public; override with AR_MODEL_CLASSES, e.g.
# "qwen-local=local,deepseek-flash=public".
model_classes=""
IFS=',' read -r -a _models <<<"$models_csv"
for _m in "${_models[@]}"; do
  [ -n "$_m" ] && model_classes="${model_classes:+$model_classes,}${_m}=public"
done

# Apply the dev issuer file through artctl, the only writer of the issuers
# bucket (it creates the bucket when missing), before the runtime starts: the
# runtime loads the registry from that bucket and refuses to start when it is
# empty. apigw and the runtime then load the same entries.
if ! (
  export ISSUERS_FILE="$PWD/deploy/dev/issuers.yaml" \
    NATS_URL="$nats_url" \
    NATS_CA="$nats_ca" \
    KEYS_NATS_USER=artctl-keys \
    KEYS_NATS_PASSWORD="$nats_artctl_keys_password"
  build/bin/artctl issuers apply
) >>"$logs/artctl.log" 2>&1; then
  echo "dev: applying the issuer registry failed — see $logs/artctl.log" >&2
  exit 1
fi

# The key is exported in a subshell and the binary exec'd, so it reaches the
# runtime process's environment and no other child's.
#
# The runtime still reaches the ingress directly, not through the guard, only
# to resolve approval awakeables through /restate/awakeables (ApprovalDelivery
# and the in-flight stopper). Its gate calls are all signed and forwardable.
# It moves to "$guard_url" once the awakeable resolves run inside Restate
# (open, see the 16h report).
(
  # The runtime refuses to start with any Restate admin setting; a
  # RESTATE_ADMIN_* left in the developer's shell (for register.sh) is not
  # its to hold.
  drop_admin_env
  export NATS_URL="$nats_url" \
    NATS_CA="$nats_ca" \
    NATS_USER=runtime \
    NATS_PASSWORD="$nats_runtime_password" \
    KEYS_NATS_USER=runtime-keys \
    KEYS_NATS_PASSWORD="$nats_runtime_keys_password" \
    SKILL_STORE_NATS_USER=runtime-skills \
    SKILL_STORE_NATS_PASSWORD="$nats_runtime_skills_password" \
    RESTATE_IDENTITY_PUBLIC_KEY="$identity_public_key" \
    LITELLM_URL="$litellm_url" \
    LITELLM_API_KEY="$litellm_key" \
    MODEL="$model" \
    MODELS="$models_csv" \
    MODEL_CLASSES="${AR_MODEL_CLASSES:-$model_classes}" \
    SANDBOX_IMAGES=base,docs \
    SANDBOX_TOOLS_DIR="$PWD/images" \
    SEARXNG_URL="$searxng_url" \
    MCP_GATEWAY_URL="$gateway_url" \
    OPENBAO_ADDR="$openbao_url" \
    OPENBAO_TOKEN="$openbao_token" \
    TOOL_SIGNING_KEY_FILE="$certs_dir/tool-signing.pem" \
    CALLER_SIGNING_KEY_FILE="$certs_dir/caller-runtime.pem" \
    CALLER_SIGNING_KID=dev-runtime-1 \
    CALLER_REGISTRY_FILE="$certs_dir/caller-registry.json" \
    MCP_TARGETS=notes,tools \
    BASELINE_TOOLS=fx_convert,fx_rates,time_now,time_convert,time_add_business_days,holidays_list,weather_forecast,units_convert,notes.list,notes.get,notes.create,notes.delete \
    SKILL_SOURCE=dir \
    SKILLS_DIR=skills/examples,skills/vendor/anthropic \
    SKILL_URL_HOSTS=file \
    OUTPUT_URL_HOSTS=127.0.0.1 \
    OUTPUT_ALLOW_PRIVATE=true \
    OTEL_SERVICE_NAME=agent-runtime-runtime \
    RESTATE_INGRESS="$ingress_url" \
    LISTEN="$runtime_addr"
  exec build/bin/runtime
) >>"$logs/runtime.log" 2>&1 &
children+=("$!")
names+=(runtime)

if ! await_port "$runtime_port" 30 runtime; then
  echo "dev: runtime did not listen on ${runtime_addr} within 30s — see $logs/runtime.log" >&2
  exit 1
fi

if ! RESTATE_ADMIN_URL="http://localhost:${admin_port}" RUNTIME_URL="http://host.docker.internal:${runtime_port}" deploy/dev/register.sh >>"$logs/register.log" 2>&1; then
  echo "dev: registering the runtime with Restate failed — see $logs/register.log" >&2
  exit 1
fi

spawn bridge env CALLER_SIGNING_KEY_FILE="$certs_dir/caller-bridge.pem" \
  CALLER_SIGNING_KID=dev-bridge-1 \
  build/bin/bridge --nats-url "$nats_url" \
  --nats-ca "$nats_ca" --nats-user bridge --nats-password "$nats_bridge_password" \
  --restate-ingress "$guard_url"
spawn sandboxd build/bin/sandboxd --node-id dev-1 --nats-url "$nats_url" \
  --nats-ca "$nats_ca" --nats-user node-dev-1 --nats-password "$nats_node_password" \
  --backend docker --allow-dev-backends
spawn devissuer build/bin/devissuer --addr "$devissuer_addr" --issuer "$issuer_url" \
  --deployment-id agent-runtime:dev \
  --skills-from skills/examples,skills/vendor/anthropic \
  --s3-url "http://127.0.0.1:${AR_SEAWEEDFS_S3_PORT:-18333}"
if ! await_port "${devissuer_addr##*:}" 30 devissuer; then
  echo "dev: the dev issuer did not listen on ${devissuer_addr} within 30s — see $logs/devissuer.log" >&2
  exit 1
fi
# apigw still reaches the ingress directly as a deployment choice: all of its
# public calls now use signed gates, which the guard forwards. It can move to
# "$guard_url" when the direct-ingress network path is retired.
(
  export DEV_AUTH=true \
    LISTEN="$apigw_addr" \
    RESTATE_INGRESS="$ingress_url" \
    APP_JWKS_URL="$issuer_url/.well-known/jwks.json" \
    APP_ISSUER="$issuer_url" \
    ISSUERS_FILE="$PWD/deploy/dev/issuers.yaml" \
    OPERATORS_FILE="$PWD/deploy/dev/operators.yaml" \
    DEPLOYMENT_ID="agent-runtime:dev" \
    TOOL_SIGNING_KEY_FILE="$certs_dir/tool-signing.pem" \
    CALLER_SIGNING_KEY_FILE="$certs_dir/caller-apigw.pem" \
    CALLER_SIGNING_KID=dev-apigw-1 \
    OPENBAO_ADDR="$openbao_url" \
    OPENBAO_TOKEN="$openbao_token" \
    MODELS="$models_csv" \
    MODEL_CLASSES="${AR_MODEL_CLASSES:-$model_classes}" \
    OUTPUT_URL_HOSTS=127.0.0.1 \
    OUTPUT_ALLOW_PRIVATE=true \
    MAX_DEV_FILE_BYTES=$((200 << 20)) \
    INPUT_URL_HOSTS=127.0.0.1 \
    INPUT_ALLOW_PRIVATE=true \
    NATS_URL="$nats_url" \
    NATS_CA="$nats_ca" \
    NATS_USER=apigw \
    NATS_PASSWORD="$nats_apigw_password" \
    KEYS_NATS_USER=gateway-keys \
    KEYS_NATS_PASSWORD="$nats_gateway_keys_password" \
    OTEL_SERVICE_NAME=agent-runtime-apigw
  exec build/bin/apigw
) >>"$logs/apigw.log" 2>&1 &
children+=("$!")
names+=(apigw)

if ! await_port "$apigw_port" 30 apigw; then
  echo "dev: apigw did not listen on ${apigw_addr} within 30s — see $logs/apigw.log" >&2
  exit 1
fi

# The paused-invocation alerting pair (R3 Task 16e), each its own process: the
# proxy alone gets the admin URL; the exporter knows only the proxy.
(
  drop_admin_env
  export RESTATE_ADMIN_URL="http://127.0.0.1:${admin_port}" \
    RESTATE_QUERY_PROXY_ADDR="$query_proxy_addr" \
    RESTATE_QUERY_PROXY_TOKEN_FILE="$query_proxy_token_file"
  exec build/bin/agent-runtime serve restate-query-proxy
) >>"$logs/restate-query-proxy.log" 2>&1 &
children+=("$!")
names+=(restate-query-proxy)
if ! await_port "$query_proxy_port" 30 restate-query-proxy; then
  echo "dev: restate-query-proxy did not listen on ${query_proxy_addr} within 30s — see $logs/restate-query-proxy.log" >&2
  exit 1
fi
(
  drop_admin_env
  export RESTATE_QUERY_PROXY_URL="http://${query_proxy_addr}" \
    RESTATE_QUERY_PROXY_TOKEN_FILE="$query_proxy_token_file"
  exec build/bin/agent-runtime serve restate-exporter
) >>"$logs/restate-exporter.log" 2>&1 &
children+=("$!")
names+=(restate-exporter)

echo "ready — run: mise run chat   (logs: build/dev/logs/)"

# --- supervise -------------------------------------------------------------
#
# bash 3.2 (macOS) has no `wait -n`, so poll: the first child to exit is named
# and the rest are stopped. Polling is enough because the shell reaps exited
# children before the next tick.

while true; do
  for ((i = 0; i < ${#names[@]}; i++)); do
    if ! kill -0 "${children[$i]}" 2>/dev/null; then
      echo "${names[$i]} exited — see $logs/${names[$i]}.log" >&2
      exit 1
    fi
  done
  sleep 0.5
done
