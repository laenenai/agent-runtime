#!/usr/bin/env bash
# The dev stack's host ports and Kin's reserved ports, in one place. Sourced by
# scripts/dev.sh (which refuses to start on a clash), scripts/observe-
# dashboards.sh and scripts/dev_ports_test.sh.

# Ports Kin's dev stack holds on this machine. agent-runtime never binds one,
# whatever a variable says.
KIN_PORTS=(5432 8080 8090 8091 8092 8093 8190 8191 8290 8490 8498 8499 15080 18192 18292 18392)

# Every host port the agent-runtime dev stack binds: "VARIABLE DEFAULT". The
# compose file and dev.sh read the same variables with the same defaults;
# scripts/dev_ports_test.sh checks they agree.
AR_PORTS=(
  "AR_RESTATE_INGRESS_PORT 18080"
  "AR_RESTATE_ADMIN_PORT 19070"
  "AR_NATS_PORT 14222"
  "AR_OPENBAO_PORT 18210"
  "AR_SEARXNG_PORT 18888"
  "AR_TOOLSD_PORT 13002"
  "AR_GATEWAYCTL_PORT 9082"
  "AR_AGENTGATEWAY_PORT 13000"
  "AR_SEAWEEDFS_S3_PORT 18333"
  "AR_SEAWEEDFS_FILER_PORT 18334"
  "AR_OPENOBSERVE_PORT 15180"
  "AR_OTEL_COLLECTOR_PORT 14318"
  "AR_DEV_ISSUER_PORT 18095"
  "AR_RUNTIME_PORT 9080"
  "AR_APIGW_PORT 8088"
  "AR_RESTATE_QUERY_PROXY_PORT 19071"
  "AR_RESTATE_INGRESS_GUARD_PORT 19072"
)

# is_kin_port PORT: true when PORT is one of Kin's.
is_kin_port() {
  local p
  for p in "${KIN_PORTS[@]}"; do
    if [[ $1 == "$p" ]]; then
      return 0
    fi
  done
  return 1
}

# ar_port VARIABLE: the configured value of one of our port variables.
ar_port() {
  local entry var def
  for entry in "${AR_PORTS[@]}"; do
    read -r var def <<<"$entry"
    if [[ $var == "$1" ]]; then
      echo "${!var:-$def}"
      return 0
    fi
  done
  return 1
}

# check_kin_ports: refuses (status 1, one line per clash on stderr) when any
# configured port is in Kin's list. Nothing is started before this runs.
check_kin_ports() {
  local entry var def value bad=0
  for entry in "${AR_PORTS[@]}"; do
    read -r var def <<<"$entry"
    value="${!var:-$def}"
    if is_kin_port "$value"; then
      echo "dev: port ${value} (${var}) is reserved for Kin's dev stack; set ${var} to another port" >&2
      bad=1
    fi
  done
  return "$bad"
}

# check_ports_free: refuses when a configured port is already held by a process
# that is not one of this compose project's own containers (which dev.sh leaves
# running between starts).
check_ports_free() {
  local entry var def value bad=0 ours
  ours=" $(docker compose -f deploy/dev/compose.yaml ps --format json 2>/dev/null |
    jq -r '.Publishers[]?.PublishedPort' 2>/dev/null | sort -u | tr '\n' ' ') "
  for entry in "${AR_PORTS[@]}"; do
    read -r var def <<<"$entry"
    value="${!var:-$def}"
    if [[ $ours == *" ${value} "* ]]; then
      continue
    fi
    if (exec 3<>"/dev/tcp/127.0.0.1/${value}") 2>/dev/null; then
      echo "dev: port ${value} (${var}) is already in use by another process; stop it or set ${var}" >&2
      bad=1
    fi
  done
  return "$bad"
}
