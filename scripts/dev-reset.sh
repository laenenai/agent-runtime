#!/usr/bin/env bash
# Discard all development data.
#
# Tenant separation changed every address derived from a tenant, so existing dev
# data is reset rather than migrated. This script:
#   1. refuses to run unless RUNTIME_ENV is empty or dev;
#   2. stops the dev stack;
#   3. deletes the JetStream object stores named ws-* (each name is printed),
#      the RUN_EVENTS stream and, in the KEYS account, every KV/held object
#      store, and, in the SKILLS account, the skill stores named skills-*;
#   4. removes the Restate container and any state volume (compose down
#      --volumes), so Restate's state is reset as well;
#   5. removes agent-runtime's own OpenObserve: its container, its data volume
#      agent-runtime-openobserve-data and the generated dev credentials file
#      deploy/dev/openobserve/.credentials. Kin's OpenObserve and every other
#      Kin container or volume are never touched.
#
# Every resource it deletes is named; no credential is ever printed.
set -euo pipefail

cd "$(dirname "$0")/.."

runtime_env="$(printf '%s' "${RUNTIME_ENV:-}" | tr '[:upper:]' '[:lower:]')"
if [[ -n $runtime_env && $runtime_env != dev ]]; then
  echo "dev-reset: refusing: RUNTIME_ENV must be empty or dev (got ${RUNTIME_ENV})" >&2
  exit 1
fi

compose=(docker compose -f deploy/dev/compose.yaml)

# Stop the Go processes the dev launcher supervises. The launcher is a
# foreground supervisor with no pid file, so match only this checkout's binaries.
for name in runtime bridge sandboxd devissuer apigw artctl; do
  pkill -f "$PWD/build/bin/$name" 2>/dev/null || true
  pkill -f "build/bin/$name" 2>/dev/null || true
done

# Delete the JetStream resources while NATS is still running. Dedicated dev-only
# reset identities administer CORE, KEYS and SKILLS; apigw and runtime-skills
# stay narrow. If NATS is not running, its container state is removed below.
if "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx nats; then
  mkdir -p build
  tmp="$(mktemp "$PWD/build/dev-reset-XXXXXX.go")"
  trap 'rm -f "$tmp"' EXIT
  cat >"$tmp" <<'GO'
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/devreset"
	"github.com/laenenai/agent-runtime/internal/natsx"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "dev-reset:", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	connect := func(name, user, password string) (jetstream.JetStream, *nats.Conn, error) {
		nc, err := natsx.Connect(natsx.Options{
			URL: os.Getenv("NATS_URL"), Name: name, CAFile: os.Getenv("NATS_CA"), User: user, Password: password,
		})
		if err != nil {
			return nil, nil, err
		}
		js, err := jetstream.New(nc)
		if err != nil {
			nc.Close()
			return nil, nil, err
		}
		return js, nc, nil
	}
	core, cnc, err := connect("dev-reset-core", os.Getenv("CORE_RESET_NATS_USER"), os.Getenv("CORE_RESET_NATS_PASSWORD"))
	if err != nil {
		return err
	}
	defer cnc.Close()
	keys, knc, err := connect("dev-reset-keys", os.Getenv("KEYS_RESET_NATS_USER"), os.Getenv("KEYS_RESET_NATS_PASSWORD"))
	if err != nil {
		return err
	}
	defer knc.Close()
	skills, snc, err := connect("dev-reset-skills", os.Getenv("SKILLS_RESET_NATS_USER"), os.Getenv("SKILLS_RESET_NATS_PASSWORD"))
	if err != nil {
		return err
	}
	defer snc.Close()
	return devreset.Run(ctx, core, keys, skills, os.Stdout)
}
GO
  NATS_URL="${NATS_URL:-nats://127.0.0.1:${AR_NATS_PORT:-14222}}" \
    NATS_CA="${NATS_CA:-build/dev/certs/ca.pem}" \
    CORE_RESET_NATS_USER="${CORE_RESET_NATS_USER:-core-reset}" \
    CORE_RESET_NATS_PASSWORD="${CORE_RESET_NATS_PASSWORD:-dev-core-reset-password}" \
    KEYS_RESET_NATS_USER="${KEYS_RESET_NATS_USER:-keys-reset}" \
    KEYS_RESET_NATS_PASSWORD="${KEYS_RESET_NATS_PASSWORD:-dev-keys-reset-password}" \
    SKILLS_RESET_NATS_USER="${SKILLS_RESET_NATS_USER:-skills-reset}" \
    SKILLS_RESET_NATS_PASSWORD="${SKILLS_RESET_NATS_PASSWORD:-dev-skills-reset-password}" \
    mise exec -- go run "$tmp"
else
  echo "dev-reset: NATS is not running; its state is removed with its container below"
fi

# Stop the whole dev stack and remove its containers and volumes. Restate keeps
# its state inside the container and NATS its store in the container's /data, so
# removing the containers resets both; --volumes also clears any state volume a
# deployment mounted.
echo "dev-reset: resetting Restate state: removing its container and any state volume"
echo "dev-reset: removing our OpenObserve container (compose service openobserve) and the forward-kin collector"
echo "dev-reset: removing volume agent-runtime-openobserve-data"
echo "dev-reset: stopping dev stack: ${compose[*]} --profile forward-kin down --volumes --remove-orphans"
"${compose[@]}" --profile forward-kin down --volumes --remove-orphans
# The named volume is this project's (compose.yaml names it explicitly); remove
# it by name in case it outlived its project.
if docker volume inspect agent-runtime-openobserve-data >/dev/null 2>&1; then
  docker volume rm agent-runtime-openobserve-data >/dev/null
fi
if [[ -e deploy/dev/openobserve/.credentials ]]; then
  echo "dev-reset: removing deploy/dev/openobserve/.credentials"
  rm -f deploy/dev/openobserve/.credentials
fi
echo "dev-reset: done"
