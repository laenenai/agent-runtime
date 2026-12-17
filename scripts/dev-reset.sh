#!/usr/bin/env bash
# Discard all development data.
#
# Tenant separation changed every address derived from a tenant, so existing dev
# data is reset rather than migrated. This script:
#   1. refuses to run unless RUNTIME_ENV is empty or dev;
#   2. stops the dev stack;
#   3. deletes the JetStream object stores named ws-* (each name is printed),
#      the controls KV ("controls") and the RUN_EVENTS stream;
#   4. removes the Restate container and any state volume (compose down
#      --volumes), so Restate's state is reset as well.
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

# Delete the JetStream resources while NATS is still running. The runtime identity
# owns stream and bucket lifecycle in dev. If NATS is not running, its state is
# removed with its container below.
if "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx nats; then
  mkdir -p build
  tmp="$(mktemp "$PWD/build/dev-reset-XXXXXX.go")"
  trap 'rm -f "$tmp"' EXIT
  cat >"$tmp" <<'GO'
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nc, err := natsx.Connect(natsx.Options{
		URL:      os.Getenv("NATS_URL"),
		Name:     "dev-reset",
		CAFile:   os.Getenv("NATS_CA"),
		User:     os.Getenv("NATS_USER"),
		Password: os.Getenv("NATS_PASSWORD"),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "dev-reset:", err)
		os.Exit(1)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dev-reset:", err)
		os.Exit(1)
	}

	stores := js.ObjectStoreNames(ctx)
	var names []string
	for name := range stores.Name() {
		if strings.HasPrefix(name, "ws-") {
			names = append(names, name)
		}
	}
	if err := stores.Error(); err != nil {
		fmt.Fprintln(os.Stderr, "dev-reset: list object stores:", err)
		os.Exit(1)
	}
	for _, name := range names {
		fmt.Println("dev-reset: deleting object store", name)
		if err := js.DeleteObjectStore(ctx, name); err != nil && !errors.Is(err, jetstream.ErrBucketNotFound) {
			fmt.Fprintf(os.Stderr, "dev-reset: delete object store %s: %v\n", name, err)
			os.Exit(1)
		}
	}

	fmt.Println("dev-reset: deleting controls KV", natsx.KVControls)
	if err := js.DeleteKeyValue(ctx, natsx.KVControls); err != nil && !errors.Is(err, jetstream.ErrBucketNotFound) {
		fmt.Fprintf(os.Stderr, "dev-reset: delete KV %s: %v\n", natsx.KVControls, err)
		os.Exit(1)
	}
	fmt.Println("dev-reset: deleting stream", natsx.StreamRunEvents)
	if err := js.DeleteStream(ctx, natsx.StreamRunEvents); err != nil && !errors.Is(err, jetstream.ErrStreamNotFound) {
		fmt.Fprintf(os.Stderr, "dev-reset: delete stream %s: %v\n", natsx.StreamRunEvents, err)
		os.Exit(1)
	}
}
GO
  NATS_URL="${NATS_URL:-nats://127.0.0.1:${AR_NATS_PORT:-14222}}" \
    NATS_CA="${NATS_CA:-build/dev/certs/ca.pem}" \
    NATS_USER="${NATS_USER:-runtime}" \
    NATS_PASSWORD="${NATS_PASSWORD:-dev-runtime-password}" \
    mise exec -- go run "$tmp"
else
  echo "dev-reset: NATS is not running; its state is removed with its container below"
fi

# Stop the whole dev stack and remove its containers and volumes. Restate keeps
# its state inside the container and NATS its store in the container's /data, so
# removing the containers resets both; --volumes also clears any state volume a
# deployment mounted.
echo "dev-reset: resetting Restate state: removing its container and any state volume"
echo "dev-reset: stopping dev stack: ${compose[*]} down --volumes --remove-orphans"
"${compose[@]}" down --volumes --remove-orphans
echo "dev-reset: done"
