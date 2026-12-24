#!/usr/bin/env bash
# Discard all development data.
#
# Tenant separation changed every address derived from a tenant, so existing dev
# data is reset rather than migrated. This script:
#   1. refuses to run unless RUNTIME_ENV is empty or dev;
#   2. stops the dev stack;
#   3. deletes the JetStream object stores named ws-* (each name is printed),
#      the RUN_EVENTS stream and, in the KEYS account, every KV/held object
#      store, and, in SKILLS (as runtime-skills), the skill stores named skills-*;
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

# Delete the JetStream resources while NATS is still running. The apigw identity
# manages the controls bucket and may remove the other CORE resources deleted
# here. If NATS is not running, its state is removed with its container below.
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

	// The shared skill stores live in the SKILLS account, which only the
	// runtime-skills identity reaches.
	snc, err := natsx.Connect(natsx.Options{
		URL:      os.Getenv("NATS_URL"),
		Name:     "dev-reset-skills",
		CAFile:   os.Getenv("NATS_CA"),
		User:     os.Getenv("SKILL_STORE_NATS_USER"),
		Password: os.Getenv("SKILL_STORE_NATS_PASSWORD"),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "dev-reset: skill store:", err)
		os.Exit(1)
	}
	defer snc.Close()
	sjs, err := jetstream.New(snc)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dev-reset: skill store:", err)
		os.Exit(1)
	}
	skillStores := sjs.ObjectStoreNames(ctx)
	var skillNames []string
	for name := range skillStores.Name() {
		if strings.HasPrefix(name, "skills-") {
			skillNames = append(skillNames, name)
		}
	}
	if err := skillStores.Error(); err != nil {
		fmt.Fprintln(os.Stderr, "dev-reset: list skill stores:", err)
		os.Exit(1)
	}
	for _, name := range skillNames {
		fmt.Println("dev-reset: deleting skill store", name)
		if err := sjs.DeleteObjectStore(ctx, name); err != nil && !errors.Is(err, jetstream.ErrBucketNotFound) {
			fmt.Fprintf(os.Stderr, "dev-reset: delete skill store %s: %v\n", name, err)
			os.Exit(1)
		}
	}

	// KEYS has its own reset-only administrator. Every stream is removed:
	// replay caches and held state must not survive a development reset.
	knc, err := natsx.ConnectKeys(natsx.Options{
		URL:      os.Getenv("NATS_URL"),
		Name:     "dev-reset-keys",
		CAFile:   os.Getenv("NATS_CA"),
		User:     os.Getenv("KEYS_NATS_USER"),
		Password: os.Getenv("KEYS_NATS_PASSWORD"),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "dev-reset: KEYS store:", err)
		os.Exit(1)
	}
	defer knc.Close()
	kjs, err := jetstream.New(knc)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dev-reset: KEYS store:", err)
		os.Exit(1)
	}
	{
		js := kjs
		fmt.Println("dev-reset: deleting controls KV", natsx.KVControls)
		if err := js.DeleteKeyValue(ctx, natsx.KVControls); err != nil && !errors.Is(err, jetstream.ErrBucketNotFound) {
			fmt.Fprintf(os.Stderr, "dev-reset: delete KV %s: %v\n", natsx.KVControls, err)
			os.Exit(1)
		}
		fmt.Println("dev-reset: deleting app cancels KV", natsx.KVAppCancels)
		if err := js.DeleteKeyValue(ctx, natsx.KVAppCancels); err != nil && !errors.Is(err, jetstream.ErrBucketNotFound) {
			fmt.Fprintf(os.Stderr, "dev-reset: delete KV %s: %v\n", natsx.KVAppCancels, err)
			os.Exit(1)
		}
	}
	keyStreams := kjs.StreamNames(ctx)
	var keyNames []string
	for name := range keyStreams.Name() {
		keyNames = append(keyNames, name)
	}
	if err := keyStreams.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "dev-reset: list KEYS streams:", err)
		os.Exit(1)
	}
	for _, name := range keyNames {
		fmt.Println("dev-reset: deleting KEYS stream", name)
		if err := kjs.DeleteStream(ctx, name); err != nil && !errors.Is(err, jetstream.ErrStreamNotFound) {
			fmt.Fprintf(os.Stderr, "dev-reset: delete KEYS stream %s: %v\n", name, err)
			os.Exit(1)
		}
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
    NATS_USER="${NATS_USER:-apigw}" \
    NATS_PASSWORD="${NATS_PASSWORD:-dev-apigw-password}" \
    KEYS_NATS_USER="${KEYS_NATS_USER:-keys-reset}" \
    KEYS_NATS_PASSWORD="${KEYS_NATS_PASSWORD:-dev-keys-reset-password}" \
    SKILL_STORE_NATS_USER="${SKILL_STORE_NATS_USER:-runtime-skills}" \
    SKILL_STORE_NATS_PASSWORD="${SKILL_STORE_NATS_PASSWORD:-dev-runtime-skills-password}" \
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
