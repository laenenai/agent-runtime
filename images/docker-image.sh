#!/usr/bin/env bash
# Build agent-sandbox-<variant>:dev for the local docker backend.
#
# Usage: images/docker-image.sh [variant]     (default: base)
#
# Variants other than base build FROM agent-sandbox-base:dev, which is built
# first when it is missing.
set -euo pipefail
cd "$(dirname "$0")/.."
variant="${1:-base}"
goarch="$(docker version --format '{{.Server.Arch}}')"

if [ "$variant" != base ] && ! docker image inspect agent-sandbox-base:dev >/dev/null 2>&1; then
  bash images/docker-image.sh base
fi

mkdir -p build
envd="build/envd-linux-${goarch}"
if [ "$variant" = base ]; then
  CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -trimpath -buildvcs=false -o "$envd" ./cmd/envd
fi
ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
bash images/context.sh "$variant" "$ctx" "$envd"
docker build --platform "linux/${goarch}" \
  --build-arg ENVD=envd \
  --build-arg BASE=agent-sandbox-base:dev \
  -t "agent-sandbox-${variant}:dev" "$ctx"
echo "image: agent-sandbox-${variant}:dev"
