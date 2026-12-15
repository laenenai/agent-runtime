#!/usr/bin/env bash
# Build the sandbox image for the local docker backend: agent-sandbox-base:dev
# for the Docker host's architecture (linux/arm64 on Apple Silicon).
set -euo pipefail
cd "$(dirname "$0")/.."

goarch="$(docker version --format '{{.Server.Arch}}')"
mkdir -p build
CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -trimpath -buildvcs=false -o "build/envd-linux-${goarch}" ./cmd/envd

ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
cp images/base/Dockerfile images/base/requirements.txt images/base/envd-init "$ctx/"
cp "build/envd-linux-${goarch}" "$ctx/envd"
docker build --platform "linux/${goarch}" --build-arg ENVD=envd -t agent-sandbox-base:dev "$ctx"
