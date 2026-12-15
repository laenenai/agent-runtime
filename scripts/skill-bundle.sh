#!/usr/bin/env bash
# Package one skill folder and print the canonical hash a run token approves.
# The bundle is written to <skill>.tar.gz in the current directory unless -o
# names another path.
set -euo pipefail
cd "$(dirname "$0")/.."
exec mise exec -- go run ./cmd/skillbundle "$@"
