#!/usr/bin/env bash
# Fill a docker build context for one image variant.
#
# Usage: images/context.sh <variant> <ctx-dir> <envd-binary>
#
# base needs the envd binary; every other variant builds FROM base and gets
# its own directory (images/<variant>/) as the context.
set -euo pipefail
variant="$1" ctx="$2" envd="$3"
case "$variant" in
  base)
    cp images/base/Dockerfile images/base/requirements.txt images/base/envd-init images/base/tools.md "$ctx/"
    cp "$envd" "$ctx/envd"
    ;;
  *)
    if [ ! -f "images/$variant/Dockerfile" ]; then
      echo "image: unknown variant '$variant' (no images/$variant/Dockerfile)" >&2
      exit 1
    fi
    cp -R "images/$variant/." "$ctx/"
    ;;
esac
