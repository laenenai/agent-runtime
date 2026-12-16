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
    # Local fonts are licensed software: say which ones go into this image.
    if [ "$variant" = docs ]; then
      local_fonts="$(find images/docs/fonts -maxdepth 1 -type f \( -iname '*.ttf' -o -iname '*.otf' -o -iname '*.ttc' \) | sort)"
      if [ -n "$local_fonts" ]; then
        echo "image: including $(echo "$local_fonts" | wc -l | tr -d ' ') local font file(s) from images/docs/fonts/:" >&2
        echo "$local_fonts" | sed 's|.*/|  - |' >&2
        echo "image: make sure your licence covers server-side use of these fonts; do not push this image to a shared registry unless it allows that too (images/docs/fonts/README.md)." >&2
      fi
    fi
    ;;
esac
