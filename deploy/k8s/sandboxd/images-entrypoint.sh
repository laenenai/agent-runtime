#!/bin/sh
# Copy each pinned artifact only when its destination digest differs. The
# multi-gigabyte root filesystem therefore crosses the registry boundary once.
set -eu
state=/var/lib/sandboxd
install -d -m 0755 "$state/images" "$state/bin"
cd /payload
while read -r expected artifact; do
  destination="$state/$artifact"
  current=""
  if [ -f "$destination" ]; then
    current="$(sha256sum "$destination" | cut -d' ' -f1)"
  fi
  if [ "$current" != "$expected" ]; then
    case "$artifact" in
      bin/*) mode=0755 ;;
      images/*) mode=0644 ;;
      *) echo "guest images: unexpected artifact path" >&2; exit 1 ;;
    esac
    cp "/payload/$artifact" "$destination.tmp"
    chmod "$mode" "$destination.tmp"
    echo "$expected  $destination.tmp" | sha256sum -c - >/dev/null
    mv "$destination.tmp" "$destination"
    echo "guest images: installed $artifact"
  else
    echo "guest images: $artifact is current"
  fi
done < SHA256SUMS
