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
    # DaemonSet and driver initializers may share this hostPath on first run.
    # Unique spools plus an atomic rename keep both writers checksum-safe.
    tmp="$destination.$$"
    trap 'rm -f "$tmp"' EXIT HUP INT TERM
    cp "/payload/$artifact" "$tmp"
    chmod "$mode" "$tmp"
    echo "$expected  $tmp" | sha256sum -c - >/dev/null
    mv "$tmp" "$destination"
    trap - EXIT HUP INT TERM
    echo "guest images: installed $artifact"
  else
    echo "guest images: $artifact is current"
  fi
done < SHA256SUMS
