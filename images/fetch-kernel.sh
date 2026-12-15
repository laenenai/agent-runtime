#!/usr/bin/env bash
# Download and verify the pinned guest kernel.
#
# The kernel comes from Firecracker's CI artifact bucket, from the directory that
# matches the pinned Firecracker release. The SHA-256 of each architecture's
# kernel lives in images/kernel.sha256; this script refuses to leave a file that
# does not match it.
#
# Usage: images/fetch-kernel.sh [aarch64|x86_64]
#
# The download is a plain file operation, so it works on macOS too; only the
# image build (images/build.sh) needs Linux.
set -euo pipefail
cd "$(dirname "$0")/.."

# Pins. Keep the Firecracker release (v1.15.0) in step with deploy/lima/fc.yaml.
# The CI artifact bucket uses the short series name v1.15 in its path.
ci_series=v1.15
kernel_version=6.1.155

arch="${1:-$(uname -m)}"
case "$arch" in
  arm64) arch=aarch64 ;;
  amd64) arch=x86_64 ;;
esac
case "$arch" in
  aarch64 | x86_64) ;;
  *)
    echo "fetch-kernel: unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

if ! command -v curl >/dev/null 2>&1; then
  echo "fetch-kernel: curl is required" >&2
  exit 1
fi

dest=build/kernels
mkdir -p "$dest"
out="$dest/vmlinux-${kernel_version}-${arch}"
url="https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/${ci_series}/${arch}/vmlinux-${kernel_version}"

echo "fetch-kernel: downloading $url"
curl -fsSL "$url" -o "$out"

want="$(awk -v a="$arch" '$1 == a { print $2 }' images/kernel.sha256)"
if [ -z "$want" ]; then
  echo "fetch-kernel: no pinned hash for $arch in images/kernel.sha256" >&2
  rm -f "$out"
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  echo "${want}  ${out}" | sha256sum -c -
else
  echo "${want}  ${out}" | shasum -a 256 -c -
fi

echo "fetch-kernel: $out"
