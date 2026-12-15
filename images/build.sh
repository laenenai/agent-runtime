#!/usr/bin/env bash
# Build the base sandbox root filesystem.
#
# Usage: images/build.sh [aarch64|x86_64]
#
# Docker builds the Debian image with envd and the pinned Python data stack,
# `docker export` flattens it to a directory, and `mkfs.ext4 -d` writes that
# directory into build/images/base-<arch>.ext4, which is the file the
# Firecracker backend boots as the read-only root drive.
#
# `mkfs.ext4 -d` is Linux-only, so run this inside the Lima VM (`mise run
# fc-vm`), not on macOS. Docker can run there too; the guest has no KVM
# dependency for building an image.
set -euo pipefail
cd "$(dirname "$0")/.."

arch="${1:-$(uname -m)}"
case "$arch" in
  arm64 | aarch64) arch=aarch64 ;;
  amd64 | x86_64) arch=x86_64 ;;
  *)
    echo "build-image: unsupported architecture: $arch" >&2
    exit 1
    ;;
esac
# Docker and Go spell the same architectures arm64/amd64; the kernel artifact
# names use aarch64/x86_64.
case "$arch" in
  aarch64) goarch=arm64 ;;
  x86_64) goarch=amd64 ;;
esac

if [ "$(uname -s)" != "Linux" ]; then
  echo "build-image: mkfs.ext4 -d needs Linux; run this in the Lima VM (mise run fc-vm), not on macOS" >&2
  exit 1
fi
for tool in docker mkfs.ext4 truncate tar; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "build-image: $tool is required" >&2
    exit 1
  fi
done

mkdir -p build/images

# envd is a static, cgo-free binary for the guest architecture.
CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -trimpath -buildvcs=false -o "build/envd-linux-${arch}" ./cmd/envd

# A small build context: the Dockerfile, envd-init, requirements and the envd
# binary. Using images/base itself would drag build/ (the kernel, the ext4 and
# the test binary) into the build.
ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
cp images/base/requirements.txt "$ctx/requirements.txt"
cp images/base/envd-init "$ctx/envd-init"
cp "build/envd-linux-${arch}" "$ctx/envd"

tag="agent-runtime-base:${arch}"
docker buildx build \
  --platform "linux/${goarch}" \
  --build-arg "ENVD=envd" \
  -f images/base/Dockerfile \
  -t "$tag" \
  --load "$ctx"

cid="$(docker create --platform "linux/${goarch}" "$tag")"
# Export into the VM's own filesystem: extracting the image directly onto the
# host-shared mount trips over symlinks and hard links in the Debian userland.
work="$(mktemp -d)"
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true; rm -rf "$ctx" "$work"' EXIT

rootfs="$work/rootfs"
mkdir -p "$rootfs"
docker export "$cid" -o "$work/rootfs.tar"
tar -x -f "$work/rootfs.tar" -C "$rootfs"

# 4 GiB holds the Debian userland plus the pinned data stack with room for
# matplotlib's caches. Files are sparse where the exported files are.
image="build/images/base-${arch}.ext4"
rm -f "$image"
truncate -s 4G "$image"
mkfs.ext4 -q -F -d "$rootfs" "$image"
# Sessions hard-link this file into their jails; it has to be world-readable
# without any session changing its ownership.
chmod 0644 "$image"

echo "build-image: $image ($(du -h "$image" | cut -f1))"

# A node whose arch matches this build boots the default image ("base"), which
# VMSpec maps to <ImagesDir>/base.ext4. The arch-tagged file above is the
# artifact; this hard link is the name the backend uses on that node.
ln -f "$image" build/images/base.ext4
