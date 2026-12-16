#!/usr/bin/env bash
# Build the base sandbox root filesystem.
#
# Usage: images/build.sh [variant] [aarch64|x86_64]   (default: base, host arch)
#
# Variants other than base (e.g. docs) build FROM agent-runtime-base:<arch>,
# which is built first when it is missing. The output is
# build/images/<variant>-<arch>.ext4 plus a <variant>-<arch>.json manifest
# (version, sha256, size), the unit a registry push will later carry.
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

variant=base
arch="$(uname -m)"
for a in "$@"; do
  case "$a" in
    arm64 | aarch64 | amd64 | x86_64) arch="$a" ;;
    *) variant="$a" ;;
  esac
done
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

# A small build context per variant (images/context.sh): base gets the
# Dockerfile, envd-init, requirements and the envd binary; other variants
# their own directory and build FROM the base image.
if [ "$variant" != base ] && ! docker image inspect "agent-runtime-base:${arch}" >/dev/null 2>&1; then
  bash images/build.sh base "$arch"
fi
ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
bash images/context.sh "$variant" "$ctx" "build/envd-linux-${arch}"

tag="agent-runtime-${variant}:${arch}"
docker buildx build \
  --platform "linux/${goarch}" \
  --build-arg "ENVD=envd" \
  --build-arg "BASE=agent-runtime-base:${arch}" \
  -f "$ctx/Dockerfile" \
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

# The ext4 is sized from the exported tree: 30% plus 512 MiB of headroom for
# caches (matplotlib, LibreOffice) and metadata. Files stay sparse.
image="build/images/${variant}-${arch}.ext4"
size_mib=$(( $(du -sm "$rootfs" | cut -f1) * 13 / 10 + 512 ))
rm -f "$image"
truncate -s "${size_mib}M" "$image"
mkfs.ext4 -q -F -d "$rootfs" "$image"
# Sessions hard-link this file into their jails; it has to be world-readable
# without any session changing its ownership.
chmod 0644 "$image"

echo "build-image: $image ($(du -h "$image" | cut -f1))"

# The manifest records what was built, so a node (and later the registry
# push) can verify the file it boots.
sha="$(sha256sum "$image" | cut -d' ' -f1)"
cat > "build/images/${variant}-${arch}.json" <<JSON
{"variant": "${variant}", "arch": "${arch}", "version": "$(git rev-parse --short HEAD)$(git diff --quiet -- images || echo -dirty)", "built": "$(date -u +%Y-%m-%dT%H:%M:%SZ)", "sha256": "${sha}", "bytes": $(stat -c %s "$image")}
JSON

# A node whose arch matches this build boots <ImagesDir>/<variant>.ext4 (VMSpec
# maps an image name to that file). The arch-tagged file above is the
# artifact; this hard link is the name the backend uses on that node.
ln -f "$image" "build/images/${variant}.ext4"
