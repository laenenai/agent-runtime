# syntax=docker/dockerfile:1
ARG BASE_IMAGE=agent-runtime-base:lab-amd64
FROM ${BASE_IMAGE} AS rootfs

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS packager
RUN apt-get update \
 && apt-get install -y --no-install-recommends e2fsprogs \
 && rm -rf /var/lib/apt/lists/*
COPY --from=rootfs / /rootfs
RUN mkdir /out \
 && size_mib=$(( $(du -sm /rootfs | cut -f1) * 13 / 10 + 512 )) \
 && truncate -s "${size_mib}M" /out/base.ext4 \
 && mkfs.ext4 -q -F -d /rootfs /out/base.ext4 \
 && chmod 0644 /out/base.ext4

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
COPY --from=packager /out/base.ext4 /payload/images/base.ext4
COPY build/lab/context/vmlinux /payload/images/vmlinux
COPY build/lab/context/firecracker /payload/bin/firecracker
COPY build/lab/context/jailer /payload/bin/jailer
COPY deploy/k8s/sandboxd/images-entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh /payload/bin/firecracker /payload/bin/jailer \
 && chmod 0644 /payload/images/vmlinux \
 && cd /payload && sha256sum images/base.ext4 images/vmlinux bin/firecracker bin/jailer > SHA256SUMS
ENTRYPOINT ["/entrypoint.sh"]
