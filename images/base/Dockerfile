# The sandbox base image: Debian slim, the pinned Python data stack and envd.
#
# Debian bookworm-slim is pinned by manifest-list digest (the multi-arch index),
# so linux/arm64 and linux/x86_64 both resolve to the build dated in that index.
#
# images/build.sh builds this with the repo root as context so it can copy the
# cgo-free envd binary it built for the target architecture.
# syntax=docker/dockerfile:1

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

# ENVD names the prebuilt envd binary in the build context. The default points
# at a file that never exists, so a plain `docker build` without it fails
# instead of copying the whole context to /usr/local/bin/envd.
ARG ENVD=__set_ENVD_build_arg__

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash \
      ca-certificates \
      coreutils \
      python3 \
      python3-pip \
 && rm -rf /var/lib/apt/lists/*

# Pinned in images/base/requirements.txt; see that file for the versions.
COPY requirements.txt /tmp/requirements.txt
RUN python3 -m pip install --no-cache-dir --break-system-packages -r /tmp/requirements.txt \
 && rm -f /tmp/requirements.txt

COPY ${ENVD} /usr/local/bin/envd
COPY envd-init /sbin/envd-init
# The Docker backend runs the container as uid 1000 (--user 1000:1000), so the
# workspace volume must be owned by that user or envd could not write to it. The
# directory is empty, so the named volume copies this ownership on first use.
RUN chmod 0755 /usr/local/bin/envd /sbin/envd-init \
 && mkdir -p /workspace /proc /sys /dev /tmp \
 && chown 1000:1000 /workspace

# The kernel boots with init=/sbin/envd-init; there is no login shell.
ENTRYPOINT ["/sbin/envd-init"]
