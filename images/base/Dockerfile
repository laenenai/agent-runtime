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

# The document toolchain the doc-converter and html-report skills drive:
# pandoc converts markdown/html/docx, LibreOffice (core plus only the writer,
# calc and impress modules, not the GUI meta-package) converts Office formats
# and PDF, Chromium prints HTML to PDF, and poppler's pdftotext extracts text
# from PDFs. fonts-dejavu and fonts-liberation are what LibreOffice and
# Chromium substitute for the fonts documents name, so a conversion does not
# silently fall back to a stub face.
#
# Every package is pinned to a Debian bookworm version. A pin can go stale when
# bookworm-security supersedes it; the fix is a new pin and a rebuild, never an
# unpinned install, because the ext4 root is built from this exact image.
#
# Chromium runs as the sandbox user with
# `chromium --headless=new --no-sandbox --disable-gpu`. --no-sandbox disables
# Chromium's own renderer sandbox; that is acceptable only because this whole
# process is already inside the microVM/container sandbox (its own network
# namespace, read-only root filesystem and dropped capabilities), so Chromium's
# sandbox would only be a second, redundant layer inside one that already
# exists.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      chromium=156.0.8078.149-1~deb12u1 \
      fonts-dejavu=2.37-6 \
      fonts-liberation=1:1.07.4-11 \
      libreoffice-calc=4:7.4.7-1+deb12u14 \
      libreoffice-core=4:7.4.7-1+deb12u14 \
      libreoffice-impress=4:7.4.7-1+deb12u14 \
      libreoffice-writer=4:7.4.7-1+deb12u14 \
      pandoc=2.17.1.1-2~deb12u1 \
      poppler-utils=22.12.0-2+deb12u3 \
 && rm -rf /var/lib/apt/lists/*

# Pinned in images/base/requirements.txt; see that file for the versions.
COPY requirements.txt /tmp/requirements.txt
RUN python3 -m pip install --no-cache-dir --break-system-packages -r /tmp/requirements.txt \
 && rm -f /tmp/requirements.txt

COPY ${ENVD} /usr/local/bin/envd
COPY envd-init /sbin/envd-init
# What this image offers, for the model (the runtime reads images/<variant>/tools.md).
COPY tools.md /etc/sandbox/tools.md
# The Docker backend runs the container as uid 1000, which Debian ships no
# account for. LibreOffice resolves its default user profile from the passwd
# database and fails with "User installation could not be completed" when the
# uid has no entry, so the sandbox user gets a name and a home: plain
# `soffice --headless --convert-to …` then works without the caller passing
# -env:UserInstallation.
RUN echo "sandbox:x:1000:1000:sandbox:/workspace:/bin/bash" >> /etc/passwd \
 && echo "sandbox:x:1000:" >> /etc/group
# The Docker backend runs the container as uid 1000 (--user 1000:1000), so the
# workspace volume must be owned by that user or envd could not write to it. The
# directory is empty, so the named volume copies this ownership on first use.
RUN chmod 0755 /usr/local/bin/envd /sbin/envd-init \
 && mkdir -p /workspace /proc /sys /dev /tmp \
 && chown 1000:1000 /workspace

# The kernel boots with init=/sbin/envd-init; there is no login shell.
ENTRYPOINT ["/sbin/envd-init"]
