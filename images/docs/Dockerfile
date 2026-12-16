# The docs sandbox image: base plus a current LibreOffice, Office-metric fonts,
# image-to-PDF and OCR. Skills select it with x-runtime.sandbox.image: docs.
#
# BASE is the locally built base image (agent-sandbox-base:dev for the docker
# backend, agent-runtime-base:<arch> for the Firecracker rootfs); the build
# scripts always pass it, so a docs image sits on the base it was built with.
ARG BASE=agent-sandbox-base:dev
FROM ${BASE}

# LibreOffice 25.2 from bookworm-backports imports PowerPoint far better than
# bookworm's 7.4 (SmartArt, gradients, shadows, autofit). Carlito and Caladea
# are metric-compatible with Calibri and Cambria, so decks that use them keep
# their line breaks. tesseract + ocrmypdf add a text layer to scans; img2pdf
# embeds JPEG/PNG into PDF without re-encoding. Every version is pinned.
RUN echo "deb http://deb.debian.org/debian bookworm-backports main" > /etc/apt/sources.list.d/backports.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends -t bookworm-backports \
      libreoffice-core=4:25.2.3-2+deb13u5~bpo12+1 \
      libreoffice-writer=4:25.2.3-2+deb13u5~bpo12+1 \
      libreoffice-calc=4:25.2.3-2+deb13u5~bpo12+1 \
      libreoffice-impress=4:25.2.3-2+deb13u5~bpo12+1 \
 && apt-get install -y --no-install-recommends \
      fonts-crosextra-carlito=20220224-1 \
      fonts-crosextra-caladea=20200211-1 \
      fonts-noto-core=20201225-1 \
      fonts-open-sans=1.11-2 \
      fonts-urw-base35=20200910-7 \
      img2pdf=0.4.4-3 \
      ocrmypdf=14.0.1+dfsg1-1 \
      tesseract-ocr=5.3.0-2 \
      tesseract-ocr-eng=1:4.1.0-2 \
      tesseract-ocr-nld=1:4.1.0-2 \
      tesseract-ocr-fra=1:4.1.0-2 \
      tesseract-ocr-deu=1:4.1.0-2 \
 && rm -rf /var/lib/apt/lists/* /etc/apt/sources.list.d/backports.list

# Tools the vendored document skills (skills/vendor/anthropic: docx, pptx,
# xlsx, pdf, web-artifacts-builder) call: Node for docx-js, pptxgenjs, pdf-lib
# and the web-artifact bundler; qpdf for PDF merge/split/decrypt (it stands in
# for pdftk, which needs Java); ImageMagick for image work; zip to repack
# unpacked Office files. bookworm's Node is 18, so the npm pins below are the
# newest releases that still support it.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      imagemagick=8:6.9.11.60+dfsg-1.6+deb12u16 \
      nodejs=18.20.4+dfsg-1~deb12u3 \
      npm=9.2.0~ds1-1 \
      qpdf=11.3.0-1+deb12u1 \
      unzip=6.0-28+deb12u1 \
      zip=3.0-13+deb12u1 \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN python3 -m pip install --no-cache-dir --break-system-packages -r /tmp/requirements.txt \
 && rm -f /tmp/requirements.txt

# Local fonts: whatever is in images/docs/fonts/ (corporate fonts, licensed
# Office fonts). The folder is git-ignored except its README; the font cache
# is built here because the root filesystem is read-only at run time.
COPY fonts/ /usr/local/share/fonts/local/
# Substitutes for licensed Office fonts (Arabic Naskh, Book Antiqua, ...);
# see the comment in fonts.conf. Installed fonts of the real name still win.
COPY fonts.conf /etc/fonts/conf.d/60-agent-runtime-substitutes.conf
RUN rm -f /usr/local/share/fonts/local/README.md && fc-cache -f

# Node packages the skills require(), at the versions node/package-lock.json
# pins (npm ci, no install scripts: sharp and pnpm ship prebuilt binaries).
# The sandbox runs commands with a fixed, minimal environment, so NODE_PATH
# alone would not reach them: /node_modules is where Node's resolution ends for
# any script under /, which makes require() and ESM import work from
# /workspace and from the skill directories alike.
COPY node/package.json node/package-lock.json /usr/local/lib/sandbox-node/
RUN cd /usr/local/lib/sandbox-node \
 && npm ci --ignore-scripts --no-audit --no-fund \
 && npm cache clean --force \
 && ln -s /usr/local/lib/sandbox-node/node_modules /node_modules \
 && ln -s /usr/local/lib/sandbox-node/node_modules/.bin/pnpm /usr/local/bin/pnpm \
 && ln -s /usr/local/lib/sandbox-node/node_modules/.bin/pnpx /usr/local/bin/pnpx
ENV NODE_PATH=/usr/local/lib/sandbox-node/node_modules

# The web-artifacts-builder skill's React + Tailwind + shadcn/ui project, fully
# installed here from its lockfile: the sandbox has no network, so the skill's
# init script copies this template and links its node_modules instead of
# installing anything. A first bundle at build time proves Parcel needs no
# plugin it would otherwise try to fetch.
COPY web-artifact-template/ /opt/web-artifact-template/
RUN cd /opt/web-artifact-template \
 && pnpm install --frozen-lockfile \
 && pnpm exec parcel build index.html --dist-dir /tmp/web-artifact-check --no-source-maps --cache-dir /tmp/web-artifact-cache \
 && rm -rf /tmp/web-artifact-check /tmp/web-artifact-cache /root/.cache /root/.local/share/pnpm

COPY office2pdf /usr/local/bin/office2pdf
COPY tools.md /etc/sandbox/tools.md
RUN chmod 0755 /usr/local/bin/office2pdf
