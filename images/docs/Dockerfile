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

COPY office2pdf /usr/local/bin/office2pdf
COPY tools.md /etc/sandbox/tools.md
RUN chmod 0755 /usr/local/bin/office2pdf
