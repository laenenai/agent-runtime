#!/usr/bin/env python3
"""Extract a PDF's text into markdown chunks the model can translate one by one.

Usage: pdf2md.py <file.pdf> [--chunk-chars N] [--work DIR]

Writes <work>/<name>/src-NNN.md and prints a JSON summary. Pages are extracted
with poppler's pdftotext (layout mode keeps tables readable); a page with
almost no text is reported as scanned, since there is no OCR in the sandbox.
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

SCANNED_BELOW = 20  # characters of text on a page that still counts as a scan


def page_count(pdf: Path) -> int:
    out = subprocess.run(["pdfinfo", str(pdf)], capture_output=True, text=True, check=True).stdout
    m = re.search(r"^Pages:\s+(\d+)", out, re.MULTILINE)
    if not m:
        raise SystemExit(f"pdf2md: cannot read the page count of {pdf.name}")
    return int(m.group(1))


def page_text(pdf: Path, page: int) -> str:
    return subprocess.run(
        ["pdftotext", "-layout", "-enc", "UTF-8", "-f", str(page), "-l", str(page), str(pdf), "-"],
        capture_output=True, text=True, check=True,
    ).stdout


def to_markdown(text: str) -> str:
    """Light clean-up: join hyphenated line breaks, collapse runs of blank lines."""
    text = text.replace("\f", "")
    text = re.sub(r"(\w)-\n(\w)", r"\1\2", text)
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def paragraphs(pages: list[tuple[int, str]]):
    for number, text in pages:
        yield f"<!-- page {number} -->"
        for para in text.split("\n\n"):
            if para.strip():
                yield para


def chunks(parts, limit: int):
    current, size = [], 0
    for part in parts:
        if current and size + len(part) > limit:
            yield "\n\n".join(current)
            current, size = [], 0
        current.append(part)
        size += len(part) + 2
    if current:
        yield "\n\n".join(current)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("pdf", type=Path)
    ap.add_argument("--chunk-chars", type=int, default=6000)
    ap.add_argument("--work", type=Path, default=Path("/workspace/work"))
    args = ap.parse_args()

    pdf = args.pdf
    if not pdf.is_file():
        print(f"pdf2md: {pdf} not found", file=sys.stderr)
        return 2
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", pdf.stem) or "document"
    out = args.work / name
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("src-*.md"):
        old.unlink()

    total = page_count(pdf)
    pages, scanned = [], []
    for number in range(1, total + 1):
        text = to_markdown(page_text(pdf, number))
        if len(text) < SCANNED_BELOW:
            scanned.append(number)
        pages.append((number, text))

    written = 0
    for i, chunk in enumerate(chunks(paragraphs(pages), args.chunk_chars), start=1):
        (out / f"src-{i:03d}.md").write_text(chunk + "\n", encoding="utf-8")
        written = i

    print(json.dumps({
        "document": pdf.name,
        "work_dir": str(out),
        "pages": total,
        "chunks": written,
        "chars": sum(len(t) for _, t in pages),
        "scanned_pages": scanned,
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
