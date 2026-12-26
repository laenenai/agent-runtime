#!/usr/bin/env python3
"""Join translated chunks into one Word document.

Usage: assemble.py --out out/translated.docx <work-dir> [<work-dir> ...]

Each work dir holds src-NNN.md (from pdf2md.py) and en-NNN.md (the
translations). Refuses to build while any translation is missing or empty.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

PAGE_BREAK = '\n\n```{=openxml}\n<w:p><w:r><w:br w:type="page"/></w:r></w:p>\n```\n\n'


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--title", default="Translation")
    ap.add_argument("dirs", type=Path, nargs="+")
    args = ap.parse_args()

    missing, sections = [], []
    for d in args.dirs:
        sources = sorted(d.glob("src-*.md"))
        if not sources:
            missing.append(f"{d.name}: no src-*.md (run pdf2md.py first)")
            continue
        parts = []
        for src in sources:
            en = d / src.name.replace("src-", "en-")
            if not en.is_file() or not en.read_text(encoding="utf-8").strip():
                missing.append(f"{d.name}/{en.name}")
                continue
            parts.append(en.read_text(encoding="utf-8").strip())
        sections.append(f"# {d.name}\n\n" + "\n\n".join(parts))

    if missing:
        print(json.dumps({"ok": False, "missing": missing}))
        return 1

    args.out.parent.mkdir(parents=True, exist_ok=True)
    md = args.out.with_suffix(".md")
    md.write_text(f"---\ntitle: \"{args.title}\"\n---\n\n" + PAGE_BREAK.join(sections) + "\n", encoding="utf-8")
    subprocess.run(
        ["pandoc", str(md), "-f", "markdown+raw_attribute", "-o", str(args.out)],
        check=True,
    )
    text = subprocess.run(["pandoc", str(args.out), "-t", "plain"], capture_output=True, text=True, check=True).stdout
    if not args.out.is_file() or len(text.strip()) == 0:
        print(json.dumps({"ok": False, "error": "the docx is empty"}))
        return 1
    print(json.dumps({"ok": True, "docx": str(args.out), "documents": len(sections), "chars": len(text)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
