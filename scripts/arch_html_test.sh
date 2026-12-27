#!/usr/bin/env bash
# Validates that the three architecture pages are well-formed HTML: every
# opening tag in the static markup is closed, and every closing tag was
# opened. <script> and <style> blocks are skipped, because the JavaScript
# builds its markup at run time and its template literals would look like
# unbalanced tags. Void elements (meta, link, br, hr, img, input, path,
# circle, line, rect, marker, defs) are exempt.
#
# Run it directly: bash scripts/arch_html_test.sh
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

exec python3 - "$@" <<'PY'
import re
import sys
import html.parser

FILES = [
    "docs/architecture/overview.md",  # not HTML; skipped below, kept for context
    "docs/architecture/map.html",
    "docs/architecture/authz.html",
]
VOID = {"meta", "link", "br", "hr", "img", "input", "path", "circle",
        "line", "rect", "marker", "defs", "source", "col", "area", "base"}


class Balance(html.parser.HTMLParser):
    def __init__(self, name):
        super().__init__(convert_charrefs=True)
        self.name = name
        self.stack = []
        self.errors = []

    def handle_starttag(self, tag, attrs):
        if tag not in VOID:
            self.stack.append((tag, self.getpos()))

    def handle_startendtag(self, tag, attrs):
        pass  # self-closing (<circle ... />): balanced by definition

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        if not self.stack:
            self.errors.append(f"{self.name}:{self.getpos()[0]}: </{tag}> closes nothing")
            return
        top, pos = self.stack.pop()
        if top != tag:
            self.errors.append(
                f"{self.name}:{self.getpos()[0]}: </{tag}> closes <{top}> opened on line {pos[0]}"
            )


def strip_blocks(text):
    # Remove script and style blocks wholesale: their contents are code, not
    # markup, and the JS template literals hold generated HTML fragments.
    text = re.sub(r"<script\b.*?</script\s*>", "", text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<style\b.*?</style\s*>", "", text, flags=re.DOTALL | re.IGNORECASE)
    return text


failed = False
for name in FILES:
    if not name.endswith(".html"):
        continue
    with open(name, encoding="utf-8") as fh:
        text = fh.read()
    p = Balance(name)
    p.feed(strip_blocks(text))
    p.close()
    for tag, pos in p.stack:
        p.errors.append(f"{name}:{pos[0]}: <{tag}> is never closed")
    if p.errors:
        failed = True
        for err in p.errors:
            print("FAIL: " + err, file=sys.stderr)
    else:
        print(f"ok: {name} is well-formed")

sys.exit(1 if failed else 0)
PY
