# Vendored skills: Anthropic

Third-party skills adopted into this repo, adapted to run in the agent
runtime's sandbox.

| | |
|---|---|
| Source | https://github.com/anthropics/skills (`skills/`) |
| Commit | `c82f95bc9d46711013adb11f692bcd915f559ce0` (2026-12-04) |
| Licence | Apache-2.0; each skill keeps its `LICENSE.txt` |
| Reviewed | 2026-12-16 |
| Skills | docx, pptx, xlsx, pdf, frontend-design, web-artifacts-builder, theme-factory, brand-guidelines, skill-creator |

The files were copied byte for byte from that commit; every change made since
is listed under CHANGES. To update, copy the new upstream version over a
scratch copy, review it again, and re-apply the CHANGES that still apply.

## Review

- docx, pptx, xlsx and pdf make no network calls. They run LibreOffice,
  Poppler, pandoc and local Python/Node libraries. `scripts/office/soffice.py`
  compiles an `LD_PRELOAD` shim with `gcc` only when `AF_UNIX` sockets are
  blocked; the sandbox allows them, so that path never runs and gcc is not
  installed.
- web-artifacts-builder installs pnpm and its whole dependency tree from the
  internet at run time upstream. The sandbox has no network, so the project
  is prebuilt into the docs image (`/opt/web-artifact-template`) and the
  scripts are adapted to copy it.
- skill-creator's evaluation scripts call the Claude Code CLI (`claude -p`)
  and open a local review server in a browser; neither exists in the sandbox.

## What the sandbox image provides

The docs image (`images/docs`) carries every tool these skills use, pinned:
`images/docs/requirements.txt` (Python), `images/docs/node/package-lock.json`
(Node, required from any directory through `/node_modules`), and
`images/docs/web-artifact-template/pnpm-lock.yaml` (the web-artifact project).

## CHANGES

None yet: the files are exactly upstream's.
