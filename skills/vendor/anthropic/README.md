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

Changes made for every skill:

- Front matter: `allowed-tools` (this runtime's tool names) and
  `metadata: x-runtime.sandbox.image: docs` added.
- A closing "Delivering the result" section: final files go to
  `/workspace/out/` and are delivered with `export_artifact`; nothing else
  reaches the user.
- Script paths: skills are staged at `/workspace/.skills/<name>/` and
  commands run from `/workspace`, so "paths are relative to this skill's
  directory" became full paths (`python3 /workspace/.skills/<name>/scripts/…`).
  The image has `python3` but no `python`, so commands say `python3`.
- Runtime installs removed: "preinstalled — install only if the require
  fails: `npm install …`/`pip install …`" became "preinstalled; nothing can
  be installed (no network)".
- The runtime cannot show the model images, so steps that render pages or
  slides "and look at them" now say so and check the render as text
  (`pdftotext`, `pdfinfo`) or design against the defects instead.

- Step budget: docx, pptx, xlsx and web-artifacts-builder declare
  `x-runtime.max-steps: "60"` and pdf `"40"` in their metadata. Building a
  file and checking it takes more than the runtime's default 25 steps; the
  runtime raises the run's limit to this value (up to `MAX_STEPS_CEILING`)
  once the skill is activated.

Per skill:

- **docx**: description ends with "to convert a file to or from .docx
  without editing it, use doc-converter". "Verify the output" checks the PDF
  render with `pdfinfo`/`pdftotext` instead of viewing `pdftoppm` images.
- **pptx**: description defers plain conversion to doc-converter.
  `apply_theme.js` is required by its full path. Visual QA explains the
  missing image view and asks for geometry-based layout plus a `pdftotext`
  check, and that the user be told the deck was not checked visually; the
  thumbnail grid is noted as unviewable here (layouts are picked from
  `slide_text.py` and the layout names).
- **xlsx**: description drops "convert between tabular file formats" and
  defers plain conversion to doc-converter.
- **pdf**: description no longer claims "anything with PDFs": it covers work
  inside PDFs, and conversion to PDF or making a scan searchable is
  doc-converter's. pdftk is not installed (it needs Java): its section points
  to qpdf, which covers merge, split and rotate. FORMS.md: full script paths;
  the steps that analyse page images (field purpose, Approach B visual
  estimation, output verification) say images cannot be viewed here and use
  field names, page text and `check_bounding_boxes.py`; ImageMagick 6's
  command is `convert`. REFERENCE.md: on Node 18 pdfjs-dist is imported from
  `pdfjs-dist/legacy/build/pdf.mjs`, and canvas rendering is browser-only.
- **web-artifacts-builder**: `init-artifact.sh` is rewritten: instead of
  `npm install -g pnpm`, `pnpm create vite` and the pnpm installs, it copies
  `/opt/web-artifact-template` (the same project, prebuilt in the docs image
  from `images/docs/web-artifact-template`), links its `node_modules`, sets
  the title and extracts the shadcn components as before. It validates the
  project name (one path segment). `bundle-artifact.sh` no longer runs
  `pnpm add` (the bundler is in the template) and keeps Parcel's cache in
  `/tmp`, out of the archived workspace. SKILL.md: full script paths, no
  package installs, "Deliver" via `export_artifact`, testing via headless
  Chromium `--dump-dom`. The template differs from what upstream's script
  produced: React 18.3 and Vite 5.4 (the sandbox's Node is 18, upstream's own
  Node-18 branch), no ESLint packages, `@parcel/resolver-default`
  `packageExports` enabled (current Radix needs package exports), and
  `@swc/core` pinned to 1.16.2 (later releases self-extract their native
  addon into a writable, exec-mounted cache, which the read-only sandbox
  lacks).
- **frontend-design**: delivery note (web fonts and CDN assets load in the
  user's browser, not in the sandbox; React builds go to web-artifacts-builder).
- **theme-factory**: the showcase PDF is shared by copying it to
  `/workspace/out/` and exporting it; theme files are read with
  `read_skill_file`.
- **brand-guidelines**: Anthropic's brand (colours, Poppins/Lora, name) is
  replaced by clearly marked placeholders (`<your primary colour, hex>`, …)
  and a template comment: the app that deploys it fills in its own brand, and
  until then the skill tells the user the brand is not configured. Structure
  and wording otherwise follow upstream.
- **skill-creator**: removed `scripts/run_eval.py`, `run_loop.py`,
  `improve_description.py` (they call `claude -p`), `aggregate_benchmark.py`,
  `generate_report.py`, `utils.py` (only used by those), `eval-viewer/` (local
  review server), `assets/eval_review.html` and `agents/` (subagent
  instructions for grading and blind comparison). SKILL.md keeps the
  authoring guidance (intent, interview, writing guide, test cases, improving)
  and replaces the evaluation sections with: try the test cases yourself and
  review them with the user, while baselines, benchmarks and description
  optimization run outside the sandbox. The description says so. It adds the
  runtime's `allowed-tools`/`metadata` conventions to "Write the SKILL.md",
  writes skills to `/workspace/out/<name>/`, and packages them with the kept
  `quick_validate.py`/`package_skill.py` for `export_artifact`.
  `references/schemas.md` keeps only the evals.json schema. A `license` line
  was added to the front matter (upstream ships LICENSE.txt without one).
