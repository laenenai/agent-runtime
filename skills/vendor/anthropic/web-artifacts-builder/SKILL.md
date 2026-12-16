---
name: web-artifacts-builder
description: Suite of tools for creating elaborate, multi-component HTML artifacts using modern frontend web technologies (React, Tailwind CSS, shadcn/ui), bundled into one self-contained .html file. Use for complex artifacts requiring state management, routing, or shadcn/ui components - not for simple single-file HTML/JSX artifacts or static reports.
license: Complete terms in LICENSE.txt
allowed-tools: bash python read_file write_file list_files export_artifact update_plan read_skill_file
metadata:
  x-runtime.sandbox.image: docs
  x-runtime.max-steps: "60"
---

# Web Artifacts Builder

To build powerful frontend artifacts, follow these steps:
1. Initialize the frontend repo using `scripts/init-artifact.sh`
2. Develop your artifact by editing the generated code
3. Bundle all code into a single HTML file using `scripts/bundle-artifact.sh`
4. Deliver the artifact to the user (`export_artifact`)
5. (Optional) Test the artifact

This skill's scripts are at `/workspace/.skills/web-artifacts-builder/scripts/`. The sandbox has no network: the whole project, dependencies included, is prebuilt in the image, and the scripts copy it and bundle it without installing anything. Do not run `pnpm`, `npm` or `npx` to add packages; only what the template ships is available.

**Stack**: React 18 + TypeScript + Vite + Parcel (bundling) + Tailwind CSS + shadcn/ui

## Design & Style Guidelines

VERY IMPORTANT: To avoid what is often referred to as "AI slop", avoid using excessive centered layouts, purple gradients, uniform rounded corners, and Inter font.

## Quick Start

### Step 1: Initialize Project

Run the initialization script from `/workspace` to create a new React project:
```bash
cd /workspace
bash /workspace/.skills/web-artifacts-builder/scripts/init-artifact.sh <project-name>
cd <project-name>
```

This creates a fully configured project with:
- ✅ React + TypeScript (via Vite)
- ✅ Tailwind CSS 3.4.1 with shadcn/ui theming system
- ✅ Path aliases (`@/`) configured
- ✅ 40+ shadcn/ui components pre-installed
- ✅ All Radix UI dependencies included
- ✅ Parcel configured for bundling (via .parcelrc)
- ✅ Prebuilt from the sandbox image's `/opt/web-artifact-template` (Vite 5.4 for the sandbox's Node 18); nothing is downloaded

### Step 2: Develop Your Artifact

To build the artifact, edit the generated files. See **Common Development Tasks** below for guidance.

### Step 3: Bundle to Single HTML File

To bundle the React app into a single HTML artifact:
```bash
bash /workspace/.skills/web-artifacts-builder/scripts/bundle-artifact.sh
```

This creates `bundle.html` - a self-contained artifact with all JavaScript, CSS, and dependencies inlined.

**Requirements**: Your project must have an `index.html` in the root directory.

**What the script does**:
- Uses the preinstalled bundling tools (parcel, @parcel/config-default, parcel-resolver-tspaths, html-inline)
- Creates `.parcelrc` config with path alias support
- Builds with Parcel (no source maps)
- Inlines all assets into single HTML using html-inline

### Step 4: Deliver the Artifact

Copy the bundle to `/workspace/out/` under a meaningful name and `export_artifact` it (path `out/<name>.html`). That is the only way the user receives it: there is no other upload. Do not export the project folder or `dist/`.

### Step 5: Testing/Visualizing the Artifact (Optional)

Note: This is a completely optional step. Only perform if necessary or requested.

To test the artifact, load it in the sandbox's headless Chromium and check the rendered DOM: `chromium --headless=new --no-sandbox --disable-gpu --virtual-time-budget=3000 --dump-dom file:///workspace/<project-name>/bundle.html` (this runtime cannot show you screenshots). In general, avoid testing the artifact upfront as it adds latency between the request and when the finished artifact can be seen. Test later, after presenting the artifact, if requested or if issues arise.

## Reference

- **shadcn/ui components**: https://ui.shadcn.com/docs/components