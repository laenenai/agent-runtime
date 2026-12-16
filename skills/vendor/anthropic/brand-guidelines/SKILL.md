---
name: brand-guidelines
description: Applies the organisation's brand colors and typography to any sort of artifact that may benefit from its look-and-feel. Use it when brand colors or style guidelines, visual formatting, or company design standards apply. (Template - the brand values below are placeholders the app fills in.)
license: Complete terms in LICENSE.txt
allowed-tools: bash python read_file write_file list_files export_artifact update_plan
metadata:
  x-runtime.sandbox.image: docs
---

<!--
TEMPLATE. This skill is adapted from Anthropic's brand-guidelines skill with
Anthropic's own brand values removed. The app that deploys it replaces every
<placeholder> below with its brand before publishing the skill; until then,
the values are not a brand and must not be applied.
-->

# Brand Styling

## Overview

To access the organisation's official brand identity and style resources, use this skill.

**If any value below is still an angle-bracket placeholder such as `<your primary colour>`, the brand has not been configured: tell the user, and ask for the colours and fonts to use instead of inventing them.**

**Keywords**: branding, corporate identity, visual identity, post-processing, styling, brand colors, typography, <your brand name> brand, visual formatting, visual design

## Brand Guidelines

### Colors

**Main Colors:**

- Dark: `<your dark colour, hex>` - Primary text and dark backgrounds
- Light: `<your light colour, hex>` - Light backgrounds and text on dark
- Mid Gray: `<your mid grey, hex>` - Secondary elements
- Light Gray: `<your light grey, hex>` - Subtle backgrounds

**Accent Colors:**

- Primary: `<your primary colour, hex>` - Primary accent
- Secondary: `<your secondary colour, hex>` - Secondary accent
- Tertiary: `<your tertiary colour, hex>` - Tertiary accent

### Typography

- **Headings**: `<your heading font>` (with `<heading fallback, e.g. Arial>` fallback)
- **Body Text**: `<your body font>` (with `<body fallback, e.g. Georgia>` fallback)
- **Note**: Fonts should be pre-installed in your environment for best results

## Features

### Smart Font Application

- Applies the heading font to headings (24pt and larger)
- Applies the body font to body text
- Automatically falls back to the fallback fonts if the brand fonts are unavailable
- Preserves readability across all systems

### Text Styling

- Headings (24pt+): heading font
- Body text: body font
- Smart color selection based on background
- Preserves text hierarchy and formatting

### Shape and Accent Colors

- Non-text shapes use accent colors
- Cycles through the primary, secondary, and tertiary accents
- Maintains visual interest while staying on-brand

## Technical Details

### Font Management

- Uses the system-installed brand fonts when available (the sandbox has the fonts in its image; others are substituted in renders made there)
- Provides automatic fallback to the fallback fonts
- No font installation required - works with existing system fonts
- For best results, add the brand fonts to the sandbox image (`images/docs/fonts/`)

### Color Application

- Uses RGB color values for precise brand matching
- Applied via python-pptx's RGBColor class
- Maintains color fidelity across different systems

## Delivering the result

The branded file is delivered by whichever skill made it (docx, pptx, xlsx, pdf, frontend-design): write it to `/workspace/out/` and `export_artifact` it; there is no other upload.
