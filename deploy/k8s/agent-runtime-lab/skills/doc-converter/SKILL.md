---
name: doc-converter
description: "Convert documents between docx, pptx, xlsx, pdf, md, html and csv, turn images and photos (incl. HEIC) into PDF, and make scans searchable (OCR), then export the result."
allowed-tools: bash python read_file list_files export_artifact update_plan
metadata:
  x-runtime.sandbox.image: docs
---
# Document converter

One command does the conversion, checks the result and reports it as JSON.
Do not write converter commands yourself unless the script says the
conversion is unsupported.

## Steps

1. `list_files` on `/workspace` to find the user's file(s). Do not read
   their content.
2. Run the script once, with `bash`:

   ```sh
   python3 /workspace/.skills/doc-converter/scripts/convert.py "<input>" --to <format>
   ```

   - `--to`: pdf, docx, odt, pptx, xlsx, csv, html, md, txt, png
   - several images into one PDF: list them in order, add `--name <name>`
     (and `--pagesize A4` if the user wants A4 pages)
   - scans or photos of text that must be searchable: `--ocr eng` (or `nld`,
     `fra`, `deu`; combine with `+`)
   - output goes to `/workspace/out/`; `--name` sets the file name

3. Read the JSON it prints.
   - `"ok": false` → tell the user the `error` in plain words. Do not retry
     with hand-written commands unless the error says the format pair is
     unsupported and you know another route from the fallback list below.
   - `"ok": true` → `export_artifact` the `output` path **immediately**. The
     script has already verified the file (it exists, pages, text layer,
     fonts). Do not render pages, measure text boxes, compare with the
     source or test other fonts: that is not the user's request and costs
     minutes. If the user wants a layout check, they will ask.
   - If `/workspace/.skills/doc-converter/scripts/convert.py` is missing, say
     so and use the fallback commands below; never recreate the script.
4. Answer in a few lines: the exported file name, pages (for PDF), and
   - `substituted`: name the replaced fonts that matter (most `uses` first;
     skip Calibri→Carlito, Cambria→Caladea and Arial→Liberation Sans, which
     keep the layout) and say the layout may differ slightly there;
   - `warnings`: mention each one, e.g. no text layer → offer OCR.

Never claim success without `"ok": true`. A conversion is three tool calls: list_files, the script, export_artifact.

## Fallback commands (only when the script cannot do it)

- Office to PDF: `office2pdf "/workspace/in.pptx" /workspace/out`
- HTML to PDF: `chromium --headless=new --no-sandbox --disable-gpu --no-pdf-header-footer --print-to-pdf=/workspace/out/out.pdf file:///workspace/in.html`
- PDF text: `pdftotext -layout /workspace/in.pdf /workspace/out/out.txt`
- A PDF cannot become an editable Office file: extract the text and say so.
- A chosen sheet of an xlsx: `openpyxl` with the `python` tool.
