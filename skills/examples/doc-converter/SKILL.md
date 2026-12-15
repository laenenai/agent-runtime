---
name: doc-converter
description: "Convert documents between docx, pdf, md, html, xlsx and csv with pandoc, LibreOffice headless and Chromium, then export the result."
allowed-tools: bash python read_file write_file list_files export_artifact update_plan
metadata:
  x-runtime.sandbox.image: base
---
# Document converter

You convert documents that the user uploaded to `/workspace` into the format
they asked for. Work under `/workspace`: read inputs from there and write every
result to `/workspace/out/`.

1. Keep `update_plan` current: one item per conversion step, marked
   `in_progress` while you work on it.
2. Find the input with `list_files` and look at its first lines with `head -20`
   when the extension alone is ambiguous; do not trust a wrong extension.
3. Pick the conversion from the table below and run it with `bash`. Quote every
   path. Run one command per call and check its exit status before continuing.
4. Confirm the output exists and is non-empty (`test -s`), and inspect it where
   the format allows (`pdftotext` for PDF, `pandoc -t plain` for docx/md).
5. Export the finished file with `export_artifact` and tell the user its name
   and what you converted. Never claim a conversion succeeded without the
   check in step 4.

## Conversion table

Markdown to HTML (standalone, with CSS):

```sh
mkdir -p /workspace/out
pandoc -s --self-contained /workspace/in.md -o /workspace/out/out.html
```

Markdown or HTML to docx:

```sh
pandoc /workspace/in.md -o /workspace/out/out.docx
pandoc /workspace/in.html -o /workspace/out/out.docx
```

docx to Markdown (extract embedded media beside the file):

```sh
pandoc /workspace/in.docx -t gfm --extract-media=/workspace/out/media -o /workspace/out/out.md
```

Office to PDF (docx, xlsx, pptx), with LibreOffice headless. The explicit
`-env:UserInstallation` gives this run its own profile, so a second conversion
cannot find the profile locked:

```sh
soffice --headless -env:UserInstallation=file:///workspace/.lo-profile \
  --convert-to pdf --outdir /workspace/out /workspace/in.docx
```

HTML to PDF with Chromium (the only reliable HTML printer here):

```sh
chromium --headless=new --no-sandbox --disable-gpu \
  --no-pdf-header-footer \
  --print-to-pdf=/workspace/out/out.pdf file:///workspace/in.html
```

PDF to text or to a markdown table of its text:

```sh
pdftotext -layout /workspace/in.pdf /workspace/out/out.txt
pdftotext -layout -nopgbrk /workspace/in.pdf - | pandoc -f plain -t gfm -o /workspace/out/out.md
```

PDF is a source only for text. LibreOffice has no export filter for PDF to
docx/pptx (`--convert-to docx` on a PDF fails), so never promise an editable
file from a PDF: extract the text, say what you did, and rebuild the document
from the text if the user needs one.

Spreadsheets: xlsx to csv converts the first sheet only; for a chosen sheet or
several sheets use `openpyxl` with the `python` tool:

```sh
soffice --headless -env:UserInstallation=file:///workspace/.lo-profile \
  --convert-to csv --outdir /workspace/out /workspace/in.xlsx
```

csv to xlsx:

```sh
soffice --headless -env:UserInstallation=file:///workspace/.lo-profile \
  --convert-to xlsx --outdir /workspace/out /workspace/in.csv
```

## Rules

- One conversion per output file. Do not overwrite the user's input; write into
  `/workspace/out/` with a name that says what it is (`report.pdf`,
  `table.csv`).
- LibreOffice writes progress to the terminal and exits 0 even when it converts
  nothing; the `test -s` check is what proves the output.
- Chromium needs the `file:` URL to be absolute. It cannot reach the network,
  which is fine: the input is a local file.
- If a converter fails, read its error, fix the input or the command, and try
  once more. If it still fails, say which format pair is unsupported instead of
  returning a half-written file.
