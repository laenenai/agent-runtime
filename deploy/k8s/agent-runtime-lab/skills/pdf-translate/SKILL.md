---
name: pdf-translate
description: "Translate PDF documents into English and deliver them as one Word document: PDF to markdown, translation section by section, then docx."
allowed-tools: bash python read_file write_file list_files export_artifact update_plan
metadata:
  x-runtime.sandbox.image: docs
---
# PDF translate

You turn the PDFs the user supplied in `/workspace` into one English Word
document. The sandbox does the file work; **you** do the translation, chunk by
chunk. Never summarise, shorten or skip: the result is a full translation.

## Steps

Keep `update_plan` current: one item per document plus one for the Word
document, marked `in_progress` while you work on it.

1. **Find the PDFs.** `list_files` on `/workspace`. Work on every `*.pdf` the
   user supplied, in the order they named them (otherwise alphabetical).

2. **Extract and split.** For each PDF run:

   ```sh
   python3 /workspace/.skills/pdf-translate/scripts/pdf2md.py "/workspace/<file>.pdf"
   ```

   It writes `/workspace/work/<name>/src-NNN.md` (about 6,000 characters each,
   split at paragraph boundaries, with `<!-- page N -->` markers) and prints a
   JSON summary: `pages`, `chunks`, `chars`, `scanned_pages`.
   - If `scanned_pages` is not empty, the PDF (or part of it) is a scan.
     Add a text layer and extract again, choosing the source language
     (`eng`, `nld`, `fra`, `deu`; join several with `+`):

     ```sh
     ocrmypdf -l nld+fra --skip-text --rotate-pages "/workspace/<file>.pdf" "/workspace/work/<file>-ocr.pdf"
     python3 /workspace/.skills/pdf-translate/scripts/pdf2md.py "/workspace/work/<file>-ocr.pdf"
     ```

     Tell the user which pages were OCR'd: recognised text can contain
     errors.

3. **Translate, one chunk at a time.** For each `src-NNN.md`, in order:
   - `read_file` the chunk;
   - translate it into English yourself;
   - `write_file` the translation to `/workspace/work/<name>/en-NNN.md`
     (same number).

   Rules for the translation:
   - Translate everything, including headings, table cells, captions and
     footnotes. Keep numbers, amounts, dates, codes and names exactly as they
     are; do not convert currencies or units.
   - Keep the markdown structure: headings, lists, tables (`|` rows), emphasis.
     Keep the `<!-- page N -->` markers where they are.
   - If the source is already English, copy it unchanged.
   - Text you cannot read (garbled extraction) stays as it is, marked
     `[untranslated]`.
   - Never translate more than one chunk per write, and never rely on memory of
     an earlier chunk: always read the chunk you translate.

4. **Assemble the Word document.** When every chunk of every document has its
   `en-NNN.md`:

   ```sh
   python3 /workspace/.skills/pdf-translate/scripts/assemble.py \
     --out /workspace/out/translated.docx /workspace/work/<name1> /workspace/work/<name2>
   ```

   It refuses to run when a translation is missing, puts each document under
   its own heading with a page break between documents, builds the docx with
   pandoc and checks the result is non-empty. If it reports missing chunks,
   translate those and run it again.

5. **Export and report.** `export_artifact` `out/translated.docx`, then tell the
   user: the file name, the documents and page counts it covers, the source
   language you detected, and any pages that had no text.

Name the output after the user's request when they give a name; otherwise
`translated.docx`. Never claim success without step 4's check.
