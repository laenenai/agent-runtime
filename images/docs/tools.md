Tools in this sandbox (no network; work in /workspace, results in /workspace/out):
- office2pdf <file> [outdir]: Office/ODF to PDF at full quality (lossless images, fonts embedded). Prefer it over soffice.
- img2pdf (JPEG/PNG to PDF without re-encoding); Pillow + pillow-heif for HEIC/TIFF/WebP
- ocrmypdf + tesseract (eng, nld, fra, deu): searchable PDFs from scans
- pandoc, poppler-utils (pdftotext, pdfinfo, pdffonts, pdftoppm), chromium (HTML to PDF), LibreOffice 25.2
- python3 with pandas, polars, duckdb, pyarrow, matplotlib, openpyxl, python-docx, pypdf
- Fonts: Calibri→Carlito, Cambria→Caladea, Arabic (Sakkal Majalla, Traditional Arabic)→Noto Naskh Arabic, Book Antiqua→P052; Aptos and other licensed fonts are substituted
