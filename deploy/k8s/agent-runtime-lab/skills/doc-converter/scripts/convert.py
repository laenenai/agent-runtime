#!/usr/bin/env python3
"""Convert documents and images in one call, verify the result, report JSON.

Usage:
  convert.py <input> [<input> ...] --to <format> [--out DIR] [--name NAME]
             [--ocr LANGS] [--pagesize A4]

Formats: pdf, docx, odt, pptx, xlsx, csv, html, md, txt, png.
Several image inputs with --to pdf become one PDF in the order given.
--ocr eng+nld adds a text layer to a PDF (scans) or to the PDF made from images.

Prints one JSON object: ok, output, format, bytes, and where it applies pages,
text_chars (0 for a PDF means no text layer), fonts (embedded in the PDF),
substituted (fonts the document asks for that this sandbox replaced), and
warnings. Exit code 0 only when ok is true.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

OFFICE = {".doc", ".docx", ".odt", ".rtf", ".ppt", ".pptx", ".pps", ".ppsx", ".odp",
          ".key", ".xls", ".xlsx", ".ods"}
IMAGES = {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".webp", ".bmp", ".gif", ".heic", ".heif"}
LOSSLESS_IMG2PDF = {".jpg", ".jpeg", ".png"}
TIMEOUT = 300


class Failure(Exception):
    pass


def run(cmd, **kw):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT, check=True, **kw)
    except subprocess.CalledProcessError as e:
        tail = (e.stderr or e.stdout or "").strip().splitlines()[-3:]
        raise Failure(f"{Path(cmd[0]).name} failed: {' / '.join(tail) or 'exit ' + str(e.returncode)}")
    except subprocess.TimeoutExpired:
        raise Failure(f"{Path(cmd[0]).name} timed out after {TIMEOUT}s")


def soffice(src: Path, fmt: str, out: Path) -> Path:
    with tempfile.TemporaryDirectory() as profile:
        run(["soffice", f"-env:UserInstallation=file://{profile}", "--headless", "--norestore",
             "--convert-to", fmt, "--outdir", str(out), str(src)])
    return out / f"{src.stem}.{fmt.split(':')[0]}"


def office_to(src: Path, to: str, out: Path) -> Path:
    if to == "pdf":
        if shutil.which("office2pdf"):
            return Path(run(["office2pdf", str(src), str(out)]).stdout.strip().splitlines()[-1])
        return soffice(src, "pdf", out)
    if to in {"md", "html", "txt"} and src.suffix.lower() in {".docx", ".odt"}:
        return pandoc(src, to, out)
    return soffice(src, to, out)


def pandoc(src: Path, to: str, out: Path) -> Path:
    dst = out / f"{src.stem}.{to}"
    args = ["pandoc", str(src), "-o", str(dst)]
    if to == "html":
        args[1:1] = ["-s", "--self-contained"]
    if to == "md":
        args[1:1] = ["-t", "gfm", f"--extract-media={out / (src.stem + '_media')}"]
    run(args)
    return dst


def html_to_pdf(src: Path, out: Path) -> Path:
    dst = out / f"{src.stem}.pdf"
    chrome = shutil.which("chromium") or "chromium"
    with tempfile.TemporaryDirectory() as profile:
        run([chrome, "--headless=new", "--no-sandbox", "--disable-gpu", f"--user-data-dir={profile}",
             "--no-pdf-header-footer", f"--print-to-pdf={dst}", src.resolve().as_uri()])
    return dst


def images_to_pdf(srcs: list[Path], out: Path, name: str, pagesize: str | None) -> tuple[Path, list[str]]:
    warnings, ready = [], []
    work = Path(tempfile.mkdtemp(dir=out))
    try:
        from PIL import Image, ImageOps
        try:
            import pillow_heif
            pillow_heif.register_heif_opener()
        except ImportError:
            pass
    except ImportError:
        Image = None
    for i, src in enumerate(srcs):
        ext = src.suffix.lower()
        needs_pillow = ext not in LOSSLESS_IMG2PDF
        if Image is not None and not needs_pillow:
            with Image.open(src) as im:
                # A rotated phone photo must be re-encoded upright.
                needs_pillow = im.getexif().get(0x0112, 1) not in (1, None)
        if needs_pillow:
            if Image is None:
                raise Failure(f"{src.name}: this sandbox cannot read {ext} images (use the docs image)")
            with Image.open(src) as im:
                fixed = ImageOps.exif_transpose(im)
                if fixed.mode in ("RGBA", "LA", "P"):
                    bg = Image.new("RGB", fixed.size, "white")
                    rgba = fixed.convert("RGBA")
                    bg.paste(rgba, mask=rgba.split()[-1])
                    fixed = bg
                dst = work / f"{i:03d}.jpg" if ext in {".jpg", ".jpeg", ".heic", ".heif"} else work / f"{i:03d}.png"
                fixed.convert("RGB").save(dst, quality=95) if dst.suffix == ".jpg" else fixed.save(dst)
            warnings.append(f"{src.name}: re-encoded ({'rotation applied' if ext in LOSSLESS_IMG2PDF else ext[1:] + ' converted'})")
            ready.append(dst)
        else:
            ready.append(src)
    dst = out / f"{name}.pdf"
    args = ["img2pdf", *map(str, ready), "-o", str(dst)]
    if pagesize:
        args[1:1] = ["--pagesize", pagesize, "--fit", "into"]
    run(args)
    shutil.rmtree(work, ignore_errors=True)
    return dst, warnings


def ocr(pdf: Path, langs: str, out: Path) -> Path:
    dst = out / f"{pdf.stem}-ocr.pdf"
    run(["ocrmypdf", "-q", "-l", langs, "--skip-text", "--rotate-pages", str(pdf), str(dst)])
    return dst


def requested_fonts(src: Path) -> Counter:
    """Font families an OOXML document asks for, by number of uses."""
    fonts: Counter = Counter()
    if src.suffix.lower() not in {".docx", ".pptx", ".xlsx", ".ppsx"}:
        return fonts
    try:
        with zipfile.ZipFile(src) as z:
            names = [n for n in z.namelist() if n.endswith(".xml")]
            theme = {}
            for n in names:
                if "/theme/" in n:
                    s = z.read(n).decode("utf-8", "ignore")
                    for kind, key in (("majorFont", "+mj-lt"), ("minorFont", "+mn-lt")):
                        m = re.search(rf"<a:{kind}><a:latin typeface=\"([^\"]*)\"", s)
                        if m and m.group(1):
                            theme.setdefault(key, m.group(1))
            for n in names:
                if "/theme/" in n:
                    continue
                s = z.read(n).decode("utf-8", "ignore")
                for face in re.findall(r'<a:(?:latin|cs|ea) typeface="([^"]+)"', s):
                    fonts[theme.get(face, face)] += 1
                for face in re.findall(r'w:(?:ascii|hAnsi|cs)="([^"]+)"', s):
                    fonts[face] += 1
                for face in re.findall(r'<(?:x:)?name val="([^"]+)"', s):
                    fonts[face] += 1
            for key, face in theme.items():
                fonts[face] += 1
    except zipfile.BadZipFile:
        pass
    for k in [k for k in fonts if k.startswith("+") or not k.strip()]:
        del fonts[k]
    return fonts


def substitutions(fonts: Counter) -> list[dict]:
    subs = []
    for face, uses in fonts.most_common():
        # fontconfig lists every family name of the match ("Calibri,Calibri
        # Light"); the request is met when any of them is the requested one.
        names = [n.strip() for n in run(["fc-match", "-f", "%{family}", face]).stdout.split(",")]
        if face.lower() not in (n.lower() for n in names):
            subs.append({"requested": face, "used": names[0], "uses": uses})
    return subs[:15]


def pdf_facts(pdf: Path) -> dict:
    info = run(["pdfinfo", str(pdf)]).stdout
    pages = int(m.group(1)) if (m := re.search(r"^Pages:\s+(\d+)", info, re.M)) else 0
    text = run(["pdftotext", "-layout", str(pdf), "-"]).stdout
    fonts = []
    for line in run(["pdffonts", str(pdf)]).stdout.splitlines()[2:]:
        name = line.split()[0] if line.split() else ""
        name = re.sub(r"^[A-Z]{6}\+", "", name)
        if name and name not in fonts:
            fonts.append(name)
    return {"pages": pages, "text_chars": len(text.strip()), "fonts": fonts}


def convert(args) -> dict:
    srcs = [Path(p) for p in args.inputs]
    for s in srcs:
        if not s.is_file():
            raise Failure(f"{s} not found")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    to = args.to.lower().lstrip(".")
    exts = {s.suffix.lower() for s in srcs}
    warnings: list[str] = []
    report: dict = {}

    if len(srcs) > 1 and not (to == "pdf" and exts <= IMAGES):
        raise Failure("several inputs are only supported for images to one PDF")
    src = srcs[0]
    ext = src.suffix.lower()

    if exts <= IMAGES and to == "pdf":
        dst, warnings = images_to_pdf(srcs, out, args.name or src.stem, args.pagesize)
    elif ext in OFFICE:
        dst = office_to(src, to, out)
        subs = substitutions(requested_fonts(src))
        if subs:
            report["substituted"] = subs
    elif ext in {".md", ".markdown"}:
        dst = html_to_pdf(pandoc(src, "html", out), out) if to == "pdf" else pandoc(src, to, out)
    elif ext in {".html", ".htm"}:
        dst = html_to_pdf(src, out) if to == "pdf" else pandoc(src, to, out)
    elif ext == ".pdf":
        if to in {"txt", "md"}:
            dst = out / f"{src.stem}.{to}"
            run(["pdftotext", "-layout", str(src), str(dst)])
        elif to == "png":
            run(["pdftoppm", "-r", "150", "-png", str(src), str(out / src.stem)])
            dst = sorted(out.glob(f"{src.stem}-*.png"))[0]
            report["images"] = [p.name for p in sorted(out.glob(f"{src.stem}-*.png"))]
        elif to == "pdf" and args.ocr:
            dst = src
        else:
            raise Failure("a PDF converts only to txt, md or png (or pdf with --ocr); "
                          "editable Office files cannot be made from a PDF")
    elif ext == ".csv" and to in {"xlsx", "ods"}:
        dst = soffice(src, to, out)
    else:
        raise Failure(f"no conversion from {ext or 'this file'} to {to}")

    if args.ocr and dst.suffix == ".pdf":
        dst = ocr(dst, args.ocr, out)

    if args.name and dst.stem != args.name:
        named = dst.with_name(args.name + dst.suffix)
        dst.rename(named)
        dst = named
    if not dst.is_file() or dst.stat().st_size == 0:
        raise Failure(f"the converter produced no {to} output")

    report.update({"ok": True, "output": str(dst), "format": dst.suffix[1:], "bytes": dst.stat().st_size})
    if dst.suffix == ".pdf":
        report.update(pdf_facts(dst))
        if report["text_chars"] == 0 and not args.ocr:
            warnings.append("the PDF has no text layer; add --ocr <langs> if it should be searchable")
    if warnings:
        report["warnings"] = warnings
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("--to", required=True)
    ap.add_argument("--out", default="/workspace/out")
    ap.add_argument("--name", help="output file name without extension")
    ap.add_argument("--ocr", help="tesseract languages, e.g. eng+nld")
    ap.add_argument("--pagesize", help="image pages, e.g. A4")
    args = ap.parse_args()
    try:
        report = convert(args)
    except Failure as e:
        report = {"ok": False, "error": str(e)}
    print(json.dumps(report, ensure_ascii=False))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
