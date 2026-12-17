#!/usr/bin/env python3
"""Reference implementation of skill hash v1 (kin-skills-v1 contract, README §4).

Usage:
  python3 -I skillhash.py manifest <dir|bundle.tar.gz>   print the manifest
  python3 -I skillhash.py hash <dir|bundle.tar.gz>       print "sha256:<hex>"

A refused input prints "REFUSED: <code>: <detail>" and exits 1. <code> is one of
REASON_CODES below; Go (agent-runtime) and Rust (Kin) use the same codes.

This file is the specification of hash v1. It uses the standard library only,
plus the vendored Unicode 16.0.0 CaseFolding.txt in ucd/. It parses tar itself,
on purpose: Python's tarfile silently repairs archives (it strips trailing
slashes, turns old-style files into directories, and reads unbounded extended
headers), and every such repair is a place where implementations disagree.
"""
import hashlib
import os
import stat
import sys
import unicodedata
import zlib

# ---------------------------------------------------------------------------
# Pinned constants (README §4.1)

UNICODE_VERSION = "16.0.0"
CASEFOLDING_FILE = "CaseFolding-16.0.0.txt"
CASEFOLDING_SHA256 = "6f1f9c588eb4a5c718d9e8f93b782685e5c7fec872cf05e8e6878053599e09bb"

MAX_COMPRESSED_BYTES = 20 * 1024 * 1024        # the .tar.gz as received
MAX_STREAM_BYTES = 108 * 1024 * 1024           # the decompressed tar stream
MAX_FILE_BYTES_TOTAL = 100 * 1024 * 1024       # sum of regular-file sizes
MAX_ENTRIES = 2000                             # files + directories; "." not counted
MAX_EXT_HEADER_BYTES = 64 * 1024               # one PAX 'x'/'g' or GNU 'L' record
MAX_PATH_BYTES = 255
MAX_SEGMENTS = 16
VERSION_LINE = b"skillhash v1\n"

REASON_CODES = (
    "compressed_too_large", "bad_gzip", "gzip_trailing_data", "stream_too_large",
    "bad_header", "header_too_large", "bad_entry_type", "too_many_entries",
    "files_too_large", "invalid_utf8", "trailing_slash", "empty_path",
    "absolute_path", "backslash", "control_or_format_char",
    "unassigned_code_point", "bad_segment", "too_many_segments", "path_too_long",
    "not_nfc", "duplicate_entry", "file_dir_conflict", "case_collision",
    "no_skill_md",
)


class Refused(Exception):
    def __init__(self, code, detail=""):
        assert code in REASON_CODES, code
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


# ---------------------------------------------------------------------------
# Unicode: pinned version, simple case folding (CaseFolding.txt status C + S)

if unicodedata.unidata_version != UNICODE_VERSION:
    # NFC, the general categories and the folding table must all be 16.0.0.
    sys.stderr.write(f"skillhash: needs Unicode {UNICODE_VERSION} in unicodedata, "
                     f"this Python has {unicodedata.unidata_version}\n")
    sys.exit(3)


def _load_simple_folding():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ucd", CASEFOLDING_FILE)
    with open(path, "rb") as f:
        raw = f.read()
    if hashlib.sha256(raw).hexdigest() != CASEFOLDING_SHA256:
        sys.stderr.write("skillhash: vendored CaseFolding.txt checksum mismatch\n")
        sys.exit(3)
    table = {}
    for line in raw.decode("utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        code, status, mapping, _ = (x.strip() for x in line.split(";"))
        if status in ("C", "S"):     # simple folding; F (full) and T (Turkic) unused
            table[int(code, 16)] = int(mapping, 16)
    return table


SIMPLE_FOLD = _load_simple_folding()


def fold_key(path):
    """Simple case folding of an NFC path, code point by code point, with no
    renormalisation afterwards. Keys compare as code points (= UTF-8 bytes).
    Python's str.casefold() is FULL folding and must not be used here."""
    return "".join(chr(SIMPLE_FOLD.get(ord(c), ord(c))) for c in path)


# ---------------------------------------------------------------------------
# Path rules (README §4.2), applied to files and directories alike


def check_path(path):
    """path: str (valid UTF-8), after the single leading "./" and, for a
    directory, the single trailing "/" were removed."""
    if path == "":
        raise Refused("empty_path")
    if path.startswith("/"):
        raise Refused("absolute_path", repr(path))
    if "\\" in path:
        raise Refused("backslash", repr(path))
    for c in path:
        cat = unicodedata.category(c)
        if cat in ("Cc", "Cf"):
            raise Refused("control_or_format_char", f"U+{ord(c):04X} in {path!r}")
        if cat == "Cn":
            raise Refused("unassigned_code_point", f"U+{ord(c):04X} in {path!r}")
    segs = path.split("/")
    if any(s in ("", ".", "..") for s in segs):
        raise Refused("bad_segment", repr(path))
    if len(segs) > MAX_SEGMENTS:
        raise Refused("too_many_segments", repr(path))
    if len(path.encode("utf-8")) > MAX_PATH_BYTES:
        raise Refused("path_too_long", f"{len(path.encode('utf-8'))} bytes")
    if unicodedata.normalize("NFC", path) != path:
        raise Refused("not_nfc", repr(path))


def entry_path(raw, is_dir):
    """Turns a raw member name (bytes) into a checked path, or None for the
    root directory entry "." or "./"."""
    try:
        name = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise Refused("invalid_utf8", repr(raw))
    if is_dir and name in (".", "./"):
        return None
    if name.startswith("./"):               # exactly one, as `tar -C dir .` writes
        name = name[2:]
    if name.endswith("/"):
        if not is_dir:
            raise Refused("trailing_slash", repr(name))
        name = name[:-1]                    # exactly one, on directories only
    check_path(name)
    return name


# ---------------------------------------------------------------------------
# Set rules and the manifest (README §4.3, §4.4)


def manifest(entries):
    """entries: list of (path, kind, mode, data), kind "file" or "dir", paths
    already checked by entry_path. Returns the manifest bytes."""
    seen = set()
    for path, _, _, _ in entries:
        if path in seen:
            raise Refused("duplicate_entry", repr(path))
        seen.add(path)

    nodes = {}                              # every path and every parent prefix
    for path, kind, _, _ in entries:
        if nodes.get(path, kind) != kind:
            raise Refused("file_dir_conflict", repr(path))
        nodes[path] = kind
        parts = path.split("/")
        for i in range(1, len(parts)):
            prefix = "/".join(parts[:i])
            if nodes.get(prefix, "dir") != "dir":
                raise Refused("file_dir_conflict", repr(prefix))
            nodes[prefix] = "dir"

    folded = {}
    for path in sorted(nodes):
        k = fold_key(path)
        if k in folded:
            raise Refused("case_collision", f"{folded[k]!r} and {path!r}")
        folded[k] = path

    if nodes.get("SKILL.md") != "file":
        raise Refused("no_skill_md")

    files = [(p, m, d) for p, kind, m, d in entries if kind == "file"]
    out = [VERSION_LINE]
    for path, mode, data in sorted(files, key=lambda f: f[0].encode("utf-8")):
        m = "755" if mode & 0o111 else "644"
        out.append(f"{m} {len(data)} {hashlib.sha256(data).hexdigest()} {path}\n".encode("utf-8"))
    return b"".join(out)


# ---------------------------------------------------------------------------
# Bundle input: gzip, then tar (README §4.5)


def gunzip(blob):
    """blob: at most MAX_COMPRESSED_BYTES + 1 bytes as read from the wire."""
    if len(blob) > MAX_COMPRESSED_BYTES:
        raise Refused("compressed_too_large", f"more than {MAX_COMPRESSED_BYTES} bytes")
    d = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)   # exactly one gzip member
    out = bytearray()
    buf = blob
    try:
        while not d.eof:
            chunk = d.decompress(buf, 1 << 20)
            buf = d.unconsumed_tail
            out += chunk
            if len(out) > MAX_STREAM_BYTES:
                raise Refused("stream_too_large", f"more than {MAX_STREAM_BYTES} bytes")
            if not chunk and not buf:
                break
    except zlib.error as e:
        raise Refused("bad_gzip", str(e))
    if not d.eof:
        raise Refused("bad_gzip", "truncated")
    if d.unused_data:
        raise Refused("gzip_trailing_data")
    return bytes(out)


def _octal(field, what):
    if field and field[0] & 0x80:
        raise Refused("bad_header", f"base-256 {what}")
    s = field.split(b"\0", 1)[0].strip(b" ")
    if s == b"":
        return 0
    if any(c not in b"01234567" for c in s):
        raise Refused("bad_header", f"bad octal {what}")
    return int(s, 8)


def _cstr(field):
    return field.split(b"\0", 1)[0]


def _pax_records(data):
    recs = {}
    i = 0
    while i < len(data):
        sp = data.find(b" ", i)
        if sp < 0 or not data[i:sp].isdigit():
            raise Refused("bad_header", "PAX record length")
        n = int(data[i:sp])
        rec = data[sp + 1:i + n]
        if n <= sp - i + 1 or i + n > len(data) or not rec.endswith(b"\n") or b"=" not in rec:
            raise Refused("bad_header", "PAX record")
        key, val = rec[:-1].split(b"=", 1)
        if key.startswith(b"GNU.sparse."):
            raise Refused("bad_entry_type", "GNU sparse")
        if key in (b"path", b"size"):
            if key in recs:
                raise Refused("bad_header", f"PAX {key.decode()} twice")
            if val == b"":
                raise Refused("bad_header", f"empty PAX {key.decode()}")
            recs[key] = val
        i += n                              # every other key is ignored
    return recs


def from_bundle(blob):
    """Returns entries [(path, kind, mode, data)] from tar.gz bytes."""
    tar = gunzip(blob)
    entries = []
    count = 0
    file_total = 0
    root_seen = False
    pos = 0
    pax = None          # pending PAX 'x' records
    longname = None     # pending GNU 'L' name
    while True:
        if pos == len(tar):
            break                           # clean end without zero blocks
        if pos + 512 > len(tar):
            raise Refused("bad_header", "truncated header")
        h = tar[pos:pos + 512]
        pos += 512
        if h == b"\0" * 512:
            break                           # end of archive; the rest is ignored
        want = _octal(h[148:156], "checksum")
        blank = h[:148] + b" " * 8 + h[156:]
        if want not in (sum(blank), sum(b - 256 if b > 127 else b for b in blank)):
            raise Refused("bad_header", "checksum")
        magic = h[257:265]
        if magic == b"ustar\x0000":
            name = _cstr(h[0:100])
            prefix = _cstr(h[345:500])
            if prefix:
                name = prefix + b"/" + name
        elif magic == b"ustar  \x00":
            name = _cstr(h[0:100])          # GNU: no prefix field
        else:
            raise Refused("bad_header", "not ustar, pax or gnu")
        typ = h[156:157]
        size = _octal(h[124:136], "size")

        if typ in (b"x", b"g", b"L"):
            if size > MAX_EXT_HEADER_BYTES:
                raise Refused("header_too_large", f"{typ.decode()} record of {size} bytes")
            data = tar[pos:pos + size]
            if len(data) < size:
                raise Refused("bad_header", "truncated extended header")
            pos += (size + 511) // 512 * 512
            if typ == b"x":
                if pax is not None:
                    raise Refused("bad_header", "two PAX headers for one entry")
                pax = _pax_records(data)
            elif typ == b"L":
                if longname is not None:
                    raise Refused("bad_header", "two GNU long names for one entry")
                longname = data.rstrip(b"\0")
            # 'g' (PAX global header) is ignored entirely
            continue

        if typ not in (b"0", b"\0", b"5"):
            raise Refused("bad_entry_type", f"typeflag {typ!r}")
        is_dir = typ == b"5"
        if pax is not None and b"path" in pax and longname is not None:
            raise Refused("bad_header", "both PAX path and GNU long name")
        if pax is not None and b"path" in pax:
            name = pax[b"path"]
        elif longname is not None:
            name = longname
        if pax is not None and b"size" in pax:
            if not pax[b"size"].isdigit():
                raise Refused("bad_header", "PAX size")
            size = int(pax[b"size"])
            if size > 2**63 - 1:
                raise Refused("bad_header", "PAX size does not fit in int64")
        mode = _octal(h[100:108], "mode")
        pax = longname = None

        if is_dir and size != 0:
            raise Refused("bad_header", "directory with data")
        if not is_dir:
            file_total += size
            if file_total > MAX_FILE_BYTES_TOTAL:
                raise Refused("files_too_large", f"more than {MAX_FILE_BYTES_TOTAL} bytes")
        data = tar[pos:pos + size]
        if len(data) < size:
            raise Refused("bad_header", "truncated data")
        pos += (size + 511) // 512 * 512

        path = entry_path(name, is_dir)
        if path is None:                    # the "." root entry: not counted, at most once
            if root_seen:
                raise Refused("duplicate_entry", "root entry twice")
            root_seen = True
            continue
        count += 1                          # counted the same way as from_dir
        if count > MAX_ENTRIES:
            raise Refused("too_many_entries", f"more than {MAX_ENTRIES}")
        entries.append((path, "dir" if is_dir else "file", mode, b"" if is_dir else data))
    if pax is not None or longname is not None:
        raise Refused("bad_header", "extended header without an entry")
    return entries


# ---------------------------------------------------------------------------
# Directory input (fixtures and authoring): the same rules, without tar


def from_dir(root):
    entries = []
    file_total = 0
    for d, dirs, names in os.walk(root):
        dirs.sort()
        for n in dirs + sorted(names):
            p = os.path.join(d, n)
            st = os.lstat(p)
            raw = os.fsencode(os.path.relpath(p, root)).replace(os.fsencode(os.sep), b"/")
            if stat.S_ISDIR(st.st_mode):
                kind = "dir"
            elif stat.S_ISREG(st.st_mode):
                kind = "file"
            else:
                raise Refused("bad_entry_type", repr(raw))
            if len(entries) + 1 > MAX_ENTRIES:
                raise Refused("too_many_entries", f"more than {MAX_ENTRIES}")
            path = entry_path(raw, kind == "dir")
            data = b""
            if kind == "file":
                file_total += st.st_size
                if file_total > MAX_FILE_BYTES_TOTAL:
                    raise Refused("files_too_large", f"more than {MAX_FILE_BYTES_TOTAL} bytes")
                with open(p, "rb") as f:
                    data = f.read()
            entries.append((path, kind, st.st_mode, data))
    return entries


def load(src):
    if os.path.isdir(src):
        return from_dir(src)
    with open(src, "rb") as f:
        blob = f.read(MAX_COMPRESSED_BYTES + 1)     # count compressed bytes read
    return from_bundle(blob)


def skill_hash(src):
    return "sha256:" + hashlib.sha256(manifest(load(src))).hexdigest()


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("manifest", "hash"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        man = manifest(load(sys.argv[2]))
    except Refused as e:
        print(f"REFUSED: {e}")
        return 1
    if sys.argv[1] == "manifest":
        sys.stdout.write(man.decode("utf-8"))
    else:
        print("sha256:" + hashlib.sha256(man).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())
