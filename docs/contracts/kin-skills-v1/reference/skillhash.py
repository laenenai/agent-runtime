#!/usr/bin/env python3
"""Reference implementation of skill hash v1 (kin-skills-v1 contract, §4).

Usage:
  skillhash.py manifest <dir>        print the manifest
  skillhash.py hash <dir|bundle.tar.gz>   print "sha256:<hex>" or "REFUSED: <reason>"

Standard library only, so it can be read as the specification. Go (agent-runtime)
and Rust (Kin) implement the same rules; all three must agree on the fixtures.
"""
import hashlib, io, os, stat, sys, tarfile, unicodedata

MAX_FILES = 2000
MAX_PATH_BYTES = 255
MAX_SEGMENTS = 16
MAX_TOTAL_BYTES = 100 * 1024 * 1024
VERSION_LINE = b"skillhash v1\n"


class Refused(Exception):
    pass


def check_path(path):
    if not path or path.startswith("/") or "\\" in path:
        raise Refused(f"bad path {path!r}")
    if "\x00" in path or "\n" in path or "\r" in path:
        raise Refused("control character in path")
    segs = path.split("/")
    if any(s in ("", ".", "..") for s in segs):
        raise Refused(f"bad segment in {path!r}")
    if len(segs) > MAX_SEGMENTS:
        raise Refused(f"more than {MAX_SEGMENTS} segments: {path!r}")
    b = path.encode("utf-8")
    if len(b) > MAX_PATH_BYTES:
        raise Refused(f"path longer than {MAX_PATH_BYTES} bytes")
    if unicodedata.normalize("NFC", path) != path:
        raise Refused(f"path not NFC: {path!r}")


def manifest(files):
    """files: iterable of (path, mode_bits, data_bytes). Returns manifest bytes."""
    files = list(files)
    if len(files) > MAX_FILES:
        raise Refused(f"more than {MAX_FILES} files")
    seen_fold = {}
    total = 0
    for path, _, data in files:
        check_path(path)
        fold = unicodedata.normalize("NFC", path).casefold()
        if fold in seen_fold:
            raise Refused(f"paths collide by case/normalisation: {seen_fold[fold]!r} and {path!r}")
        seen_fold[fold] = path
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise Refused("more than 100 MiB uncompressed")
    out = [VERSION_LINE]
    for path, mode, data in sorted(files, key=lambda f: f[0].encode("utf-8")):
        m = "755" if mode & 0o111 else "644"
        out.append(f"{m} {len(data)} {hashlib.sha256(data).hexdigest()} {path}\n".encode("utf-8"))
    return b"".join(out)


def from_dir(root):
    files = []
    for d, dirs, names in os.walk(root):
        for n in names:
            p = os.path.join(d, n)
            st = os.lstat(p)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            if not stat.S_ISREG(st.st_mode):
                raise Refused(f"not a regular file: {rel!r}")
            with open(p, "rb") as f:
                files.append((rel, st.st_mode, f.read()))
        for n in dirs:
            if os.path.islink(os.path.join(d, n)):
                raise Refused("symlinked directory")
    return files


def from_bundle(path):
    files = []
    total = 0
    with tarfile.open(path, "r:gz") as t:
        for m in t:
            name = m.name[:-1] if m.name.endswith("/") else m.name
            if m.isdir():
                continue
            if not m.isreg():
                raise Refused(f"entry is not a regular file or directory: {name!r}")
            total += m.size
            if total > MAX_TOTAL_BYTES or len(files) >= MAX_FILES:
                raise Refused("bundle exceeds limits")
            files.append((name, m.mode, t.extractfile(m).read()))
    return files


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("manifest", "hash"):
        print(__doc__, file=sys.stderr)
        return 2
    src = sys.argv[2]
    try:
        files = from_bundle(src) if src.endswith(".tar.gz") else from_dir(src)
        man = manifest(files)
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
