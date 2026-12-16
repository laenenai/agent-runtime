#!/usr/bin/env python3
"""Writes the tar.gz fixtures, fixtures/expected.json and fixtures/README.md.

  python3 -I reference/make_fixtures.py

Every archive is built here byte by byte (a small tar writer, not tarfile), so a
fixture contains exactly the quirk it tests and nothing else. Each refused
fixture breaks exactly ONE rule, so its reason code does not depend on the
order in which an implementation checks the rules.

Expected hashes of accepted archives are computed here from the declared file
list with a separate, minimal manifest writer, independently of skillhash.py.

Gzip output uses mtime 0 and level 9; the bytes can still differ across zlib
builds, which does not matter: only the decoded content is the fixture.
The compressed-size fixture (21 MiB) is not committed; check_fixtures.py
builds it in a temporary directory with generated_fixture().
"""
import gzip
import hashlib
import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(os.path.dirname(HERE), "fixtures")
MiB = 1024 * 1024

# --------------------------------------------------------------------------
# A minimal tar writer


def _hdr(name, typ, size=0, mode=0o644, fmt="ustar", prefix=b"", linkname=b"",
         corrupt_checksum=False):
    assert len(name) <= 100 and len(prefix) <= 155
    h = bytearray(512)
    h[0:len(name)] = name
    h[100:108] = b"%07o\0" % mode
    h[108:116] = b"%07o\0" % 0
    h[116:124] = b"%07o\0" % 0
    h[124:136] = b"%011o\0" % size
    h[136:148] = b"%011o\0" % 0
    h[156:157] = typ
    h[157:157 + len(linkname)] = linkname
    if fmt == "ustar":
        h[257:265] = b"ustar\x0000"
        h[345:345 + len(prefix)] = prefix
    elif fmt == "gnu":
        h[257:265] = b"ustar  \x00"
    elif fmt == "v7":
        pass
    h[148:156] = b" " * 8
    s = sum(h) + (1 if corrupt_checksum else 0)
    h[148:156] = b"%06o\0 " % s
    return bytes(h)


def _pad(data):
    return data + b"\0" * (-len(data) % 512)


def _pax(records):
    out = b""
    for k, v in records:
        body = b" " + k + b"=" + v + b"\n"
        n = len(body) + 1
        while len(str(n).encode()) + len(body) != n:
            n += 1
        out += str(n).encode() + body
    return out


def member(name, data=b"", typ=b"0", mode=0o644, how="ustar", linkname=b"", **kw):
    """how: "ustar" (name, or prefix/name split), "pax" (x header with path),
    "gnu" (L long-name record), "v7" (no magic)."""
    name = name.encode("utf-8") if isinstance(name, str) else name
    out = b""
    if how == "pax":
        recs = _pax([(b"path", name)])
        out += _hdr(b"PaxHeaders/x", b"x", len(recs)) + _pad(recs)
        out += _hdr(name[:100], typ, len(data), mode, **kw)
    elif how == "gnu":
        if len(name) > 100:
            ln = name + b"\0"
            out += _hdr(b"././@LongLink", b"L", len(ln), fmt="gnu") + _pad(ln)
        out += _hdr(name[:100], typ, len(data), mode, fmt="gnu", linkname=linkname, **kw)
    elif how == "v7":
        out += _hdr(name, typ, len(data), mode, fmt="v7", **kw)
    else:
        prefix = b""
        if len(name) > 100:
            cut = name.rindex(b"/", 0, 156)
            prefix, name = name[:cut], name[cut + 1:]
        out += _hdr(name, typ, len(data), mode, prefix=prefix, linkname=linkname, **kw)
    return out + _pad(data)


def raw_ext(typ, payload, fmt="ustar"):
    return _hdr(b"PaxHeaders/x" if typ != b"L" else b"././@LongLink", typ, len(payload),
                fmt=fmt) + _pad(payload)


def tar(*members, trailer=b"\0" * 1024):
    return b"".join(members) + trailer


def gz(data):
    return gzip.compress(data, compresslevel=9, mtime=0)


# --------------------------------------------------------------------------
# Independent manifest writer for expected hashes


def expect_hash(files):
    lines = [b"skillhash v1\n"]
    for p, mode, data in sorted(files, key=lambda f: f[0].encode("utf-8")):
        m = b"755" if mode & 0o111 else b"644"
        lines.append(m + b" %d " % len(data) + hashlib.sha256(data).hexdigest().encode()
                     + b" " + p.encode("utf-8") + b"\n")
    return "sha256:" + hashlib.sha256(b"".join(lines)).hexdigest()


def read(rel):
    with open(os.path.join(FIX, rel), "rb") as f:
        return f.read()


SKILL = b"---\nname: fixture\ndescription: \"Fixture.\"\n---\n# Fixture\n"
NOTE = b"x\n"


def skill(how="ustar"):
    return member("SKILL.md", SKILL, how=how)


# --------------------------------------------------------------------------
# Fixtures


def accepted():
    out = []
    # 04: `tar -czf b.tgz -C 02-scripts .` shape: "./" root and "./" prefixes.
    s, csv, run = read("02-scripts/SKILL.md"), read("02-scripts/scripts/data.csv"), read("02-scripts/scripts/run.sh")
    out.append(("accepted/04-dot-prefix.tar.gz",
                "`./` prefix on every member plus the `.` root entry (as `tar -C dir .` writes); content of 02-scripts",
                tar(member("./", typ=b"5", mode=0o755), member("./SKILL.md", s),
                    member("./scripts/", typ=b"5", mode=0o755),
                    member("./scripts/data.csv", csv), member("./scripts/run.sh", run, mode=0o755)),
                [("SKILL.md", 0o644, s), ("scripts/data.csv", 0o644, csv), ("scripts/run.sh", 0o755, run)]))
    # 05: one long path (> 100 bytes) in three header encodings; setuid and group-only execute.
    long = "references/" + "a" * 60 + "/" + "b" * 60 + "/" + "notes-" + "c" * 40 + ".md"
    files05 = [("SKILL.md", 0o644, SKILL), (long, 0o644, NOTE),
               ("scripts/setuid.sh", 0o4644, b"#!/bin/sh\n"), ("scripts/group-exec.sh", 0o610, b"#!/bin/sh\n")]
    for how, label in (("pax", "PAX `path` record"), ("gnu", "GNU `L` long-name record"),
                       ("ustar", "ustar `prefix` field")):
        out.append((f"accepted/05-long-path-{how}.tar.gz",
                    f"{len(long)}-byte path via {label}; mode 4644 hashes as 644, mode 610 as 755; same hash for all three encodings",
                    tar(*(member(p, d, mode=m, how=how) for p, m, d in files05)),
                    files05))
    # 06: pairs that only FULL case folding would merge; simple folding keeps them apart.
    files06 = [("SKILL.md", 0o644, SKILL), ("straße.md", 0o644, NOTE), ("strasse.md", 0o644, NOTE),
               ("ᾀ.md", 0o644, NOTE), ("ἀι.md", 0o644, NOTE)]
    out.append(("accepted/06-simple-folding.tar.gz",
                "`straße.md` + `strasse.md`, and U+1F80 + U+1F00 U+03B9: distinct under simple folding (full folding would merge them)",
                tar(*(member(p, d, mode=m, how="pax") for p, m, d in files06)), files06))
    # 07: a PAX global header (as `git archive` writes) is ignored; typeflag NUL file.
    out.append(("accepted/07-global-header.tar.gz",
                "PAX global header `g` (ignored) and an old-style typeflag `\\0` regular file",
                tar(raw_ext(b"g", _pax([(b"comment", b"0123456789abcdef")])), member("SKILL.md", SKILL, typ=b"\0")),
                [("SKILL.md", 0o644, SKILL)]))
    # 08: exactly 2,000 counted entries plus the "." root entry, which is not counted.
    out.append(("accepted/08-entry-limit-with-root.tar.gz",
                "`./` root + `SKILL.md` + 1,999 directories: 2,000 counted entries, the root not counted",
                tar(member("./", typ=b"5", mode=0o755), member("./SKILL.md", SKILL),
                    *(member(f"./d{i:04d}/", typ=b"5", mode=0o755) for i in range(1999))),
                [("SKILL.md", 0o644, SKILL)]))
    return out


def refused():
    r = []

    def add(name, code, why, data):
        r.append((f"refused/{name}.tar.gz", code, why, data))

    add("case-collision", "case_collision", "`notes.md` and `Notes.md`",
        gz(tar(skill(), member("notes.md", NOTE), member("Notes.md", NOTE))))
    add("nfd-name", "not_nfc", "`résumé.md` in NFD",
        gz(tar(skill(), member("résumé.md", NOTE))))
    add("case-collision-dir-prefix", "case_collision", "`A/x.md` and `a/y.md`: directories `A` and `a` fold together",
        gz(tar(skill(), member("A/x.md", NOTE), member("a/y.md", NOTE))))
    add("case-collision-final-sigma", "case_collision", "`σ.md` and `ς.md` (U+03C2 folds to U+03C3, status C)",
        gz(tar(skill(), member("σ.md", NOTE, how="pax"), member("ς.md", NOTE, how="pax"))))
    add("case-collision-capital-sharp-s", "case_collision", "`ß.md` and `ẞ.md` (U+1E9E folds to U+00DF, status S)",
        gz(tar(skill(), member("ß.md", NOTE, how="pax"), member("ẞ.md", NOTE, how="pax"))))
    add("case-collision-greek-simple", "case_collision", "U+1F80 and U+1F88 (U+1F88 folds to U+1F80, status S)",
        gz(tar(skill(), member("ᾀ.md", NOTE, how="pax"), member("ᾈ.md", NOTE, how="pax"))))
    add("unassigned-code-point", "unassigned_code_point", "U+0378 (unassigned in Unicode 16.0.0)",
        gz(tar(skill(), member("x͸.md", NOTE, how="pax"))))
    add("control-tab", "control_or_format_char", "a TAB (Cc) in a name",
        gz(tar(skill(), member("a\tb.md", NOTE))))
    add("format-bidi-override", "control_or_format_char", "U+202E RIGHT-TO-LEFT OVERRIDE (Cf) in a name",
        gz(tar(skill(), member("evil‮dm.exe", NOTE, how="pax"))))
    add("dir-traversal", "bad_segment", "a DIRECTORY entry `../evil/`",
        gz(tar(skill(), member("../evil/", typ=b"5", mode=0o755))))
    add("dir-absolute", "absolute_path", "a DIRECTORY entry `/etc/x/`",
        gz(tar(skill(), member("/etc/x/", typ=b"5", mode=0o755))))
    add("backslash", "backslash", "`a\\b.md`",
        gz(tar(skill(), member("a\\b.md", NOTE))))
    add("double-dot-slash", "bad_segment", "`././notes.md`: only one leading `./` is removed",
        gz(tar(skill(), member("././notes.md", NOTE))))
    add("path-too-long", "path_too_long", "a 256-byte path (PAX)",
        gz(tar(skill(), member("a" * 120 + "/" + "b" * 135, NOTE, how="pax"))))
    add("too-many-segments", "too_many_segments", "17 segments",
        gz(tar(skill(), member("/".join(["d"] * 16) + "/x.md", NOTE))))
    add("file-dir-conflict", "file_dir_conflict", "files `a` and `a/b`",
        gz(tar(skill(), member("a", NOTE), member("a/b", NOTE))))
    add("trailing-slash-file", "trailing_slash", "regular file `notes.md/`",
        gz(tar(skill(), member("notes.md/", NOTE))))
    add("invalid-utf8", "invalid_utf8", "name bytes `caf\\xe9.md` (Latin-1)",
        gz(tar(skill(), member(b"caf\xe9.md", NOTE))))
    add("duplicate-entry", "duplicate_entry", "`SKILL.md` twice",
        gz(tar(skill(), skill())))
    add("empty-bundle", "no_skill_md", "no members at all",
        gz(tar()))
    add("root-only", "no_skill_md", "only the `./` root entry",
        gz(tar(member("./", typ=b"5", mode=0o755))))
    add("skill-md-nested", "no_skill_md", "`docs/SKILL.md` but none at the root",
        gz(tar(member("docs/SKILL.md", SKILL))))
    add("skill-md-lowercase", "no_skill_md", "`skill.md` only",
        gz(tar(member("skill.md", SKILL))))
    add("skill-md-directory", "no_skill_md", "`SKILL.md/` is a directory",
        gz(tar(member("SKILL.md/", typ=b"5", mode=0o755), member("SKILL.md/x.md", NOTE))))
    add("symlink", "bad_entry_type", "typeflag `2` (symlink)",
        gz(tar(skill(), member("link.md", typ=b"2", linkname=b"SKILL.md"))))
    add("hardlink", "bad_entry_type", "typeflag `1` (hard link)",
        gz(tar(skill(), member("link.md", typ=b"1", linkname=b"SKILL.md"))))
    add("contiguous", "bad_entry_type", "typeflag `7` (contiguous file)",
        gz(tar(skill(), member("c.md", NOTE, typ=b"7"))))
    add("gnu-sparse", "bad_entry_type", "typeflag `S` (GNU sparse)",
        gz(tar(skill(), member("s.md", NOTE, typ=b"S", how="gnu"))))
    add("root-twice", "duplicate_entry", "the `./` root entry twice",
        gz(tar(member("./", typ=b"5", mode=0o755), member("./", typ=b"5", mode=0o755), skill())))
    add("pax-size-overflow", "bad_header", "a PAX `size` of 2^63, which does not fit in int64",
        gz(tar(skill(), raw_ext(b"x", _pax([(b"size", b"9223372036854775808")])),
               _hdr(b"n.md", b"0", 0))))
    add("too-many-entries", "too_many_entries", "`SKILL.md` + 2,000 directories = 2,001 entries",
        gz(tar(skill(), *(member(f"d{i:04d}/", typ=b"5", mode=0o755) for i in range(2000)))))
    add("pax-header-too-large", "header_too_large", "a PAX `x` record of 64 KiB + 1",
        gz(tar(skill(), raw_ext(b"x", _sized_pax(65537)),
               member("n.md", NOTE))))
    add("files-too-large", "files_too_large", "file data totals 100 MiB + 1 byte (zeros)",
        gz(tar(skill(), member("big.bin", b"\0" * (100 * MiB + 1 - len(SKILL))))))
    add("stream-too-large", "stream_too_large", "valid archive followed by zero padding: decompressed stream > 108 MiB",
        gz(tar(skill(), trailer=b"\0" * (108 * MiB + 512))))
    good = gz(tar(skill()))
    add("gzip-trailing-data", "gzip_trailing_data", "bytes after the gzip member", good + b"junk")
    add("gzip-truncated", "bad_gzip", "gzip stream cut short", good[:-12])
    add("bad-checksum", "bad_header", "a header checksum off by one",
        gz(skill() + _hdr(b"n.md", b"0", len(NOTE), corrupt_checksum=True) + _pad(NOTE) + b"\0" * 1024))
    add("v7-header", "bad_header", "a header without ustar/gnu magic",
        gz(tar(skill(), member("n.md", NOTE, how="v7"))))
    add("pax-path-and-longname", "bad_header", "one entry named by both a PAX `path` and a GNU `L` record",
        gz(tar(skill(), raw_ext(b"x", _pax([(b"path", b"a.md")])), raw_ext(b"L", b"b.md\0", fmt="gnu"),
               _hdr(b"c.md", b"0", len(NOTE)) + _pad(NOTE))))
    return r


def _sized_pax(total):
    """A PAX record set of exactly `total` bytes."""
    n = total - 16
    while len(_pax([(b"comment", b"z" * n)])) < total:
        n += 1
    rec = _pax([(b"comment", b"z" * n)])
    assert len(rec) == total, len(rec)
    return rec


def generated_fixture(path):
    """compressed-too-large: 21 MiB of incompressible data (fixed seed), so the
    gzip exceeds 20 MiB while the decompressed stream stays under 108 MiB."""
    rnd = random.Random(20261216)
    blob = rnd.randbytes(21 * MiB)
    with open(path, "wb") as f:
        f.write(gz(tar(skill(), member("random.bin", blob))))


GENERATED = [("generated/compressed-too-large.tar.gz", "compressed_too_large",
              "21 MiB of seeded random data: the gzip exceeds 20 MiB (built at test time, not committed)")]


def main():
    expected = {"skillhash": "v1", "unicode": "16.0.0", "fixtures": []}
    rows = []
    for d in ("01-minimal", "02-scripts", "03-nested"):
        h = read(f"{d}.expected-hash.txt").decode().strip()
        expected["fixtures"].append({"path": f"{d}/", "expect": {"hash": h}})
        rows.append((f"`{d}/`", "directory fixture (see its manifest)", f"`{h}`"))
    for path, why, data, files in accepted():
        with open(os.path.join(FIX, path), "wb") as f:
            f.write(gz(data))
        h = expect_hash(files)
        expected["fixtures"].append({"path": path, "expect": {"hash": h}})
        rows.append((f"`{path}`", why, f"`{h}`"))
    for path, code, why, blob in refused():
        with open(os.path.join(FIX, path), "wb") as f:
            f.write(blob)
        expected["fixtures"].append({"path": path, "expect": {"refused": code}})
        rows.append((f"`{path}`", why, f"refused: `{code}`"))
    for path, code, why in GENERATED:
        expected["fixtures"].append({"path": path, "generated": True, "expect": {"refused": code}})
        rows.append((f"`{path}`", why, f"refused: `{code}`"))
    with open(os.path.join(FIX, "expected.json"), "w", encoding="utf-8") as f:
        json.dump(expected, f, indent=2, ensure_ascii=False)
        f.write("\n")
    with open(os.path.join(FIX, "README.md"), "w", encoding="utf-8") as f:
        f.write("# Skill hash v1 fixtures\n\n"
                "Generated by `python3 -I reference/make_fixtures.py`; checked by "
                "`python3 -I reference/check_fixtures.py`. The machine-readable list is "
                "[`expected.json`](expected.json); both implementations' tests read it.\n\n"
                "- A test MUST reproduce every hash and MUST refuse every refused fixture.\n"
                "- It SHOULD also match the reason code. Each refused fixture breaks exactly one\n"
                "  rule, so the code does not depend on the order of checks.\n"
                "- `generated/` fixtures are too large to commit; build them with\n"
                "  `generated_fixture()` in `reference/make_fixtures.py` (fixed seed).\n\n"
                "| Fixture | What it tests | Expected |\n|---|---|---|\n")
        for a, b, c in rows:
            f.write(f"| {a} | {b} | {c} |\n")


if __name__ == "__main__":
    main()
