#!/usr/bin/env python3
"""Checks conformance/messages-vectors.json (README §2.4: the messages and
outputs digests) against reference/jcs.py.

  python3 -I reference/check_messages.py

Each vector's messages are encoded as {"v":1,"messages":[...]}, canonicalized
with the contract's JCS profile (§9.1) and hashed; the result must equal both the
pinned canonical form and its digest. Exits non-zero on any mismatch.
"""
import hashlib
import importlib.util
import json
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(os.path.dirname(HERE), "conformance", "messages-vectors.json")


def _load():
    spec = importlib.util.spec_from_file_location("jcs", os.path.join(HERE, "jcs.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    jcs = _load()
    with open(VECTORS, encoding="utf-8") as f:
        doc = json.load(f)
    vectors = doc["vectors"] + doc.get("output_grant_vectors", [])
    fails = 0
    for v in vectors:
        if "grant" in v:
            body = dict(v["grant"], v=1)
        else:
            body = {"v": 1, "messages": v["messages"]}
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        try:
            canonical = jcs.canonical(raw)
            digest = "sha256:" + hashlib.sha256(canonical).hexdigest()
        except jcs.Refused as e:
            ok = False
            canonical = ("REFUSED: " + e.code).encode("utf-8")
            digest = ""
        want_canonical = v["canonical"].encode("utf-8")
        ok = canonical == want_canonical and digest == v["digest"]
        fails += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {v['name']}: {digest}")
        if not ok:
            print(f"  canonical: {canonical.decode('utf-8', 'replace')}")
            print(f"  want:      {want_canonical.decode('utf-8', 'replace')}")
            print(f"  digest:    {digest} want {v['digest']}")
    print(f"{len(vectors) - fails}/{len(vectors)} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
