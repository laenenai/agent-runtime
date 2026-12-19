#!/usr/bin/env python3
"""Checks reference/jcs.py against fixtures/jcs-vectors.json.

  python3 -I reference/check_jcs.py

The expected canonical strings in the vectors were written by hand from
RFC 8785 (its §3.2.3 sorting example and ECMAScript number rules), not
produced by jcs.py. Exception: the exponent-boundary vectors (exp-*, added
2026-12-18) record what the fixed jcs.py returns at Decimal's limits. The depth
vectors (depth-*, change P-1) are plain nesting whose canonical form is the
input itself; their sha256 values were computed over those strings. Exits non-zero on any mismatch.
"""
import hashlib
import importlib.util
import json
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("jcs", os.path.join(HERE, "jcs.py"))
jcs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jcs)


def outcome(fn):
    try:
        return fn()
    except jcs.Refused as e:
        return ("REFUSED", e.code)


def main():
    with open(os.path.join(os.path.dirname(HERE), "fixtures", "jcs-vectors.json"), encoding="utf-8") as f:
        vec = json.load(f)
    fails = total = 0
    for v in vec["canonical"]:
        total += 1
        got = outcome(lambda: jcs.canonical(v["input"].encode("utf-8")))
        exp = v["expect"]
        if "refused" in exp:
            ok = got == ("REFUSED", exp["refused"])
        else:
            want = exp["canonical"].encode("utf-8")
            ok = got == want and "sha256:" + hashlib.sha256(want).hexdigest() == exp["sha256"]
        fails += not ok
        print(f"{'ok  ' if ok else 'FAIL'} canonical/{v['name']}: {got if isinstance(got, tuple) else got.decode()}")
    for v in vec["action_hash"]:
        total += 1
        got = outcome(lambda: jcs.action_hash(v["tool"], v["arguments"].encode("utf-8")))
        exp = v["expect"]
        ok = got == (("REFUSED", exp["refused"]) if "refused" in exp else exp["action_hash"])
        fails += not ok
        print(f"{'ok  ' if ok else 'FAIL'} action/{v['name']}: {got}")
    print(f"{total - fails}/{total} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
