#!/usr/bin/env python3
"""Checks conformance/key-vectors.json (README §12d.2).

  python3 -I reference/check_keys.py

Recomputes the app key (ap_), tenancy key (tn_) and person key (ps_) of every
vector, and the mount, the secret and person API paths and the transit key
name built from them. Exits
non-zero on any mismatch.
"""
import hashlib
import json
import os
import re
import struct
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(os.path.dirname(HERE), "conformance", "key-vectors.json")
# OpenBao's generic name pattern (sdk/framework GenericNameRegex).
NAME = re.compile(r"^\w(([\w\-.]+)?\w)?$")


def derive(prefix, domain, *parts):
    h = hashlib.sha256()
    for s in (domain,) + parts:
        b = s.encode("utf-8")
        h.update(struct.pack(">I", len(b)) + b)
    return prefix + h.hexdigest()[:32]


def main():
    with open(VECTORS, encoding="utf-8") as f:
        doc = json.load(f)
    fails = 0
    for v in doc["vectors"]:
        ak = derive("ap_", "issuer", v["iss"])
        tk = derive("tn_", "tenant", v["iss"], v["tenant"])
        pk = derive("ps_", "person", tk, v["sub"])
        cid = v["connection_id"]
        mount = "conn/%s" % ak
        secret = "%s/data/%s/%s" % (mount, tk, cid)
        person = "%s/data/%s/%s/%s" % (mount, tk, cid, pk)
        transit = "conn-%s-%s-%s" % (ak, tk, pk)
        ok = (ak, tk, pk, mount, secret, person, transit) == (
            v["ak"], v["tk"], v["pk"], v["mount"], v["secret_api_path"],
            v["person_api_path"], v["transit_key"]
        ) and NAME.match(transit) is not None
        fails += not ok
        print("%s %s: %s %s %s" % ("ok  " if ok else "FAIL", v["name"], ak, tk, pk))
    print("%d/%d passed" % (len(doc["vectors"]) - fails, len(doc["vectors"])))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
