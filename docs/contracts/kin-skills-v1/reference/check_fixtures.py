#!/usr/bin/env python3
"""Runs every fixture in fixtures/expected.json through skillhash.py.

  python3 -I reference/check_fixtures.py

Each fixture goes through the command line (`python3 -I skillhash.py hash`),
the same way a person would check one by hand. Exits non-zero on any mismatch,
including a refused fixture refused for a different reason code. It also
runs check_jcs.py for the JCS vectors.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(os.path.dirname(HERE), "fixtures")


def _load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(path):
    p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "skillhash.py"), "hash", path],
                       capture_output=True, text=True)
    if p.returncode not in (0, 1):
        return f"CRASH (exit {p.returncode}): {p.stderr.strip()}"
    return p.stdout.strip()


def main():
    with open(os.path.join(FIX, "expected.json"), encoding="utf-8") as f:
        expected = json.load(f)
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        for fx in expected["fixtures"]:
            path = os.path.join(FIX, fx["path"])
            if fx.get("generated"):
                path = os.path.join(tmp, os.path.basename(fx["path"]))
                _load("make_fixtures").generated_fixture(path)
            got = run(path)
            exp = fx["expect"]
            if "hash" in exp:
                ok = got == exp["hash"]
                want = exp["hash"]
            else:
                ok = got.startswith(f"REFUSED: {exp['refused']}")
                want = f"REFUSED: {exp['refused']}"
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {fx['path']}: {got}" + ("" if ok else f"  (want {want})"))
    # The directory fixtures' committed manifests must match too.
    for d in ("01-minimal", "02-scripts", "03-nested"):
        p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "skillhash.py"), "manifest",
                            os.path.join(FIX, d)], capture_output=True)
        with open(os.path.join(FIX, f"{d}.manifest.txt"), "rb") as f:
            ok = p.stdout == f.read()
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {d}.manifest.txt")
    total = len(expected["fixtures"]) + 3
    print(f"{total - failures}/{total} passed")
    # The JCS vectors (README §9.1) are checked by their own script.
    sys.stdout.flush()
    jcs = subprocess.run([sys.executable, "-I", os.path.join(HERE, "check_jcs.py")])
    return 1 if failures or jcs.returncode else 0


if __name__ == "__main__":
    sys.exit(main())
