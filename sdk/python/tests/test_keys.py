"""Contract key derivation vectors (README §12d.2)."""

from __future__ import annotations

import json
from pathlib import Path

from agent_runtime_sdk import CONTRACT_COMMIT
from agent_runtime_sdk.core import keys

VECTORS = Path(__file__).parent / "vectors" / "key-vectors.json"


def test_key_vectors() -> None:
    doc = json.loads(VECTORS.read_text(encoding="utf-8"))
    vectors = doc["vectors"]
    assert vectors
    for v in vectors:
        assert keys.app_key(v["iss"]) == v["ak"], v["name"]
        tk = keys.tenancy_key(v["iss"], v["tenant"])
        assert tk == v["tk"], v["name"]
        assert keys.person_key(tk, v["sub"]) == v["pk"], v["name"]


def test_contract_commit() -> None:
    assert CONTRACT_COMMIT == "9e43de3df374041c07d56f86b6138f14f4e7c64e"
