"""Contract JCS vectors and profile refusals (README §9.1)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from agent_runtime_sdk.core import digest, jcs

VECTORS = Path(__file__).parent / "vectors" / "jcs-vectors.json"


def digest_hex(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def load_vectors() -> dict[str, object]:
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def test_jcs_vectors() -> None:
    doc = load_vectors()
    canonical_vectors = doc["canonical"]
    action_vectors = doc["action_hash"]
    assert isinstance(canonical_vectors, list)
    assert isinstance(action_vectors, list)
    assert len(canonical_vectors) + len(action_vectors) == 35

    for vector in canonical_vectors:
        name = vector["name"]
        expect = vector["expect"]
        if "refused" in expect:
            with pytest.raises(jcs.JcsError) as caught:
                jcs.canonicalize(vector["input"].encode("utf-8"))
            assert caught.value.code == expect["refused"], name
            assert str(caught.value) == expect["refused"], name
        else:
            got = jcs.canonicalize(vector["input"].encode("utf-8"))
            assert got.decode("utf-8") == expect["canonical"], name
            assert digest_hex(got) == expect["sha256"], name

    for vector in action_vectors:
        name = vector["name"]
        expect = vector["expect"]
        if "refused" in expect:
            with pytest.raises(jcs.JcsError) as caught:
                digest.action_hash(vector["tool"], vector["arguments"])
            assert caught.value.code == expect["refused"], name
        else:
            got = digest.action_hash(vector["tool"], vector["arguments"])
            assert got == expect["action_hash"], name
            manifest = {
                "v": 1,
                "tool": vector["tool"],
                "arguments": json.loads(vector["arguments"]),
            }
            # canonicalize_value: the wrapper adds a level the profile's depth
            # limit does not count.
            canonical = jcs.canonicalize_value(manifest)
            assert canonical.decode("utf-8") == expect["canonical"], name
            assert digest_hex(canonical) == expect["action_hash"], name

    # 2^53 itself is accepted; 2^53 + 2 is refused (`unsafe_number`).
    assert jcs.canonicalize(b"9007199254740992") == b"9007199254740992"
    with pytest.raises(jcs.JcsError) as caught:
        jcs.canonicalize(b"9007199254740994")
    assert caught.value.code == "unsafe_number"


def test_jcs_unsafe_number_boundary() -> None:
    assert jcs.canonicalize(b"9007199254740992") == b"9007199254740992"
    assert jcs.canonicalize(b"9007199254740992.0") == b"9007199254740992"
    for text in [
        "9007199254740994",
        "9007199254740993",
        "9007199254740992.5",
        "-9007199254740993",
        "1e21",
        "1e400",
    ]:
        with pytest.raises(jcs.JcsError) as caught:
            jcs.canonicalize(text.encode("ascii"))
        assert caught.value.code == "unsafe_number", text


def test_jcs_value_and_refusal_matrix() -> None:
    value = {"b": [1, 2.5, True, None], "a": "x"}
    assert jcs.canonicalize_value(value) == b'{"a":"x","b":[1,2.5,true,null]}'
    cases = [
        ("", "invalid_json"),
        ("NaN", "invalid_json"),
        ("1 2", "invalid_json"),
        ("01", "invalid_json"),
        ('"\\x"', "invalid_json"),
        (b'"\xff"', "invalid_json"),
        ('{"a":{"x":1,"x":2}}', "duplicate_key"),
        ('"\\ud800"', "lone_surrogate"),
        ('"\\udc00"', "lone_surrogate"),
    ]
    for raw, code in cases:
        data = raw if isinstance(raw, bytes) else raw.encode("utf-8")
        with pytest.raises(jcs.JcsError) as caught:
            jcs.canonicalize(data)
        assert caught.value.code == code, raw
    with pytest.raises(jcs.JcsError) as caught:
        jcs.canonicalize_value({"n": 9007199254740994})
    assert caught.value.code == "unsafe_number"
    with pytest.raises(jcs.JcsError) as caught:
        jcs.canonicalize_value({"s": "\ud800"})
    assert caught.value.code == "lone_surrogate"
    with pytest.raises(jcs.JcsError) as caught:
        jcs.canonicalize_value(float("nan"))
    assert caught.value.code == "invalid_json"


def test_action_hash_arguments_must_be_object() -> None:
    with pytest.raises(jcs.JcsError) as caught:
        digest.action_hash("tool", "[]")
    assert caught.value.code == "invalid_json"
