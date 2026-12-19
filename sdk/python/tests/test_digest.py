"""Messages, outputs and inputs digest vectors (README §2.4, §11.1)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from agent_runtime_sdk.core import digest, jcs
from agent_runtime_sdk.core.digest import (
    DigestMessage,
    FormField,
    InputEntry,
    Label,
    OutputGrant,
    ToolCall,
)

VECTORS = Path(__file__).parent / "vectors" / "messages-vectors.json"


def digest_hex(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def messages_from_json(items: list[dict[str, object]]) -> list[DigestMessage]:
    messages = []
    for item in items:
        calls = [
            ToolCall(
                id=str(c["id"]),
                name=str(c["name"]),
                arguments_json=str(c["arguments_json"]),
            )
            for c in item.get("tool_calls", [])  # type: ignore[union-attr]
        ]
        messages.append(
            DigestMessage(
                id=str(item["id"]),
                role=str(item["role"]),
                content=str(item["content"]),
                tool_calls=calls,
                tool_call_id=str(item.get("tool_call_id", "")),
                label=str(item.get("label", "")),
            )
        )
    return messages


def test_messages_vectors() -> None:
    doc = json.loads(VECTORS.read_text(encoding="utf-8"))
    vectors = doc["vectors"]
    assert len(vectors) == 6
    for vector in vectors:
        messages = messages_from_json(vector["messages"])
        got = digest.messages_digest(messages)
        assert got == vector["digest"], vector["name"]
        manifest = {
            "v": 1,
            "messages": [
                {
                    "id": m.id,
                    "role": m.role,
                    "content": m.content,
                    "tool_calls": [
                        {
                            "id": c.id,
                            "name": c.name,
                            "arguments_json": c.arguments_json,
                        }
                        for c in m.tool_calls
                    ],
                    "tool_call_id": m.tool_call_id,
                    "label": m.label,
                }
                for m in messages
            ],
        }
        canonical = jcs.canonicalize(
            json.dumps(manifest, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        )
        assert canonical.decode("utf-8") == vector["canonical"], vector["name"]
        assert digest_hex(canonical) == vector["digest"], vector["name"]

    grants = doc["output_grant_vectors"]
    assert grants
    for vector in grants:
        g = vector["grant"]
        grant = OutputGrant(
            url=g["url"],
            fields=[FormField(name=f["name"], value=f["value"]) for f in g["fields"]],
            max_bytes=g["max_bytes"],
            expires_unix=g["expires_unix"],
            recipient=g["recipient"],
        )
        got = digest.outputs_digest(grant)
        assert got == vector["digest"], vector["name"]
        manifest = {
            "v": 1,
            "url": grant.url,
            "fields": [{"name": f.name, "value": f.value} for f in grant.fields],
            "max_bytes": grant.max_bytes,
            "expires_unix": grant.expires_unix,
            "recipient": grant.recipient,
        }
        canonical = jcs.canonicalize(
            json.dumps(manifest, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        )
        assert canonical.decode("utf-8") == vector["canonical"], vector["name"]
        assert digest_hex(canonical) == vector["digest"], vector["name"]

    # Output-grant fields stay in request order rather than being sorted.
    ordered = OutputGrant(
        url="https://s3.example/app",
        fields=[FormField(name="z", value="1"), FormField(name="a", value="2")],
        max_bytes=10,
        expires_unix=1797508800,
        recipient="",
    )
    ordered_canonical = (
        '{"expires_unix":1797508800,"fields":[{"name":"z","value":"1"},'
        '{"name":"a","value":"2"}],"max_bytes":10,"recipient":"",'
        '"url":"https://s3.example/app","v":1}'
    )
    assert digest.outputs_digest(ordered) == digest_hex(ordered_canonical.encode("utf-8"))


def test_output_grant_fields_keep_request_order() -> None:
    grant = OutputGrant(
        url="https://s3.example/app",
        fields=[FormField(name="z", value="1"), FormField(name="a", value="2")],
        max_bytes=10,
        expires_unix=1797508800,
        recipient="",
    )
    canonical = (
        '{"expires_unix":1797508800,"fields":[{"name":"z","value":"1"},'
        '{"name":"a","value":"2"}],"max_bytes":10,"recipient":"",'
        '"url":"https://s3.example/app","v":1}'
    )
    assert digest.outputs_digest(grant) == digest_hex(canonical.encode("utf-8"))


def test_inputs_vector() -> None:
    entries = [
        InputEntry(
            set="input",
            name="brief.pdf",
            sha256="29a8825bd242f14386ee528d76e0e8f1e38f3c8c4047d7b2d6df7493368a17d0",
            label=Label(level="internal", compartments=[]),
        ),
        InputEntry(
            set="input",
            name="salaries.xlsx",
            sha256="e54207260c3c9f22df95e55553a1cd8174d778d3570866fa92aff4a20edf2181",
            label=Label(level="confidential", compartments=["hr"]),
        ),
    ]
    want = "sha256:dcf5ceff46d42a0b57f5f7c6631f5c0024b65f93ba772e68342381b95d9e71a5"
    assert digest.inputs_digest(entries) == want
    assert digest.inputs_digest(list(reversed(entries))) == want

    unsorted = [entries[0], InputEntry(
        set="input",
        name="salaries.xlsx",
        sha256=entries[1].sha256,
        label=Label(level="confidential", compartments=["b", "a"]),
    )]
    with pytest.raises(digest.DigestError):
        digest.inputs_digest(unsorted)
    duplicate = entries + [entries[0]]
    with pytest.raises(digest.DigestError):
        digest.inputs_digest(duplicate)


def test_inputs_validation_refusals() -> None:
    good = InputEntry(
        set="input",
        name="a.txt",
        sha256="a" * 64,
        label=Label(level="public", compartments=[]),
    )
    bad_entries = [
        InputEntry(set="other", name="a.txt", sha256="a" * 64, label=good.label),
        InputEntry(set="dev", name="", sha256="a" * 64, label=good.label),
        InputEntry(set="dev", name="a.txt", sha256="A" * 64, label=good.label),
        InputEntry(set="dev", name="a.txt", sha256="a" * 63, label=good.label),
        InputEntry(set="dev", name="a.txt", sha256="a" * 64, label=Label(level="secret", compartments=[])),
        InputEntry(set="dev", name="a.txt", sha256="a" * 64, label=Label(level="public", compartments=["HR"])),
        InputEntry(set="dev", name="a.txt", sha256="a" * 64, label=Label(level="public", compartments=["hr", "hr"])),
    ]
    for entry in bad_entries:
        with pytest.raises(digest.DigestError):
            digest.inputs_digest([entry])
