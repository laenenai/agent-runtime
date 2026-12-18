"""Canonical digests and action hash v1 (README §2.4, §9.1, §11.1)."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import NoReturn

from agent_runtime_sdk.core import jcs
from agent_runtime_sdk.core.jcs import JcsError


class DigestError(ValueError):
    """A digest input failed validation; the rule names the failure."""

    def __init__(self, rule: str) -> None:
        self.rule = rule
        super().__init__(rule)


@dataclass
class ToolCall:
    id: str
    name: str
    arguments_json: str


@dataclass
class DigestMessage:
    id: str
    role: str
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_call_id: str = ""
    label: str = ""


@dataclass
class FormField:
    name: str
    value: str


@dataclass
class OutputGrant:
    url: str
    fields: list[FormField]
    max_bytes: int
    expires_unix: int
    recipient: str


@dataclass
class Label:
    level: str
    compartments: list[str] = field(default_factory=list)


@dataclass
class InputEntry:
    set: str
    name: str
    sha256: str
    label: Label


_LEVELS = {"public", "internal", "confidential", "restricted"}
_COMPARTMENT_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
_MAX_COMPARTMENTS = 32
_MAX_COMPARTMENT_LEN = 64


def _fail(rule: str) -> NoReturn:
    raise DigestError(rule)


def _check_text(value: str, rule: str = "utf-8") -> None:
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
        _fail(rule)


def _is_lower_hex(value: str, length: int) -> bool:
    return len(value) == length and all(ch in "0123456789abcdef" for ch in value)


def _sha256(canonical: bytes) -> str:
    return jcs.sha256_prefix(canonical)


def action_hash(tool: str, arguments_json: str | bytes) -> str:
    """Return action hash v1 over one tool name and arguments JSON object."""
    _check_text(tool, "invalid_json")
    canonical_args = jcs.canonicalize(arguments_json)
    if not canonical_args.startswith(b"{"):
        raise JcsError("invalid_json")
    arguments = json.loads(canonical_args.decode("utf-8"))
    manifest = {"v": 1, "tool": tool, "arguments": arguments}
    return _sha256(jcs.canonicalize_value(manifest))


def messages_digest(messages: Sequence[DigestMessage]) -> str:
    """Return the messages digest over canonical messages in request order."""
    manifest_messages = []
    for message in messages:
        for text in (
            message.id,
            message.role,
            message.content,
            message.tool_call_id,
            message.label,
        ):
            _check_text(text)
        calls = []
        for call in message.tool_calls:
            _check_text(call.id)
            _check_text(call.name)
            _check_text(call.arguments_json)
            calls.append(
                {
                    "id": call.id,
                    "name": call.name,
                    "arguments_json": call.arguments_json,
                }
            )
        manifest_messages.append(
            {
                "id": message.id,
                "role": message.role,
                "content": message.content,
                "tool_calls": calls,
                "tool_call_id": message.tool_call_id,
                "label": message.label,
            }
        )
    return _sha256(jcs.canonicalize_value({"v": 1, "messages": manifest_messages}))


def outputs_digest(grant: OutputGrant) -> str:
    """Return the outputs digest of one output grant."""
    _check_text(grant.url)
    _check_text(grant.recipient)
    fields = []
    for item in grant.fields:
        _check_text(item.name)
        _check_text(item.value)
        fields.append({"name": item.name, "value": item.value})
    manifest = {
        "v": 1,
        "url": grant.url,
        "fields": fields,
        "max_bytes": grant.max_bytes,
        "expires_unix": grant.expires_unix,
        "recipient": grant.recipient,
    }
    return _sha256(jcs.canonicalize_value(manifest))


def _validate_label(label: Label) -> None:
    if label.level not in _LEVELS:
        _fail("label level")
    if len(label.compartments) > _MAX_COMPARTMENTS:
        _fail("compartments")
    previous: str | None = None
    for compartment in label.compartments:
        if (
            len(compartment) > _MAX_COMPARTMENT_LEN
            or _COMPARTMENT_RE.fullmatch(compartment) is None
        ):
            _fail("compartments")
        if previous is not None and compartment <= previous:
            _fail("compartments")
        previous = compartment


def _validate_input(entry: InputEntry) -> None:
    if entry.set not in ("input", "dev"):
        _fail("input set")
    if entry.name == "":
        _fail("input name")
    _check_text(entry.name, "input name")
    if not _is_lower_hex(entry.sha256, 64):
        _fail("sha256")
    _validate_label(entry.label)


def inputs_digest(entries: Sequence[InputEntry]) -> str:
    """Return the input manifest digest (README §11.1)."""
    sorted_entries = list(entries)
    for entry in sorted_entries:
        _validate_input(entry)
    sorted_entries.sort(key=lambda e: (e.set.encode("utf-8"), e.name.encode("utf-8")))
    for index in range(1, len(sorted_entries)):
        if (
            sorted_entries[index].set == sorted_entries[index - 1].set
            and sorted_entries[index].name == sorted_entries[index - 1].name
        ):
            _fail("duplicate input")
    inputs = []
    for entry in sorted_entries:
        inputs.append(
            {
                "set": entry.set,
                "name": entry.name,
                "sha256": entry.sha256,
                "label": {
                    "level": entry.label.level,
                    "compartments": list(entry.label.compartments),
                },
            }
        )
    return _sha256(jcs.canonicalize_value({"v": 1, "inputs": inputs}))
