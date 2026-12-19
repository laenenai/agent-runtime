"""Owned claim structs and builders for the app-signed objects."""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Protocol

from agent_runtime_sdk.core import digest, jws
from agent_runtime_sdk.core.digest import DigestMessage, InputEntry, Label, OutputGrant
from agent_runtime_sdk.core.jcs import JcsError

if TYPE_CHECKING:
    from agent_runtime_sdk.core.secret import SigningKey

TYP_THREAD_SETTINGS = "app-thread-settings+jwt"
TYP_MESSAGE = "app-message+jwt"
TYP_APPROVAL = "app-approval+jwt"
TYP_CONTROL = "app-control+jwt"
TYP_WATCH = "app-watch+jwt"

MAX_TOKEN_BYTES = 2048
MAX_SETTINGS_BYTES = 8192
MESSAGE_MAX_LIFETIME_SECONDS = 900
COMMAND_MAX_LIFETIME_SECONDS = 300
WATCH_MAX_LIFETIME_SECONDS = 60

_CONTRACT_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


class ObjectError(ValueError):
    """An object builder or signing refusal; the rule names the failure."""

    def __init__(self, rule: str) -> None:
        self.rule = rule
        super().__init__(rule)


class _Payload(Protocol):
    def to_dict(self) -> dict[str, object]: ...


@dataclass
class Limits:
    model_calls: int
    seconds: int
    max_approvals_per_run: int
    max_run_seconds: int

    def to_dict(self) -> dict[str, object]:
        return {
            "model_calls": self.model_calls,
            "seconds": self.seconds,
            "max_approvals_per_run": self.max_approvals_per_run,
            "max_run_seconds": self.max_run_seconds,
        }


@dataclass
class ModelPolicy:
    allowed_classes: list[str]
    allowed_models: list[str]

    def to_dict(self) -> dict[str, object]:
        return {
            "allowed_classes": list(self.allowed_classes),
            "allowed_models": list(self.allowed_models),
        }


def serialize_payload(payload: _Payload) -> bytes:
    """Serialize a claim object to UTF-8 JSON for signing."""
    try:
        return json.dumps(
            payload.to_dict(),
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ObjectError("serialize") from exc


def _check_lifetime(iat: int, exp: int, max_life: int) -> None:
    if exp <= iat or exp - iat > max_life:
        raise ObjectError("lifetime")


def _sign_object(
    key: SigningKey, typ: str, payload: bytes, max_bytes: int
) -> str:
    raw = jws.sign_es256(key, typ, payload)
    if len(raw.encode("utf-8")) > max_bytes:
        raise ObjectError("too_large")
    return raw


@dataclass
class ThreadSettings:
    iss: str
    aud: str
    iat: int
    thread: str
    tenant: str
    owner: str
    settings_version: int
    ceiling: Label
    limits: Limits
    approval_wait_seconds: int
    approval_hold_seconds: int
    model_policy: ModelPolicy
    space: str | None = None
    ctx: dict[str, str] | None = None

    @classmethod
    def new(
        cls,
        iss: str,
        aud: str,
        iat: int,
        thread: str,
        tenant: str,
        owner: str,
        settings_version: int,
        ceiling: Label,
        limits: Limits,
        approval_wait_seconds: int,
        approval_hold_seconds: int,
        model_policy: ModelPolicy,
    ) -> ThreadSettings:
        return cls(
            iss=iss,
            aud=aud,
            iat=iat,
            thread=thread,
            tenant=tenant,
            owner=owner,
            settings_version=settings_version,
            ceiling=ceiling,
            limits=limits,
            approval_wait_seconds=approval_wait_seconds,
            approval_hold_seconds=approval_hold_seconds,
            model_policy=model_policy,
        )

    def with_space(self, space: str) -> ThreadSettings:
        return replace(self, space=space)

    def with_ctx(self, ctx: Mapping[str, str]) -> ThreadSettings:
        return replace(self, ctx=dict(ctx))

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "iss": self.iss,
            "aud": self.aud,
            "iat": self.iat,
            "thread": self.thread,
            "tenant": self.tenant,
            "owner": self.owner,
            "settings_version": self.settings_version,
            "ceiling": {
                "level": self.ceiling.level,
                "compartments": list(self.ceiling.compartments),
            },
            "limits": self.limits.to_dict(),
            "approval_wait_seconds": self.approval_wait_seconds,
            "approval_hold_seconds": self.approval_hold_seconds,
            "model_policy": self.model_policy.to_dict(),
        }
        if self.space:
            out["space"] = self.space
        if self.ctx:
            out["ctx"] = dict(self.ctx)
        return out

    def sign(self, key: SigningKey) -> str:
        return _sign_object(key, TYP_THREAD_SETTINGS, serialize_payload(self), MAX_SETTINGS_BYTES)


@dataclass
class MessageToken:
    iss: str
    aud: str
    sub: str
    tenant: str
    thread: str
    settings_version: int
    messages: str
    jti: str
    iat: int
    exp: int
    inputs: str | None = None
    outputs: str | None = None
    agent: str | None = None
    grant: str | None = None
    ctx: dict[str, str] | None = None

    @classmethod
    def new(
        cls,
        iss: str,
        aud: str,
        sub: str,
        tenant: str,
        thread: str,
        settings_version: int,
        jti: str,
        iat: int,
        messages: list[DigestMessage],
    ) -> MessageToken:
        if jti == "":
            jti = secrets.token_hex(16)
        if _CONTRACT_ID_RE.fullmatch(jti) is None:
            raise ObjectError("jti")
        try:
            messages_digest = digest.messages_digest(messages)
        except (digest.DigestError, JcsError) as exc:
            raise ObjectError("messages digest") from exc
        return cls(
            iss=iss,
            aud=aud,
            sub=sub,
            tenant=tenant,
            thread=thread,
            settings_version=settings_version,
            messages=messages_digest,
            jti=jti,
            iat=iat,
            exp=iat + MESSAGE_MAX_LIFETIME_SECONDS,
        )

    def with_inputs(self, entries: list[InputEntry]) -> MessageToken:
        if not entries:
            return replace(self, inputs=None)
        try:
            value = digest.inputs_digest(entries)
        except (digest.DigestError, JcsError) as exc:
            raise ObjectError("inputs digest") from exc
        return replace(self, inputs=value)

    def with_outputs(self, grant: OutputGrant) -> MessageToken:
        try:
            value = digest.outputs_digest(grant)
        except (digest.DigestError, JcsError) as exc:
            raise ObjectError("outputs digest") from exc
        return replace(self, outputs=value)

    def with_agent(self, agent: str, grant: str | None = None) -> MessageToken:
        return replace(self, agent=agent, grant=grant)

    def with_ctx(self, ctx: Mapping[str, str]) -> MessageToken:
        return replace(self, ctx=dict(ctx))

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "iss": self.iss,
            "aud": self.aud,
            "sub": self.sub,
            "tenant": self.tenant,
            "thread": self.thread,
            "settings_version": self.settings_version,
            "messages": self.messages,
            "jti": self.jti,
            "iat": self.iat,
            "exp": self.exp,
        }
        if self.inputs:
            out["inputs"] = self.inputs
        if self.outputs:
            out["outputs"] = self.outputs
        if self.agent:
            out["agent"] = self.agent
        if self.grant:
            out["grant"] = self.grant
        if self.ctx:
            out["ctx"] = dict(self.ctx)
        return out

    def sign(self, key: SigningKey) -> str:
        _check_lifetime(self.iat, self.exp, MESSAGE_MAX_LIFETIME_SECONDS)
        return _sign_object(key, TYP_MESSAGE, serialize_payload(self), MAX_TOKEN_BYTES)


@dataclass
class ApprovalCommand:
    iss: str
    aud: str
    tenant: str
    thread: str
    mjti: str
    run: str
    approval: str
    action_hash: str
    approver: str
    decision: str
    confirmation: str
    jti: str
    iat: int
    exp: int

    @classmethod
    def new(
        cls,
        iss: str,
        aud: str,
        tenant: str,
        thread: str,
        mjti: str,
        run: str,
        approval: str,
        action_hash: str,
        approver: str,
        decision: str,
        jti: str,
        iat: int,
    ) -> ApprovalCommand:
        return cls(
            iss=iss,
            aud=aud,
            tenant=tenant,
            thread=thread,
            mjti=mjti,
            run=run,
            approval=approval,
            action_hash=action_hash,
            approver=approver,
            decision=decision,
            confirmation="",
            jti=jti,
            iat=iat,
            exp=iat + COMMAND_MAX_LIFETIME_SECONDS,
        )

    def with_confirmation(self, confirmation: str) -> ApprovalCommand:
        return replace(self, confirmation=confirmation)

    def to_dict(self) -> dict[str, object]:
        return {
            "iss": self.iss,
            "aud": self.aud,
            "tenant": self.tenant,
            "thread": self.thread,
            "mjti": self.mjti,
            "run": self.run,
            "approval": self.approval,
            "action_hash": self.action_hash,
            "approver": self.approver,
            "decision": self.decision,
            "confirmation": self.confirmation,
            "jti": self.jti,
            "iat": self.iat,
            "exp": self.exp,
        }

    def sign(self, key: SigningKey) -> str:
        _check_lifetime(self.iat, self.exp, COMMAND_MAX_LIFETIME_SECONDS)
        return _sign_object(key, TYP_APPROVAL, serialize_payload(self), MAX_TOKEN_BYTES)


@dataclass
class ControlTarget:
    kind: str
    id: str = ""
    name: str = ""
    hash: str = ""
    space: str = ""
    mjti: str = ""
    person: str = ""
    connection_id: str = ""

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {"kind": self.kind}
        for name in ("id", "name", "hash", "space", "mjti", "person", "connection_id"):
            value = getattr(self, name)
            if value:
                out[name] = value
        return out


@dataclass
class ControlCommand:
    iss: str
    aud: str
    tenant: str
    action: str
    target: ControlTarget
    reason: str
    seq: int
    decided: int
    jti: str
    iat: int
    exp: int
    duration_seconds: int | None = None

    @classmethod
    def new(
        cls,
        iss: str,
        aud: str,
        tenant: str,
        action: str,
        target: ControlTarget,
        reason: str,
        seq: int,
        decided: int,
        jti: str,
        iat: int,
    ) -> ControlCommand:
        return cls(
            iss=iss,
            aud=aud,
            tenant=tenant,
            action=action,
            target=target,
            reason=reason,
            seq=seq,
            decided=decided,
            jti=jti,
            iat=iat,
            exp=iat + COMMAND_MAX_LIFETIME_SECONDS,
        )

    def with_duration_seconds(self, seconds: int) -> ControlCommand:
        return replace(self, duration_seconds=seconds)

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "iss": self.iss,
            "aud": self.aud,
            "tenant": self.tenant,
            "action": self.action,
            "target": self.target.to_dict(),
            "seq": self.seq,
            "decided": self.decided,
            "jti": self.jti,
            "iat": self.iat,
            "exp": self.exp,
        }
        if self.reason:
            out["reason"] = self.reason
        if self.duration_seconds is not None:
            out["duration_seconds"] = self.duration_seconds
        return out

    def sign(self, key: SigningKey) -> str:
        _check_lifetime(self.iat, self.exp, COMMAND_MAX_LIFETIME_SECONDS)
        return _sign_object(key, TYP_CONTROL, serialize_payload(self), MAX_TOKEN_BYTES)


@dataclass
class WatchToken:
    iss: str
    aud: str
    tenant: str
    run: str
    jti: str
    iat: int
    exp: int

    @classmethod
    def new(
        cls,
        iss: str,
        aud: str,
        tenant: str,
        run: str,
        jti: str,
        iat: int,
    ) -> WatchToken:
        return cls(
            iss=iss,
            aud=aud,
            tenant=tenant,
            run=run,
            jti=jti,
            iat=iat,
            exp=iat + WATCH_MAX_LIFETIME_SECONDS,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "iss": self.iss,
            "aud": self.aud,
            "tenant": self.tenant,
            "run": self.run,
            "jti": self.jti,
            "iat": self.iat,
            "exp": self.exp,
        }

    def sign(self, key: SigningKey) -> str:
        _check_lifetime(self.iat, self.exp, WATCH_MAX_LIFETIME_SECONDS)
        return _sign_object(key, TYP_WATCH, serialize_payload(self), MAX_TOKEN_BYTES)
