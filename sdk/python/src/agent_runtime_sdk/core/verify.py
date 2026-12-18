"""Verification of runtime EdDSA tokens (README §2.5, §12f)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, NoReturn, cast

from agent_runtime_sdk.core import digest, jcs, jws, keys
from agent_runtime_sdk.core.digest import Label
from agent_runtime_sdk.core.jcs import JcsError

TYP_RUNTIME_CALL = "runtime-call+jwt"
TYP_RUNTIME_TOOL = "runtime-tool+jwt"
TYP_RUNTIME_TOOL_LIST = "runtime-tool-list+jwt"
METHOD_TOOLS_LIST = "tools/list"
LEEWAY_SECONDS = 60
CALL_MAX_LIFETIME_SECONDS = 60
MAX_TOKEN_BYTES = 2048
CONTRACT_COMMIT = "04ffc0cd337f909d2259ddaddc5525c1dd38c610"

_CONTRACT_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_APP_KEY_RE = re.compile(r"^ap_[0-9a-f]{32}$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_AGENT_ID_RE = re.compile(r"^[a-z]{2,4}_[0-9A-HJKMNP-TV-Z]{26}$")
_SIGNAL_ID_RE = re.compile(r"^sg_[0-9a-f]{32}$")
SCOPE_RUN_SIGNAL = "run.signal"
MAX_SIGNAL_SEQ = 2**53 - 1
_TOOL_LEAF_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_PROVIDER_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_LEVELS = {"public", "internal", "confidential", "restricted"}
_COMPARTMENT_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")

_SCOPE_ACT_KINDS: dict[str, frozenset[str]] = {
    "skills.fetch": frozenset({"runtime"}),
    "skills.status": frozenset({"runtime"}),
    "skills.search": frozenset({"runtime"}),
    "threads.settings": frozenset({"runtime"}),
    "run.context": frozenset({"runtime"}),
    "run.land": frozenset({"runtime"}),
    "run.transcript_grant": frozenset({"runtime"}),
    "run.signal": frozenset({"runtime"}),
    "memory.search": frozenset({"skill", "tool"}),
    "memory.write": frozenset({"skill", "tool"}),
    "memory.forget": frozenset({"skill", "tool"}),
    "data.document_search": frozenset({"skill", "tool"}),
    "data.document_read": frozenset({"skill", "tool"}),
    "data.space_search": frozenset({"skill", "tool"}),
    "files.read": frozenset({"skill", "tool"}),
    "files.write": frozenset({"skill", "tool"}),
}


class VerifyError(ValueError):
    """A token verification refusal; the rule names the failed check."""

    def __init__(self, rule: str) -> None:
        self.rule = rule
        super().__init__(rule)


@dataclass(frozen=True)
class Actor:
    kind: str
    name: str
    hash: str = ""


@dataclass(frozen=True)
class CallExpect:
    iss: str
    aud: str
    scope: str
    app: str
    act_kind: str | None = None

    @classmethod
    def for_issuer(
        cls,
        *,
        app_iss: str,
        deployment: str,
        aud: str,
        scope: str,
        act_kind: str | None = None,
    ) -> CallExpect:
        """Build an expectation with ``app`` computed from the app's issuer."""
        return cls(
            iss=deployment,
            aud=aud,
            scope=scope,
            app=keys.app_key(app_iss),
            act_kind=act_kind,
        )


@dataclass(frozen=True)
class CallTokenClaims:
    iss: str
    app: str
    aud: str
    sub: str
    tenant: str
    space: str
    thread: str
    mjti: str
    act: Actor
    scope: str
    jti: str
    iat: int
    exp: int
    agent: str | None = None
    grant: str | None = None
    # sig and sseq bind a run.signal token to one ReportRunSignal request (its
    # signal_id and seq, README §2.5, §17); None on every other scope.
    sig: str | None = None
    sseq: int | None = None


@dataclass(frozen=True)
class ToolCallExpect:
    iss: str
    aud: str
    app: str
    scope: str
    arguments_json: bytes | str


@dataclass(frozen=True)
class ToolCallClaims:
    iss: str
    aud: str
    app: str
    sub: str
    tenant: str
    space: str
    thread: str
    mjti: str
    act: Actor
    scope: str
    args: str
    label: Label
    jti: str
    iat: int
    exp: int
    approval: str | None = None
    agent: str | None = None
    grant: str | None = None


@dataclass(frozen=True)
class ToolListExpect:
    iss: str
    aud: str
    app: str
    tenant: str


@dataclass(frozen=True)
class ToolListClaims:
    iss: str
    aud: str
    app: str
    tenant: str
    act: Actor
    scope: str
    jti: str
    iat: int
    exp: int


def _fail(rule: str = "claims") -> NoReturn:
    raise VerifyError(rule)


def _decode_claims(
    raw: str,
    keys: jws.JwkSet | dict[str, Any],
    expected_typ: str,
) -> dict[str, Any]:
    if len(raw.encode("utf-8")) > MAX_TOKEN_BYTES:
        _fail("format")
    try:
        verified = jws.verify_compact(raw, keys, jws.ALG_EDDSA, expected_typ)
    except jws.JwsError as exc:
        raise VerifyError(exc.rule) from exc
    try:
        jcs.canonicalize(verified.payload)
    except JcsError as exc:
        raise VerifyError("claims") from exc
    try:
        decoded = json.loads(verified.payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VerifyError("claims") from exc
    if not isinstance(decoded, dict):
        _fail("claims")
    return cast(dict[str, Any], decoded)


def _expect_members(
    obj: dict[str, Any], allowed: set[str], required: set[str]
) -> None:
    keys = set(obj)
    if not keys <= allowed or not required <= keys:
        _fail("claims")


def _str_field(obj: dict[str, Any], name: str) -> str:
    value = obj.get(name)
    if not isinstance(value, str):
        _fail("claims")
    return value


def _opt_str_field(obj: dict[str, Any], name: str) -> str | None:
    if name not in obj or obj[name] is None:
        return None
    value = obj[name]
    if not isinstance(value, str):
        _fail("claims")
    return value


def _int_field(obj: dict[str, Any], name: str) -> int:
    value = obj.get(name)
    if isinstance(value, bool) or not isinstance(value, int):
        _fail("claims")
    return value


def _actor_field(obj: dict[str, Any], name: str) -> Actor:
    value = obj.get(name)
    if not isinstance(value, dict):
        _fail("claims")
    actor = cast(dict[str, Any], value)
    _expect_members(actor, {"kind", "name", "hash"}, {"kind", "name"})
    kind = _str_field(actor, "kind")
    actor_name = _str_field(actor, "name")
    hash_value = ""
    if "hash" in actor:
        hash_value = _str_field(actor, "hash")
    return Actor(kind=kind, name=actor_name, hash=hash_value)


def _label_field(obj: dict[str, Any], name: str) -> Label:
    value = obj.get(name)
    if not isinstance(value, dict):
        _fail("claims")
    label = cast(dict[str, Any], value)
    _expect_members(label, {"level", "compartments"}, {"level", "compartments"})
    level = _str_field(label, "level")
    compartments_raw = label.get("compartments")
    if not isinstance(compartments_raw, list):
        _fail("claims")
    compartments: list[str] = []
    for item in compartments_raw:
        if not isinstance(item, str):
            _fail("claims")
        compartments.append(item)
    return Label(level=level, compartments=compartments)


def _valid_contract_id(value: str) -> bool:
    return _CONTRACT_ID_RE.fullmatch(value) is not None


def _valid_app_key(value: str) -> bool:
    return _APP_KEY_RE.fullmatch(value) is not None


def _valid_sha256(value: str) -> bool:
    return _SHA256_RE.fullmatch(value) is not None


def _valid_agent_id(value: str) -> bool:
    return _AGENT_ID_RE.fullmatch(value) is not None


def _valid_tool_leaf(value: str) -> bool:
    return _TOOL_LEAF_RE.fullmatch(value) is not None


def _valid_provider(value: str) -> bool:
    return (
        value not in {"app", "builtin", "mcp", "local"}
        and _PROVIDER_RE.fullmatch(value) is not None
    )


def _is_crockford_ulid(value: str) -> bool:
    return len(value) == 26 and all(ch in _CROCKFORD for ch in value)


def _strip_ulid_segment(value: str, prefix: str) -> str | None:
    if not value.startswith(prefix):
        return None
    rest = value[len(prefix) :]
    if len(rest) < 27:
        return None
    ulid, tail = rest[:26], rest[26:]
    if not _is_crockford_ulid(ulid) or not tail.startswith("/"):
        return None
    return tail[1:]


def _valid_skill_name(value: str) -> bool:
    if len(value) > 128:
        return False
    tail: str | None
    if value.startswith("platform/"):
        tail = value[len("platform/") :]
    elif value.startswith("org/"):
        tail = value[len("org/") :]
    else:
        tail = _strip_ulid_segment(value, "space/spc_")
        if tail is None:
            tail = _strip_ulid_segment(value, "personal/idn_")
        if tail is None:
            return False
    return _valid_tool_leaf(tail)


def _valid_tool_name(value: str) -> bool:
    if len(value) > 128:
        return False
    tail: str | None
    if value.startswith("builtin/"):
        tail = value[len("builtin/") :]
    elif value.startswith("app/"):
        tail = value[len("app/") :]
    else:
        tail = _strip_ulid_segment(value, "mcp/con_")
        if tail is None:
            if "/" not in value:
                return False
            provider, candidate = value.split("/", 1)
            if not _valid_provider(provider):
                return False
            tail = candidate
    return _valid_tool_leaf(tail)


def _valid_label(label: Label) -> bool:
    if label.level not in _LEVELS:
        return False
    if len(label.compartments) > 32:
        return False
    previous: str | None = None
    for compartment in label.compartments:
        if (
            len(compartment) > 64
            or _COMPARTMENT_RE.fullmatch(compartment) is None
        ):
            return False
        if previous is not None and compartment <= previous:
            return False
        previous = compartment
    return True


def _validate_act(scope: str, act: Actor) -> None:
    allowed = _SCOPE_ACT_KINDS.get(scope)
    if allowed is None or act.kind not in allowed:
        _fail("act")
    if act.kind == "runtime":
        if act.name != "agent-runtime" or act.hash != "":
            _fail("act")
    elif act.kind == "skill":
        if not _valid_skill_name(act.name) or not _valid_sha256(act.hash):
            _fail("act")
    elif act.kind == "tool":
        if not _valid_tool_name(act.name) or act.hash != "":
            _fail("act")
    else:
        _fail("act")


def _normalize_agent_grant(
    agent_raw: str | None, grant_raw: str | None
) -> tuple[str | None, str | None]:
    agent = agent_raw if agent_raw else None
    grant = grant_raw if grant_raw else None
    if agent is not None and not _valid_agent_id(agent):
        _fail("claims")
    if grant is not None and (agent is None or not _valid_agent_id(grant)):
        _fail("claims")
    return agent, grant


def _check_time(iat: int, exp: int, now: int) -> None:
    if iat <= 0:
        _fail("iat")
    if iat > now + LEEWAY_SECONDS:
        _fail("iat")
    if exp <= 0:
        _fail("exp")
    if exp <= iat or exp - iat > CALL_MAX_LIFETIME_SECONDS:
        _fail("exp")
    if exp > now + CALL_MAX_LIFETIME_SECONDS + LEEWAY_SECONDS:
        _fail("exp")
    if now > exp + LEEWAY_SECONDS:
        _fail("exp")


_CALL_ALLOWED = {
    "iss",
    "app",
    "aud",
    "sub",
    "tenant",
    "space",
    "thread",
    "mjti",
    "act",
    "scope",
    "jti",
    "iat",
    "exp",
    "agent",
    "grant",
    "sig",
    "sseq",
}
_CALL_REQUIRED = _CALL_ALLOWED - {"agent", "grant", "sig", "sseq"}
_TOOL_ALLOWED = {
    "iss",
    "aud",
    "app",
    "sub",
    "tenant",
    "space",
    "thread",
    "mjti",
    "agent",
    "grant",
    "act",
    "scope",
    "args",
    "approval",
    "label",
    "jti",
    "iat",
    "exp",
}
_TOOL_REQUIRED = _TOOL_ALLOWED - {"agent", "grant", "approval"}
_LIST_ALLOWED = {"iss", "aud", "app", "tenant", "act", "scope", "jti", "iat", "exp"}
_LIST_REQUIRED = _LIST_ALLOWED


def verify_call_token(
    raw: str,
    jwks: jws.JwkSet | dict[str, Any],
    expect: CallExpect,
    now: int,
) -> CallTokenClaims:
    """Verify a ``runtime-call+jwt`` at Unix time ``now`` (README §2.5)."""
    if not expect.iss or not expect.aud or not expect.scope or not expect.app:
        _fail("expect")
    obj = _decode_claims(raw, jwks, TYP_RUNTIME_CALL)
    _expect_members(obj, _CALL_ALLOWED, _CALL_REQUIRED)
    iss = _str_field(obj, "iss")
    app = _str_field(obj, "app")
    aud = _str_field(obj, "aud")
    sub = _str_field(obj, "sub")
    tenant = _str_field(obj, "tenant")
    space = _str_field(obj, "space")
    thread = _str_field(obj, "thread")
    mjti = _str_field(obj, "mjti")
    act = _actor_field(obj, "act")
    scope = _str_field(obj, "scope")
    jti = _str_field(obj, "jti")
    iat = _int_field(obj, "iat")
    exp = _int_field(obj, "exp")
    agent_raw = _opt_str_field(obj, "agent")
    grant_raw = _opt_str_field(obj, "grant")

    if iss != expect.iss:
        _fail("iss")
    if aud != expect.aud:
        _fail("aud")
    if app != expect.app:
        _fail("app")
    if not _valid_app_key(app):
        _fail("app")
    if scope != expect.scope:
        _fail("scope")
    for value in (iss, app, aud, sub, tenant, thread, mjti, jti, scope):
        if not _valid_contract_id(value):
            _fail("claims")
    if space != "" and not _valid_contract_id(space):
        _fail("claims")
    if expect.act_kind is not None and act.kind != expect.act_kind:
        _fail("act")
    _validate_act(scope, act)
    agent, grant = _normalize_agent_grant(agent_raw, grant_raw)
    sig, sseq = _signal_binding(obj, scope)
    _check_time(iat, exp, now)
    return CallTokenClaims(
        iss=iss,
        app=app,
        aud=aud,
        sub=sub,
        tenant=tenant,
        space=space,
        thread=thread,
        mjti=mjti,
        act=act,
        scope=scope,
        jti=jti,
        iat=iat,
        exp=exp,
        agent=agent,
        grant=grant,
        sig=sig,
        sseq=sseq,
    )


def _signal_binding(obj: dict[str, Any], scope: str) -> tuple[str | None, int | None]:
    """sig and sseq: required and well formed on run.signal, absent elsewhere."""
    if scope != SCOPE_RUN_SIGNAL:
        if "sig" in obj or "sseq" in obj:
            _fail("claims")
        return None, None
    sig = _str_field(obj, "sig")
    sseq = _int_field(obj, "sseq")
    if not _SIGNAL_ID_RE.match(sig) or not 1 <= sseq <= MAX_SIGNAL_SEQ:
        _fail("claims")
    return sig, sseq


def verify_tool_token(
    raw: str,
    jwks: jws.JwkSet | dict[str, Any],
    expect: ToolCallExpect,
    now: int,
) -> ToolCallClaims:
    """Verify a ``runtime-tool+jwt`` for ``tools/call`` (README §12f.1)."""
    if not expect.iss or not expect.aud or not expect.app or not expect.scope:
        _fail("expect")
    obj = _decode_claims(raw, jwks, TYP_RUNTIME_TOOL)
    _expect_members(obj, _TOOL_ALLOWED, _TOOL_REQUIRED)
    iss = _str_field(obj, "iss")
    aud = _str_field(obj, "aud")
    app = _str_field(obj, "app")
    sub = _str_field(obj, "sub")
    tenant = _str_field(obj, "tenant")
    space = _str_field(obj, "space")
    thread = _str_field(obj, "thread")
    mjti = _str_field(obj, "mjti")
    act = _actor_field(obj, "act")
    scope = _str_field(obj, "scope")
    args = _str_field(obj, "args")
    label = _label_field(obj, "label")
    jti = _str_field(obj, "jti")
    iat = _int_field(obj, "iat")
    exp = _int_field(obj, "exp")
    agent_raw = _opt_str_field(obj, "agent")
    grant_raw = _opt_str_field(obj, "grant")
    approval = _opt_str_field(obj, "approval")

    if iss != expect.iss:
        _fail("iss")
    if aud != expect.aud:
        _fail("aud")
    if app != expect.app:
        _fail("app")
    if scope != expect.scope:
        _fail("scope")
    if not _valid_app_key(app):
        _fail("app")
    for value in (iss, aud, sub, tenant, thread, mjti, jti):
        if not _valid_contract_id(value):
            _fail("claims")
    if space != "" and not _valid_contract_id(space):
        _fail("claims")
    if not _valid_tool_leaf(scope):
        _fail("scope")
    if (
        act.kind != "tool"
        or act.hash != ""
        or not _valid_tool_name(act.name)
        or act.name.rsplit("/", 1)[-1] != scope
    ):
        _fail("act")
    if not _valid_sha256(args):
        _fail("args")
    try:
        expected_args = digest.action_hash(act.name, expect.arguments_json)
    except (JcsError, digest.DigestError) as exc:
        raise VerifyError("args") from exc
    if expected_args != args:
        _fail("args")
    if approval is not None and not _valid_contract_id(approval):
        _fail("claims")
    if not _valid_label(label):
        _fail("claims")
    _check_time(iat, exp, now)
    agent, grant = _normalize_agent_grant(agent_raw, grant_raw)
    return ToolCallClaims(
        iss=iss,
        aud=aud,
        app=app,
        sub=sub,
        tenant=tenant,
        space=space,
        thread=thread,
        mjti=mjti,
        act=act,
        scope=scope,
        args=args,
        label=label,
        jti=jti,
        iat=iat,
        exp=exp,
        approval=approval,
        agent=agent,
        grant=grant,
    )


def verify_list_token(
    raw: str,
    jwks: jws.JwkSet | dict[str, Any],
    expect: ToolListExpect,
    now: int,
) -> ToolListClaims:
    """Verify a ``runtime-tool-list+jwt`` for ``tools/list`` (README §12f.2)."""
    if not expect.iss or not expect.aud or not expect.app or not expect.tenant:
        _fail("expect")
    obj = _decode_claims(raw, jwks, TYP_RUNTIME_TOOL_LIST)
    _expect_members(obj, _LIST_ALLOWED, _LIST_REQUIRED)
    iss = _str_field(obj, "iss")
    aud = _str_field(obj, "aud")
    app = _str_field(obj, "app")
    tenant = _str_field(obj, "tenant")
    act = _actor_field(obj, "act")
    scope = _str_field(obj, "scope")
    jti = _str_field(obj, "jti")
    iat = _int_field(obj, "iat")
    exp = _int_field(obj, "exp")

    if iss != expect.iss:
        _fail("iss")
    if aud != expect.aud:
        _fail("aud")
    if app != expect.app:
        _fail("app")
    if tenant != expect.tenant:
        _fail("claims")
    if not _valid_app_key(app):
        _fail("app")
    for value in (iss, aud, tenant, jti):
        if not _valid_contract_id(value):
            _fail("claims")
    if act.kind != "runtime" or act.name != "toolgw" or act.hash != "":
        _fail("act")
    if scope != METHOD_TOOLS_LIST:
        _fail("scope")
    _check_time(iat, exp, now)
    return ToolListClaims(
        iss=iss,
        aud=aud,
        app=app,
        tenant=tenant,
        act=act,
        scope=scope,
        jti=jti,
        iat=iat,
        exp=exp,
    )
