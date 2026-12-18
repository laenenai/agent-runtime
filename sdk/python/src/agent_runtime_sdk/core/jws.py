"""Compact JWS signing and verification under the contract's header rules.

ES256 signs app-signed objects. ES256 and EdDSA verify them against a key set
the caller already trusts. ``jku``, ``x5u``, ``x5c`` and ``jwk`` header members
are accepted and ignored; ``crit``, unknown members, a wrong ``alg`` and a
wrong ``typ`` are refused. Errors name the rule and never a token or key.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from agent_runtime_sdk.core import jcs
from agent_runtime_sdk.core.jcs import JcsError

if TYPE_CHECKING:
    from agent_runtime_sdk.core.secret import SigningKey

ALG_ES256 = "ES256"
ALG_EDDSA = "EdDSA"


class JwsError(ValueError):
    """A compact JWS refusal; the rule names the failed check."""

    def __init__(self, rule: str) -> None:
        self.rule = rule
        super().__init__(rule)


@dataclass
class Jwk:
    kty: str
    crv: str | None = None
    kid: str | None = None
    alg: str | None = None
    use: str | None = None
    x: str | None = None
    y: str | None = None

    def to_dict(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for name in ("kty", "crv", "kid", "alg", "use", "x", "y"):
            value = getattr(self, name)
            if value is not None:
                out[name] = value
        return out

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> Jwk:
        values: dict[str, str | None] = {}
        for name in ("kty", "crv", "kid", "alg", "use", "x", "y"):
            value = raw.get(name)
            if value is not None and not isinstance(value, str):
                raise JwsError("key")
            values[name] = value
        kty = values["kty"]
        if kty is None:
            raise JwsError("key")
        return cls(
            kty=kty,
            crv=values["crv"],
            kid=values["kid"],
            alg=values["alg"],
            use=values["use"],
            x=values["x"],
            y=values["y"],
        )


@dataclass
class JwkSet:
    keys: list[Jwk]

    def to_dict(self) -> dict[str, object]:
        return {"keys": [key.to_dict() for key in self.keys]}

    @classmethod
    def from_json(cls, raw: bytes | str) -> JwkSet:
        try:
            data = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise JwsError("format") from exc
        return cls.from_any(data)

    @classmethod
    def from_any(cls, value: object) -> JwkSet:
        if isinstance(value, JwkSet):
            return value
        if isinstance(value, Mapping):
            mapping = cast(Mapping[str, Any], value)
            raw_keys = mapping.get("keys")
            if not isinstance(raw_keys, (list, tuple)):
                raise JwsError("key")
            return cls([_coerce_jwk(item) for item in raw_keys])
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            return cls([_coerce_jwk(item) for item in value])
        raise JwsError("key")


def _coerce_jwk(value: object) -> Jwk:
    if isinstance(value, Jwk):
        return value
    if isinstance(value, Mapping):
        return Jwk.from_mapping(cast(Mapping[str, Any], value))
    raise JwsError("key")


@dataclass
class VerifiedHeader:
    alg: str
    kid: str
    typ: str


@dataclass
class VerifiedJws:
    header: VerifiedHeader
    payload: bytes


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(part: str) -> bytes:
    if not part:
        raise JwsError("format")
    try:
        ascii_data = part.encode("ascii")
    except UnicodeEncodeError as exc:
        raise JwsError("format") from exc
    if b"=" in ascii_data:
        raise JwsError("format")
    allowed = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    if any(byte not in allowed for byte in ascii_data) or len(part) % 4 == 1:
        raise JwsError("format")
    padding = "=" * ((4 - len(part) % 4) % 4)
    try:
        data = base64.b64decode(part + padding, altchars="-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise JwsError("format") from exc
    if _b64url_encode(data) != part:
        raise JwsError("format")
    return data


def _parse_header(header_bytes: bytes) -> VerifiedHeader:
    try:
        jcs.canonicalize(header_bytes)
    except JcsError as exc:
        raise JwsError("header") from exc
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JwsError("header") from exc
    if not isinstance(header, dict):
        raise JwsError("header")
    for name in header:
        if name == "crit":
            raise JwsError("header")
        if name not in {"alg", "kid", "typ", "jku", "x5u", "x5c", "jwk"}:
            raise JwsError("header")
    alg = header.get("alg")
    kid = header.get("kid")
    typ = header.get("typ")
    if not isinstance(alg, str) or not isinstance(kid, str) or not isinstance(typ, str):
        raise JwsError("header")
    if kid == "":
        raise JwsError("header")
    return VerifiedHeader(alg=alg, kid=kid, typ=typ)


def _verify_with_jwk(
    alg: str, jwk: Jwk, signing_input: bytes, signature: bytes
) -> bool:
    if jwk.use not in (None, "", "sig"):
        raise JwsError("key")
    if alg == ALG_ES256:
        if jwk.kty != "EC" or jwk.crv != "P-256":
            raise JwsError("key")
        if jwk.x is None or jwk.y is None or jwk.kid is None:
            raise JwsError("key")
        try:
            x = _b64url_decode(jwk.x)
            y = _b64url_decode(jwk.y)
        except JwsError as exc:
            raise JwsError("key") from exc
        if len(x) != 32 or len(y) != 32:
            raise JwsError("key")
        try:
            ec_public = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"),
                int.from_bytes(y, "big"),
                ec.SECP256R1(),
            ).public_key()
        except ValueError as exc:
            raise JwsError("key") from exc
        if len(signature) != 64:
            return False
        der = encode_dss_signature(
            int.from_bytes(signature[:32], "big"),
            int.from_bytes(signature[32:], "big"),
        )
        try:
            ec_public.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError):
            return False
    if alg == ALG_EDDSA:
        if jwk.kty != "OKP" or jwk.crv != "Ed25519" or jwk.x is None:
            raise JwsError("key")
        try:
            x = _b64url_decode(jwk.x)
        except JwsError as exc:
            raise JwsError("key") from exc
        if len(x) != 32:
            raise JwsError("key")
        try:
            ed_public = ed25519.Ed25519PublicKey.from_public_bytes(x)
        except ValueError as exc:
            raise JwsError("key") from exc
        if len(signature) != 64:
            return False
        try:
            ed_public.verify(signature, signing_input)
            return True
        except InvalidSignature:
            return False
    raise JwsError("alg")


def verify_compact(
    raw: str,
    keys: JwkSet | Mapping[str, Any] | Sequence[Any],
    expected_alg: str,
    expected_typ: str,
) -> VerifiedJws:
    """Verify compact JWS framing, header rules and signature."""
    if expected_alg not in (ALG_ES256, ALG_EDDSA):
        raise JwsError("alg")
    parts = raw.split(".")
    if len(parts) != 3:
        raise JwsError("format")
    header_bytes = _b64url_decode(parts[0])
    payload_bytes = _b64url_decode(parts[1])
    signature = _b64url_decode(parts[2])
    header = _parse_header(header_bytes)
    if header.alg != expected_alg:
        raise JwsError("alg")
    if header.typ != expected_typ:
        raise JwsError("typ")
    keyset = JwkSet.from_any(keys)
    candidates = [key for key in keyset.keys if key.kid == header.kid]
    if not candidates:
        raise JwsError("kid")
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    key_error: JwsError | None = None
    for jwk in candidates:
        if jwk.alg not in (None, "", expected_alg):
            continue
        try:
            if _verify_with_jwk(expected_alg, jwk, signing_input, signature):
                return VerifiedJws(header=header, payload=payload_bytes)
        except JwsError as exc:
            if exc.rule != "key":
                raise
            key_error = exc
    if key_error is not None:
        raise key_error
    raise JwsError("signature")


def _signing_header(alg: str, kid: str, typ: str) -> bytes:
    if typ == "":
        raise JwsError("typ")
    if kid == "":
        raise JwsError("header")
    return json.dumps(
        {"alg": alg, "kid": kid, "typ": typ}, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sign_es256(key: SigningKey, typ: str, payload: bytes) -> str:
    """Sign payload bytes as a compact ES256 JWS with ``typ``."""
    from agent_runtime_sdk.core.secret import SigningKey as _SigningKey

    if not isinstance(key, _SigningKey):
        raise JwsError("key")
    if key.algorithm != ALG_ES256:
        raise JwsError("alg")
    private_key = key._key
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise JwsError("key")
    header64 = _b64url_encode(_signing_header(ALG_ES256, key.kid, typ))
    payload64 = _b64url_encode(payload)
    signing_input = header64 + "." + payload64
    der = private_key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return signing_input + "." + _b64url_encode(signature)


def sign_eddsa(key: SigningKey, typ: str, payload: bytes) -> str:
    """Sign payload bytes as a compact EdDSA JWS with ``typ``."""
    from agent_runtime_sdk.core.secret import SigningKey as _SigningKey

    if not isinstance(key, _SigningKey):
        raise JwsError("key")
    if key.algorithm != ALG_EDDSA:
        raise JwsError("alg")
    private_key = key._key
    if not isinstance(private_key, ed25519.Ed25519PrivateKey):
        raise JwsError("key")
    header64 = _b64url_encode(_signing_header(ALG_EDDSA, key.kid, typ))
    payload64 = _b64url_encode(payload)
    signing_input = header64 + "." + payload64
    signature = private_key.sign(signing_input.encode("ascii"))
    return signing_input + "." + _b64url_encode(signature)
