"""Independent signing fixtures for the Python SDK tests."""

from __future__ import annotations

import base64
import hashlib
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64decode(value: str) -> bytes:
    pad = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value + pad)


class KeyFixture:
    alg: str
    kid: str
    jwk: dict[str, object]

    def sign_raw(self, header: str | dict[str, object], payload: str | bytes) -> str:
        raise NotImplementedError

    def keys(self) -> dict[str, object]:
        return {"keys": [self.jwk]}


class EsFixture(KeyFixture):
    def __init__(self, kid: str = "kid") -> None:
        self.kid = kid
        self.alg = "ES256"
        order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
        d = int.from_bytes(hashlib.sha256(("es:" + kid).encode()).digest(), "big")
        self.private = ec.derive_private_key(d % (order - 1) + 1, ec.SECP256R1())
        numbers = self.private.public_key().public_numbers()
        x = numbers.x.to_bytes(32, "big")
        y = numbers.y.to_bytes(32, "big")
        self.jwk = {
            "kty": "EC",
            "crv": "P-256",
            "kid": kid,
            "alg": "ES256",
            "x": b64url(x),
            "y": b64url(y),
        }

    def sign_raw(self, header: str | dict[str, object], payload: str | bytes) -> str:
        h = header if isinstance(header, str) else json.dumps(header, separators=(",", ":"))
        p = payload if isinstance(payload, str) else payload.decode("utf-8")
        signing_input = b64url(h.encode("utf-8")) + "." + b64url(p.encode("utf-8"))
        der = self.private.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return signing_input + "." + b64url(sig)


class EdFixture(KeyFixture):
    def __init__(self, kid: str = "ed-kid") -> None:
        self.kid = kid
        self.alg = "EdDSA"
        seed = hashlib.sha256(("ed:" + kid).encode()).digest()
        self.private = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        x = self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.jwk = {
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": kid,
            "alg": "EdDSA",
            "x": b64url(x),
        }

    def sign_raw(self, header: str | dict[str, object], payload: str | bytes) -> str:
        h = header if isinstance(header, str) else json.dumps(header, separators=(",", ":"))
        p = payload if isinstance(payload, str) else payload.decode("utf-8")
        signing_input = b64url(h.encode("utf-8")) + "." + b64url(p.encode("utf-8"))
        sig = self.private.sign(signing_input.encode("ascii"))
        return signing_input + "." + b64url(sig)


def typed_header(alg: str, kid: str, typ: str) -> str:
    return json.dumps({"alg": alg, "kid": kid, "typ": typ}, separators=(",", ":"))


def sign_claims(fixture: KeyFixture, typ: str, claims: dict[str, object]) -> str:
    header = typed_header(fixture.alg, fixture.kid, typ)
    payload = json.dumps(claims, separators=(",", ":"), ensure_ascii=False)
    return fixture.sign_raw(header, payload)


def tamper_sig(raw: str) -> str:
    parts = raw.split(".")
    assert len(parts) == 3
    sig = bytearray(b64decode(parts[2]))
    sig[0] ^= 1
    return f"{parts[0]}.{parts[1]}.{b64url(bytes(sig))}"


def decode_payload(raw: str) -> dict[str, object]:
    parts = raw.split(".")
    assert len(parts) == 3
    return json.loads(b64decode(parts[1]))
