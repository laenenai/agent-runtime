"""Opaque signing key material; renderings print only the key id."""

from __future__ import annotations

import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from agent_runtime_sdk.core import jws
from agent_runtime_sdk.core.jws import Jwk, JwkSet

_KID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


class SigningKeyError(ValueError):
    """A signing key refusal; the rule names the failed check."""

    def __init__(self, rule: str) -> None:
        self.rule = rule
        super().__init__(rule)


class SigningKey:
    """One ES256 or EdDSA signing key with its key id."""

    __slots__ = ("_kid", "_key")

    def __init__(
        self,
        kid: str,
        key: ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey,
    ) -> None:
        if _KID_RE.fullmatch(kid) is None:
            raise SigningKeyError("kid")
        if isinstance(key, ec.EllipticCurvePrivateKey):
            if not isinstance(key.curve, ec.SECP256R1):
                raise SigningKeyError("invalid key")
        elif not isinstance(key, ed25519.Ed25519PrivateKey):
            raise SigningKeyError("invalid key")
        self._kid = kid
        self._key = key

    @property
    def kid(self) -> str:
        return self._kid

    @property
    def algorithm(self) -> str:
        if isinstance(self._key, ec.EllipticCurvePrivateKey):
            return jws.ALG_ES256
        return jws.ALG_EDDSA

    @classmethod
    def generate(cls, kid: str) -> SigningKey:
        """Generate a fresh P-256 signing key."""
        return cls(kid, ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def generate_ed25519(cls, kid: str) -> SigningKey:
        """Generate a fresh Ed25519 signing key."""
        return cls(kid, ed25519.Ed25519PrivateKey.generate())

    @classmethod
    def from_pem(cls, kid: str, pem: str | bytes) -> SigningKey:
        """Load an unencrypted PKCS#8 P-256 or Ed25519 private key PEM."""
        data = pem.encode("utf-8") if isinstance(pem, str) else pem
        try:
            key = serialization.load_pem_private_key(data, password=None)
        except Exception as exc:
            raise SigningKeyError("invalid key") from exc
        return cls._checked(kid, key)

    @classmethod
    def from_pkcs8_der(cls, kid: str, der: bytes) -> SigningKey:
        """Load an unencrypted PKCS#8 P-256 or Ed25519 private key DER."""
        try:
            key = serialization.load_der_private_key(der, password=None)
        except Exception as exc:
            raise SigningKeyError("invalid key") from exc
        return cls._checked(kid, key)

    @classmethod
    def _checked(cls, kid: str, key: object) -> SigningKey:
        if isinstance(key, (ec.EllipticCurvePrivateKey, ed25519.Ed25519PrivateKey)):
            return cls(kid, key)
        raise SigningKeyError("invalid key")

    def public_jwk(self) -> Jwk:
        """The public JWK for this key; it carries no private material."""
        if isinstance(self._key, ec.EllipticCurvePrivateKey):
            numbers = self._key.public_key().public_numbers()
            return Jwk(
                kty="EC",
                crv="P-256",
                kid=self._kid,
                alg=jws.ALG_ES256,
                use="sig",
                x=jws._b64url_encode(numbers.x.to_bytes(32, "big")),
                y=jws._b64url_encode(numbers.y.to_bytes(32, "big")),
            )
        public = self._key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return Jwk(
            kty="OKP",
            crv="Ed25519",
            kid=self._kid,
            alg=jws.ALG_EDDSA,
            use="sig",
            x=jws._b64url_encode(public),
        )

    def jwks(self) -> JwkSet:
        """A key set publishing this key's public JWK."""
        return JwkSet([self.public_jwk()])

    def sign_raw(self, typ: str, payload: bytes) -> str:
        """Sign raw payload bytes as a compact JWS with this key's algorithm."""
        if self.algorithm == jws.ALG_ES256:
            return jws.sign_es256(self, typ, payload)
        return jws.sign_eddsa(self, typ, payload)

    def __repr__(self) -> str:
        return f"SigningKey(kid={self._kid})"

    def __str__(self) -> str:
        return self.__repr__()
