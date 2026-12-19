"""Opaque signing keys and canary checks for secrets in output."""

from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from agent_runtime_sdk.core import jws, keys, secret, verify
from helpers import EdFixture, b64url, typed_header

FIXED_D = int("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721", 16)


def fixed_pem() -> tuple[str, bytes]:
    key = ec.derive_private_key(FIXED_D, ec.SECP256R1())
    der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return pem, der


def test_signing_key_load_generate_and_jwk() -> None:
    pem, _ = fixed_pem()
    key = secret.SigningKey.from_pem("pem-kid", pem)
    assert key.kid == "pem-kid"
    assert key.algorithm == "ES256"
    jwk = key.public_jwk()
    assert jwk.kty == "EC" and jwk.crv == "P-256" and jwk.alg == "ES256"
    assert jwk.kid == "pem-kid" and jwk.y is not None
    assert key.jwks().keys == [jwk]

    token = key.sign_raw("app-message+jwt", b'{"ok":true}')
    raw = jws.verify_compact(token, key.jwks(), "ES256", "app-message+jwt")
    assert raw.payload == b'{"ok":true}'

    generated = secret.SigningKey.generate("gen-kid")
    assert generated.algorithm == "ES256"
    generated_jwk = generated.public_jwk()
    assert generated_jwk.y is not None
    token = generated.sign_raw("app-message+jwt", b'{"ok":true}')
    jws.verify_compact(token, generated.jwks(), "ES256", "app-message+jwt")

    ed_key = secret.SigningKey.generate_ed25519("ed-kid")
    assert ed_key.algorithm == "EdDSA"
    ed_jwk = ed_key.public_jwk()
    assert ed_jwk.kty == "OKP" and ed_jwk.crv == "Ed25519" and ed_jwk.y is None
    ed_token = ed_key.sign_raw("runtime-call+jwt", b'{"ok":true}')
    jws.verify_compact(ed_token, ed_key.jwks(), "EdDSA", "runtime-call+jwt")

    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_der = ed_priv.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    loaded_ed = secret.SigningKey.from_pkcs8_der("ed-der", ed_der)
    assert loaded_ed.algorithm == "EdDSA"

    for kid in ["", "bad kid", "k" * 129]:
        with pytest.raises(secret.SigningKeyError) as caught:
            secret.SigningKey.generate(kid)
        assert caught.value.rule == "kid"
    for bad_pem in [
        "",
        "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
        "-----BEGIN PRIVATE KEY-----\nAAAA\n",
    ]:
        with pytest.raises(secret.SigningKeyError) as caught:
            secret.SigningKey.from_pem("kid", bad_pem)
        assert caught.value.rule == "invalid key"
        assert "-----BEGIN" not in str(caught.value)


def test_no_secret_in_repr_or_errors() -> None:
    pem, der = fixed_pem()
    key = secret.SigningKey.from_pem("canary-kid", pem)
    token = key.sign_raw("app-message+jwt", b'{"canary":"token"}')
    secret_values = [
        der.hex(),
        b64url(der),
        base64.b64encode(der).decode("ascii"),
        ", ".join(str(b) for b in der),
        str(FIXED_D),
        f"{FIXED_D:x}",
        "PRIVATE KEY",
    ]
    renderings = [repr(key), str(key), f"{key}", repr(key.jwks())]
    for rendering in renderings:
        assert "canary-kid" in rendering or "canary-kid" in str(rendering)
        for value in secret_values:
            assert value not in rendering, rendering
    assert repr(key) == str(key) == "SigningKey(kid=canary-kid)"

    errors = []
    try:
        jws.verify_compact(token, key.jwks(), "ES256", "app-thread-settings+jwt")
    except jws.JwsError as exc:
        errors.append(exc)
    try:
        secret.SigningKey.from_pem("bad", pem[:80])
    except secret.SigningKeyError as exc:
        errors.append(exc)
    fixture = EdFixture("ed-kid")
    app = keys.app_key("https://app.example")
    call_token = fixture.sign_raw(
        typed_header("EdDSA", "ed-kid", "runtime-call+jwt"),
        f'{{"iss":"agent-runtime:test","app":"{app}","aud":"wrong","sub":"s",'
        '"tenant":"t","space":"","thread":"th","mjti":"m",'
        '"act":{"kind":"runtime","name":"agent-runtime","hash":""},'
        '"scope":"threads.settings","jti":"j","iat":1700000000,"exp":1700000060}',
    )
    try:
        verify.verify_call_token(
            call_token,
            fixture.keys(),
            verify.CallExpect(
                iss="agent-runtime:test",
                aud="kin-skills",
                scope="threads.settings",
                app=app,
            ),
            1700000000,
        )
    except verify.VerifyError as exc:
        errors.append(exc)
    assert errors
    for err in errors:
        text = str(err) + repr(err)
        assert "canary-kid" not in text
        assert token not in text
        assert call_token not in text
        assert "https://app.example" not in text
        assert "wrong" not in text
        for value in secret_values:
            assert value not in text
