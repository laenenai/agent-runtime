"""Compact JWS header rules (README §2.3, §2.7)."""

from __future__ import annotations

import base64
import json

import pytest

from agent_runtime_sdk.core import jws
from helpers import EdFixture, EsFixture, b64url, tamper_sig, typed_header

PAYLOAD = (
    '{"iss":"https://app.example","aud":"agent-runtime:test","iat":1700000000,'
    '"exp":1700000900}'
)


def test_verify_compact_accepts_valid_es256_and_eddsa() -> None:
    es = EsFixture("kid")
    ed = EdFixture("ed-kid")
    es_raw = es.sign_raw(typed_header("ES256", "kid", "app-message+jwt"), PAYLOAD)
    ed_raw = ed.sign_raw(typed_header("EdDSA", "ed-kid", "runtime-call+jwt"), PAYLOAD)
    got_es = jws.verify_compact(es_raw, es.keys(), "ES256", "app-message+jwt")
    assert got_es.payload == PAYLOAD.encode("utf-8")
    assert got_es.header.kid == "kid"
    assert got_es.header.alg == "ES256"
    got_ed = jws.verify_compact(ed_raw, ed.keys(), "EdDSA", "runtime-call+jwt")
    assert got_ed.header.kid == "ed-kid"


def test_verify_header_rules() -> None:
    es = EsFixture("kid")
    attacker = EsFixture("attacker")
    ed = EdFixture("ed-kid")
    other_ed = EdFixture("other-ed")
    cases = [
        ("ES256", "app-message+jwt", es, es.keys()),
        ("EdDSA", "runtime-call+jwt", ed, ed.keys()),
    ]
    attacker_jwk = attacker.jwk
    for alg, typ, fixture, keys in cases:
        def header(extra: dict[str, object] | None = None) -> str:
            h: dict[str, object] = {"alg": alg, "kid": fixture.kid, "typ": typ}
            if extra:
                h.update(extra)
            return json.dumps(h, separators=(",", ":"))

        def verify(raw: str) -> object:
            return jws.verify_compact(raw, keys, alg, typ)

        def refused(raw: str, rule: str) -> None:
            with pytest.raises(jws.JwsError) as caught:
                verify(raw)
            assert caught.value.rule == rule, f"{alg} {rule}: {caught.value!r}"

        assert verify(fixture.sign_raw(header(), PAYLOAD)).header.kid == fixture.kid

        for name, value in [
            ("jku", "https://attacker.example/jwks.json"),
            ("x5u", "https://attacker.example/cert.pem"),
            ("x5c", ["MIIBfake"]),
            ("jwk", attacker_jwk),
        ]:
            ignored = fixture.sign_raw(header({name: value}), PAYLOAD)
            assert verify(ignored).header.kid == fixture.kid, name

        refused(fixture.sign_raw(header({"alg": "none"}), PAYLOAD), "alg")
        refused(fixture.sign_raw(header({"alg": "HS256"}), PAYLOAD), "alg")
        refused(fixture.sign_raw(header({"crit": ["exp"]}), PAYLOAD), "header")
        refused(fixture.sign_raw(header({"crit": []}), PAYLOAD), "header")
        refused(fixture.sign_raw(header({"typ": "app-control+jwt"}), PAYLOAD), "typ")
        refused(fixture.sign_raw(header({"extra": "x"}), PAYLOAD), "header")
        dup = f'{{"alg":"{alg}","alg":"{alg}","kid":"{fixture.kid}","typ":"{typ}"}}'
        refused(fixture.sign_raw(dup, PAYLOAD), "header")
        refused(fixture.sign_raw(f'{{"alg":"{alg}","typ":"{typ}"}}', PAYLOAD), "header")
        refused(fixture.sign_raw(f'{{"kid":"{fixture.kid}","typ":"{typ}"}}', PAYLOAD), "header")
        refused(fixture.sign_raw(f'{{"alg":"{alg}","kid":"{fixture.kid}"}}', PAYLOAD), "header")
        refused(
            fixture.sign_raw(f'{{"alg":"{alg}","kid":"{fixture.kid}","typ":1}}', PAYLOAD),
            "header",
        )
        refused(
            fixture.sign_raw(f'{{"alg":"{alg}","kid":"","typ":"{typ}"}}', PAYLOAD),
            "header",
        )
        refused(
            fixture.sign_raw(f'{{"alg":"{alg}","kid":"other","typ":"{typ}"}}', PAYLOAD),
            "kid",
        )
        refused(tamper_sig(fixture.sign_raw(header(), PAYLOAD)), "signature")
        refused(
            fixture.sign_raw(f'{{"alg":"{alg}","kid":1,"typ":"{typ}"}}', PAYLOAD),
            "header",
        )
        refused(fixture.sign_raw("[]", PAYLOAD), "header")

    # A key named only by the header's jwk/jku is not trusted: only the pinned
    # key set is used.
    evil_header = json.dumps(
        {
            "alg": "ES256",
            "kid": "kid",
            "typ": "app-message+jwt",
            "jku": "https://attacker.example/jwks.json",
            "jwk": {**attacker_jwk, "kid": "kid"},
        },
        separators=(",", ":"),
    )
    evil = attacker.sign_raw(evil_header, PAYLOAD)
    with pytest.raises(jws.JwsError) as caught:
        jws.verify_compact(evil, es.keys(), "ES256", "app-message+jwt")
    assert caught.value.rule == "signature"

    ed_header = typed_header("EdDSA", "ed-kid", "runtime-call+jwt")
    ed_token = ed.sign_raw(ed_header, PAYLOAD)
    with pytest.raises(jws.JwsError) as caught:
        jws.verify_compact(ed_token, es.keys(), "ES256", "app-message+jwt")
    assert caught.value.rule == "alg"

    # The same EdDSA key id signed by another key is refused.
    with pytest.raises(jws.JwsError) as caught:
        jws.verify_compact(
            other_ed.sign_raw(typed_header("EdDSA", "ed-kid", "runtime-call+jwt"), PAYLOAD),
            ed.keys(),
            "EdDSA",
            "runtime-call+jwt",
        )
    assert caught.value.rule == "signature"

    valid = es.sign_raw(typed_header("ES256", "kid", "app-message+jwt"), PAYLOAD)
    for raw in ["", "abc", "a.b", "a.b.c.d", ".e30.AA", "e30..AA", "e30.e30."]:
        with pytest.raises(jws.JwsError) as caught:
            jws.verify_compact(raw, es.keys(), "ES256", "app-message+jwt")
        assert caught.value.rule == "format", raw
    for bad in [
        "!!!.e30.AA",
        "e30.!!!.AA",
        valid.rsplit(".", 1)[0] + ".!!!",
    ]:
        with pytest.raises(jws.JwsError) as caught:
            jws.verify_compact(bad, es.keys(), "ES256", "app-message+jwt")
        assert caught.value.rule == "format", bad

    bad_sets = [
        {"keys": [{"kty": "RSA", "kid": "kid", "alg": "ES256", "x": "AAAA"}]},
        {"keys": [{**es.jwk, "crv": "P-384"}]},
        {"keys": [{k: v for k, v in es.jwk.items() if k != "y"}]},
    ]
    for keys in bad_sets:
        with pytest.raises(jws.JwsError) as caught:
            jws.verify_compact(valid, keys, "ES256", "app-message+jwt")
        assert caught.value.rule == "key"

    # JWK alg mismatch is not a usable signing key.
    alg_mismatch = {"keys": [{**es.jwk, "alg": "EdDSA"}]}
    with pytest.raises(jws.JwsError) as caught:
        jws.verify_compact(valid, alg_mismatch, "ES256", "app-message+jwt")
    assert caught.value.rule == "signature"


def test_verify_compact_padding_refused() -> None:
    es = EsFixture("kid")
    raw = es.sign_raw(typed_header("ES256", "kid", "app-message+jwt"), PAYLOAD)
    parts = raw.split(".")
    padded = parts[0] + "=." + parts[1] + "." + parts[2]
    with pytest.raises(jws.JwsError) as caught:
        jws.verify_compact(padded, es.keys(), "ES256", "app-message+jwt")
    assert caught.value.rule == "format"
    assert base64.urlsafe_b64encode(b"{}").decode().endswith("=")
    assert b64url(b"{}") == "e30"
