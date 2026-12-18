"""Runtime call token rules (README §2.5, §2.6, §2.7)."""

from __future__ import annotations

import copy
import json

import pytest

from agent_runtime_sdk.core import keys as key_recipe
from agent_runtime_sdk.core import verify
from helpers import EdFixture, EsFixture, sign_claims, tamper_sig, typed_header

NOW = 1_700_000_000
APP_ISSUER = "https://app.example"
APP = key_recipe.app_key(APP_ISSUER)
SKILL_NAME = "space/spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3/pdf-extractor"
SKILL_HASH = "sha256:" + "b" * 64


def call_claims() -> dict[str, object]:
    return {
        "iss": "agent-runtime:test",
        "app": APP,
        "aud": "kin-skills",
        "sub": "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        "tenant": "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        "space": "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        "thread": "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        "mjti": "jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        "act": {"kind": "runtime", "name": "agent-runtime", "hash": ""},
        "scope": "threads.settings",
        "jti": "call_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        "iat": NOW - 10,
        "exp": NOW + 50,
    }


def expect(scope: str = "threads.settings") -> verify.CallExpect:
    return verify.CallExpect.for_issuer(
        app_iss=APP_ISSUER,
        deployment="agent-runtime:test",
        aud="kin-skills",
        scope=scope,
    )


def test_verify_call_token_rules() -> None:
    ed = EdFixture("ed-kid")
    keys = ed.keys()
    raw = sign_claims(ed, "runtime-call+jwt", call_claims())
    claims = verify.verify_call_token(raw, keys, expect(), NOW)
    assert claims.iss == "agent-runtime:test"
    assert claims.thread == "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
    assert claims.act.kind == "runtime"
    assert claims.act.name == "agent-runtime"
    assert claims.agent is None and claims.grant is None

    def mutate(patch: dict[str, object]) -> str:
        data = copy.deepcopy(call_claims())
        for key, value in patch.items():
            if value is None:
                data.pop(key, None)
            else:
                data[key] = value
        return sign_claims(ed, "runtime-call+jwt", data)

    def refused(raw_token: str, rule: str, name: str = "") -> None:
        with pytest.raises(verify.VerifyError) as caught:
            verify.verify_call_token(raw_token, keys, expect(), NOW)
        assert caught.value.rule == rule, f"{name}: {caught.value!r}"

    refused(mutate({"iss": "agent-runtime:other"}), "iss")
    refused(mutate({"aud": "other-aud"}), "aud")
    refused(mutate({"scope": "skills.fetch"}), "scope")
    refused(mutate({"app": key_recipe.app_key("https://other.example")}), "app")
    refused(mutate({"app": APP_ISSUER}), "app")
    refused(mutate({"app": None}), "claims")
    refused(
        mutate({"act": {"kind": "runtime", "name": "not-runtime", "hash": ""}}),
        "act",
    )
    refused(
        mutate(
            {
                "act": {
                    "kind": "skill",
                    "name": SKILL_NAME,
                    "hash": SKILL_HASH,
                }
            }
        ),
        "act",
        "skill act on runtime scope",
    )
    refused(mutate({"nbf": NOW}), "claims")
    refused(mutate({"space": None}), "claims")
    refused(mutate({"grant": "grn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"}), "claims")
    refused(mutate({"agent": "bad-agent"}), "claims")
    refused(
        mutate(
            {
                "agent": "agt_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
                "grant": "bad-grant",
            }
        ),
        "claims",
    )
    refused(mutate({"tenant": "bad tenant"}), "claims")
    refused(mutate({"space": "bad space"}), "claims")

    # Lifetime and leeway: exp - iat <= 60 s, iat <= now + 60,
    # exp <= now + 120, now <= exp + 60.
    refused(mutate({"exp": NOW - 10 + 61}), "exp", "lifetime > 60s")
    refused(
        mutate({"iat": NOW - 150, "exp": NOW - 90}),
        "exp",
        "expired beyond leeway",
    )
    refused(
        mutate({"iat": NOW + 61, "exp": NOW + 121}),
        "iat",
        "iat in future",
    )
    # Within the leeway: iat NOW-70, exp NOW-10 is accepted at NOW.
    within = verify.verify_call_token(
        mutate({"iat": NOW - 70, "exp": NOW - 10}),
        keys,
        expect(),
        NOW,
    )
    assert within.exp == NOW - 10
    at_boundary = verify.verify_call_token(
        mutate({"iat": NOW + 60, "exp": NOW + 120}),
        keys,
        expect(),
        NOW,
    )
    assert at_boundary.iat == NOW + 60
    expires_boundary = verify.verify_call_token(
        mutate({"iat": NOW - 110, "exp": NOW - 50}),
        keys,
        expect(),
        NOW - 10,
    )
    assert expires_boundary.exp == NOW - 50

    # Header rules apply to call tokens too.
    wrong_typ = ed.sign_raw(
        typed_header("EdDSA", "ed-kid", "app-message+jwt"),
        json.dumps(call_claims(), separators=(",", ":")),
    )
    refused(wrong_typ, "typ")
    hs = ed.sign_raw(
        typed_header("HS256", "ed-kid", "runtime-call+jwt"),
        json.dumps(call_claims(), separators=(",", ":")),
    )
    refused(hs, "alg")
    unknown_kid = ed.sign_raw(
        typed_header("EdDSA", "other", "runtime-call+jwt"),
        json.dumps(call_claims(), separators=(",", ":")),
    )
    refused(unknown_kid, "kid")
    es = EsFixture("kid")
    es_token = es.sign_raw(
        typed_header("ES256", "kid", "runtime-call+jwt"),
        json.dumps(call_claims(), separators=(",", ":")),
    )
    refused(es_token, "alg")
    refused(tamper_sig(raw), "signature")

    assert claims.app == APP

    # A skill actor is accepted for a memory scope and its hash is returned.
    skill_claims = call_claims()
    skill_claims["scope"] = "memory.search"
    skill_claims["act"] = {"kind": "skill", "name": SKILL_NAME, "hash": SKILL_HASH}
    got = verify.verify_call_token(
        sign_claims(ed, "runtime-call+jwt", skill_claims),
        keys,
        expect("memory.search"),
        NOW,
    )
    assert got.act.kind == "skill" and got.act.hash == SKILL_HASH
    assert got.scope == "memory.search"

    tool_claims = call_claims()
    tool_claims["scope"] = "files.read"
    tool_claims["act"] = {"kind": "tool", "name": "builtin/read_file", "hash": ""}
    got_tool = verify.verify_call_token(
        sign_claims(ed, "runtime-call+jwt", tool_claims),
        keys,
        expect("files.read"),
        NOW,
    )
    assert got_tool.act.kind == "tool"

    with pytest.raises(verify.VerifyError) as caught:
        verify.verify_call_token(
            raw,
            keys,
            verify.CallExpect(
                iss="agent-runtime:test",
                aud="kin-skills",
                scope="threads.settings",
                app=APP,
                act_kind="skill",
            ),
            NOW,
        )
    assert caught.value.rule == "act"

    # Non-canonical payloads: duplicate members, lone surrogates, unsafe
    # numbers and non-objects are refused before claim decoding.
    good_payload = json.dumps(call_claims(), separators=(",", ":"), ensure_ascii=False)
    header = typed_header("EdDSA", "ed-kid", "runtime-call+jwt")
    for bad_payload, name in [
        (good_payload.replace('"iss":', '"iss":"agent-runtime:test","iss":', 1), "duplicate"),
        (good_payload.replace("agent-runtime:test", "agent-runtime\\ud800:test", 1), "surrogate"),
        ("[]", "not object"),
        ("not json", "not json"),
        (
            good_payload.replace(f'"iat":{NOW - 10}', '"iat":9007199254740993', 1),
            "unsafe number",
        ),
    ]:
        with pytest.raises(verify.VerifyError) as caught:
            verify.verify_call_token(ed.sign_raw(header, bad_payload), keys, expect(), NOW)
        assert caught.value.rule == "claims", name


def test_app_1_missing_app_refused() -> None:
    ed = EdFixture("ed-kid")
    data = call_claims()
    data.pop("app")
    raw = sign_claims(ed, "runtime-call+jwt", data)
    with pytest.raises(verify.VerifyError) as caught:
        verify.verify_call_token(raw, ed.keys(), expect(), NOW)
    assert caught.value.rule == "claims"


def test_app_2_other_app_key_refused() -> None:
    ed = EdFixture("ed-kid")
    data = call_claims()
    data["app"] = key_recipe.app_key("https://other.example")
    raw = sign_claims(ed, "runtime-call+jwt", data)
    with pytest.raises(verify.VerifyError) as caught:
        verify.verify_call_token(raw, ed.keys(), expect(), NOW)
    assert caught.value.rule == "app"


def test_app_3_iss_url_refused() -> None:
    ed = EdFixture("ed-kid")
    data = call_claims()
    data["app"] = APP_ISSUER
    raw = sign_claims(ed, "runtime-call+jwt", data)
    with pytest.raises(verify.VerifyError) as caught:
        verify.verify_call_token(raw, ed.keys(), expect(), NOW)
    assert caught.value.rule == "app"


def test_verify_call_token_signal_binding() -> None:
    """run.signal tokens carry sig and sseq; other scopes carry neither (P-1)."""
    ed = EdFixture("ed-kid")
    keys = ed.keys()
    sig = "sg_" + "a" * 32

    def signal_claims(patch: dict[str, object]) -> str:
        data = copy.deepcopy(call_claims())
        data.update({"aud": "kin-agents", "scope": "run.signal", "sig": sig, "sseq": 7})
        for key, value in patch.items():
            if value is None:
                data.pop(key, None)
            else:
                data[key] = value
        return sign_claims(ed, "runtime-call+jwt", data)

    signal_expect = verify.CallExpect.for_issuer(
        app_iss=APP_ISSUER,
        deployment="agent-runtime:test",
        aud="kin-agents",
        scope="run.signal",
    )
    claims = verify.verify_call_token(signal_claims({}), keys, signal_expect, NOW)
    assert claims.sig == sig and claims.sseq == 7
    top = verify.verify_call_token(
        signal_claims({"sseq": 2**53 - 1}), keys, signal_expect, NOW
    )
    assert top.sseq == 2**53 - 1

    for patch in (
        {"sig": None},
        {"sseq": None},
        {"sig": "sg_" + "A" * 32},
        {"sseq": 0},
        {"sseq": 2**53},
        {"sseq": 1.5},
    ):
        with pytest.raises(verify.VerifyError) as caught:
            verify.verify_call_token(signal_claims(patch), keys, signal_expect, NOW)
        assert caught.value.rule == "claims", patch

    other = copy.deepcopy(call_claims())
    other.update({"sig": sig, "sseq": 7})
    with pytest.raises(verify.VerifyError) as caught:
        verify.verify_call_token(
            sign_claims(ed, "runtime-call+jwt", other), keys, expect(), NOW
        )
    assert caught.value.rule == "claims"
