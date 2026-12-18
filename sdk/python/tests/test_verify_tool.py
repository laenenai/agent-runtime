"""Tool call and list token rules (README §12f)."""

from __future__ import annotations

import pytest

from agent_runtime_sdk.core import digest, keys, verify
from helpers import EdFixture, sign_claims

NOW = 1_700_000_000
APP_ISSUER = "https://app.example"
APP = keys.app_key(APP_ISSUER)
TENANT = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
ARGS = b'{"city":"Ghent"}'
TYP_TOOL = "runtime-tool+jwt"
TYP_LIST = "runtime-tool-list+jwt"


def tool_claims() -> dict[str, object]:
    return {
        "iss": "agent-runtime:test",
        "aud": "tools-aud",
        "app": APP,
        "sub": "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        "tenant": TENANT,
        "space": "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        "thread": "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        "mjti": "jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        "act": {"kind": "tool", "name": "app/weather", "hash": ""},
        "scope": "weather",
        "args": digest.action_hash("app/weather", ARGS),
        "label": {"level": "internal", "compartments": ["hr"]},
        "jti": "tool_jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        "iat": NOW - 10,
        "exp": NOW + 50,
    }


def tool_expect(scope: str = "weather", args: bytes | str = ARGS) -> verify.ToolCallExpect:
    return verify.ToolCallExpect(
        iss="agent-runtime:test",
        aud="tools-aud",
        app=APP,
        scope=scope,
        arguments_json=args,
    )


def test_verify_tool_token_rules() -> None:
    ed = EdFixture("ed-kid")
    keyset = ed.keys()
    raw = sign_claims(ed, TYP_TOOL, tool_claims())
    claims = verify.verify_tool_token(raw, keyset, tool_expect(), NOW)
    assert claims.act.kind == "tool"
    assert claims.act.name == "app/weather"
    assert claims.scope == "weather"
    assert claims.app == APP
    assert claims.label.level == "internal"
    assert claims.label.compartments == ["hr"]
    assert claims.approval is None and claims.agent is None

    # Provider-qualified and MCP tool names.
    for name in [
        "acme/weather",
        "mcp/con_01JFQ7Z8K3M9X2C4V6B8N0P1R3/weather",
        "builtin/weather",
    ]:
        data = tool_claims()
        data["act"] = {"kind": "tool", "name": name, "hash": ""}
        data["args"] = digest.action_hash(name, ARGS)
        got = verify.verify_tool_token(
            sign_claims(ed, TYP_TOOL, data), keyset, tool_expect(), NOW
        )
        assert got.act.name == name
    for name in ["local/weather", "mcp/weather", "x/weather", "1acme/weather"]:
        data = tool_claims()
        data["act"] = {"kind": "tool", "name": name, "hash": ""}
        data["args"] = digest.action_hash(name, ARGS)
        with pytest.raises(verify.VerifyError) as caught:
            verify.verify_tool_token(
                sign_claims(ed, TYP_TOOL, data), keyset, tool_expect(), NOW
            )
        assert caught.value.rule == "act", name

    approved = tool_claims()
    approved["approval"] = "apv_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
    got = verify.verify_tool_token(
        sign_claims(ed, TYP_TOOL, approved), keyset, tool_expect(), NOW
    )
    assert got.approval == "apv_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
    with_agent = tool_claims()
    with_agent["agent"] = "agt_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
    with_agent["grant"] = "grn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
    got = verify.verify_tool_token(
        sign_claims(ed, TYP_TOOL, with_agent), keyset, tool_expect(), NOW
    )
    assert got.agent == "agt_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
    assert got.grant == "grn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"

    def mutate(patch: dict[str, object]) -> str:
        data = tool_claims()
        for key, value in patch.items():
            if value is None:
                data.pop(key, None)
            else:
                data[key] = value
        return sign_claims(ed, TYP_TOOL, data)

    def refused(raw_token: str, rule: str, name: str = "") -> None:
        with pytest.raises(verify.VerifyError) as caught:
            verify.verify_tool_token(raw_token, keyset, tool_expect(), NOW)
        assert caught.value.rule == rule, f"{name}: {caught.value!r}"

    # Method/typ binding: list and call tokens are refused at tools/call.
    list_data = list_claims()
    refused(sign_claims(ed, TYP_LIST, list_data), "typ", "list token at tools/call")
    refused(sign_claims(ed, "runtime-call+jwt", tool_claims()), "typ")

    refused(mutate({"iss": "agent-runtime:other"}), "iss")
    refused(mutate({"aud": "other-aud"}), "aud")
    refused(mutate({"app": "ap_" + "0" * 32}), "app")
    refused(mutate({"app": APP_ISSUER}), "app", "iss URL app")
    refused(mutate({"app": None}), "claims", "missing app")
    bad_app = tool_claims()
    bad_app["app"] = "not-an-app-key"
    with pytest.raises(verify.VerifyError) as caught:
        verify.verify_tool_token(
            sign_claims(ed, TYP_TOOL, bad_app),
            keyset,
            verify.ToolCallExpect(
                iss="agent-runtime:test",
                aud="tools-aud",
                app="not-an-app-key",
                scope="weather",
                arguments_json=ARGS,
            ),
            NOW,
        )
    assert caught.value.rule == "app"
    bad_scope = tool_claims()
    bad_scope["scope"] = "forecast"
    with pytest.raises(verify.VerifyError) as caught:
        verify.verify_tool_token(
            sign_claims(ed, TYP_TOOL, bad_scope),
            keyset,
            tool_expect("forecast"),
            NOW,
        )
    assert caught.value.rule == "act"
    refused(mutate({"scope": "search"}), "scope")
    refused(
        mutate({"args": digest.action_hash("app/weather", b'{"city":"Paris"}')}),
        "args",
    )
    refused(mutate({"args": "not-a-digest"}), "args")
    refused(mutate({"args": None}), "claims")
    refused(
        mutate({"act": {"kind": "runtime", "name": "agent-runtime", "hash": ""}}),
        "act",
    )
    refused(
        mutate(
            {
                "act": {
                    "kind": "skill",
                    "name": "app/weather",
                    "hash": "sha256:" + "b" * 64,
                }
            }
        ),
        "act",
    )
    refused(mutate({"label": {"level": "secret", "compartments": []}}), "claims")
    refused(
        mutate({"label": {"level": "internal", "compartments": ["hr", "a"]}}),
        "claims",
    )
    refused(mutate({"nbf": NOW}), "claims")
    refused(mutate({"approval": ""}), "claims")
    refused(mutate({"mjti": None}), "claims")
    refused(mutate({"grant": "grn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"}), "claims")
    refused(mutate({"agent": "bad-agent"}), "claims")
    refused(mutate({"exp": NOW - 10}), "exp")
    refused(mutate({"iat": NOW + 61, "exp": NOW + 121}), "iat")

    changed = verify.ToolCallExpect(
        iss="agent-runtime:test",
        aud="tools-aud",
        app=APP,
        scope="weather",
        arguments_json=b'{"city":"Paris"}',
    )
    with pytest.raises(verify.VerifyError) as caught:
        verify.verify_tool_token(raw, keyset, changed, NOW)
    assert caught.value.rule == "args"


def list_claims() -> dict[str, object]:
    return {
        "iss": "agent-runtime:test",
        "aud": "tools-aud",
        "app": APP,
        "tenant": TENANT,
        "act": {"kind": "runtime", "name": "toolgw", "hash": ""},
        "scope": "tools/list",
        "jti": "list_jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3",
        "iat": NOW - 10,
        "exp": NOW + 50,
    }


def list_expect() -> verify.ToolListExpect:
    return verify.ToolListExpect(
        iss="agent-runtime:test",
        aud="tools-aud",
        app=APP,
        tenant=TENANT,
    )


def test_verify_list_token_rules() -> None:
    ed = EdFixture("ed-kid")
    keyset = ed.keys()
    raw = sign_claims(ed, TYP_LIST, list_claims())
    got = verify.verify_list_token(raw, keyset, list_expect(), NOW)
    assert got.act.name == "toolgw"
    assert got.scope == "tools/list"
    assert got.tenant == TENANT

    with pytest.raises(verify.VerifyError) as caught:
        verify.verify_list_token(
            sign_claims(ed, TYP_TOOL, list_claims()), keyset, list_expect(), NOW
        )
    assert caught.value.rule == "typ"

    def check(patch: dict[str, object], rule: str, name: str) -> None:
        data = list_claims()
        for key, value in patch.items():
            if value is None:
                data.pop(key, None)
            else:
                data[key] = value
        with pytest.raises(verify.VerifyError) as caught:
            verify.verify_list_token(
                sign_claims(ed, TYP_LIST, data), keyset, list_expect(), NOW
            )
        assert caught.value.rule == rule, name

    check({"scope": "tools/call"}, "scope", "scope")
    check(
        {"act": {"kind": "runtime", "name": "agent-runtime", "hash": ""}},
        "act",
        "act",
    )
    check({"sub": "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"}, "claims", "sub")
    check({"mjti": "jti_01JFQ7Z8K3M9X2C4V6B8N0P1R3"}, "claims", "mjti")
    check({"label": {"level": "internal", "compartments": []}}, "claims", "label")
    check({"args": "sha256:" + "a" * 64}, "claims", "args")
    check({"approval": "apv_01JFQ7Z8K3M9X2C4V6B8N0P1R3"}, "claims", "approval")
    check({"nbf": NOW}, "claims", "nbf")
    check({"iss": "agent-runtime:other"}, "iss", "iss")
    check({"aud": "other-aud"}, "aud", "aud")
    check({"tenant": "org_other"}, "claims", "tenant")
    check({"app": "ap_" + "0" * 32}, "app", "app")
    check({"app": APP_ISSUER}, "app", "iss URL app")
    check({"app": None}, "claims", "missing app")
    check({"exp": NOW - 10}, "exp", "expired")
    check({"iat": NOW + 61, "exp": NOW + 121}, "iat", "future iat")
    check({"exp": NOW - 10 + 61}, "exp", "lifetime")

    # Unknown/missing claims and a payload over the 2 KiB cap.
    data = list_claims()
    data["extra"] = True
    with pytest.raises(verify.VerifyError) as caught:
        verify.verify_list_token(
            sign_claims(ed, TYP_LIST, data), keyset, list_expect(), NOW
        )
    assert caught.value.rule == "claims"
    data = list_claims()
    data.pop("scope")
    with pytest.raises(verify.VerifyError) as caught:
        verify.verify_list_token(
            sign_claims(ed, TYP_LIST, data), keyset, list_expect(), NOW
        )
    assert caught.value.rule == "claims"
    big = list_claims()
    big["jti"] = "x" * 3000
    with pytest.raises(verify.VerifyError) as caught:
        verify.verify_list_token(
            sign_claims(ed, TYP_LIST, big), keyset, list_expect(), NOW
        )
    assert caught.value.rule == "format"
