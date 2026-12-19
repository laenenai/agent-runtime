"""Signed objects: builders, digests, lifetimes and the 2 KiB cap."""

from __future__ import annotations

import pytest

from agent_runtime_sdk.core import digest, jws, objects, secret
from agent_runtime_sdk.core.digest import (
    DigestMessage,
    FormField,
    InputEntry,
    Label,
    OutputGrant,
)
from helpers import decode_payload

ISSUER = "https://app.example"
DEPLOYMENT = "agent-runtime:test"
TENANT = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
OWNER = "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
THREAD = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
SPACE = "spc_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
RUN = "run_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
APPROVAL = "apr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
AGENT = "agt_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
GRANT = "grn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
CTX_VALUE = "prj_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
NOW = 1_700_000_000


def make_key() -> secret.SigningKey:
    return secret.SigningKey.generate("app-test")


def sample_messages() -> list[DigestMessage]:
    return [
        DigestMessage(
            id="m1",
            role="user",
            content="hello",
            tool_calls=[],
            tool_call_id="",
            label="",
        )
    ]


def test_message_token_within_2kib() -> None:
    key = make_key()
    messages = sample_messages()
    inputs = [
        InputEntry(
            set="input",
            name="brief.txt",
            sha256="a" * 64,
            label=Label(level="public", compartments=[]),
        )
    ]
    grant = OutputGrant(
        url="https://storage.example/upload",
        fields=[FormField(name="key", value="out/${filename}")],
        max_bytes=1024,
        expires_unix=NOW + 600,
        recipient="age1example",
    )
    ctx = {
        "k00": CTX_VALUE,
        "k01": OWNER,
        "k02": TENANT,
        "k03": SPACE,
        "k04": AGENT,
        "k05": GRANT,
    }
    token = (
        objects.MessageToken.new(
            ISSUER,
            DEPLOYMENT,
            OWNER,
            TENANT,
            THREAD,
            12,
            "",
            NOW,
            messages,
        )
        .with_inputs(inputs)
        .with_outputs(grant)
        .with_agent(AGENT, GRANT)
        .with_ctx(ctx)
    )
    assert token.jti != ""
    assert token.iat == NOW and token.exp == NOW + 900
    assert token.messages == digest.messages_digest(messages)
    assert token.inputs == digest.inputs_digest(inputs)
    assert token.outputs == digest.outputs_digest(grant)
    raw = token.sign(key)
    assert len(raw.encode("utf-8")) <= objects.MAX_TOKEN_BYTES
    verified = jws.verify_compact(raw, key.jwks(), "ES256", objects.TYP_MESSAGE)
    assert verified.payload == objects.serialize_payload(token)

    too_long = objects.MessageToken.new(
        ISSUER, DEPLOYMENT, OWNER, TENANT, THREAD, 12, "jti", NOW, messages
    )
    too_long.exp = too_long.iat + 901
    with pytest.raises(objects.ObjectError) as caught:
        too_long.sign(key)
    assert caught.value.rule == "lifetime"

    no_life = objects.MessageToken.new(
        ISSUER, DEPLOYMENT, OWNER, TENANT, THREAD, 12, "jti", NOW, messages
    )
    no_life.exp = no_life.iat
    with pytest.raises(objects.ObjectError) as caught:
        no_life.sign(key)
    assert caught.value.rule == "lifetime"

    # An oversized payload is refused by the 2 KiB cap.
    big_ctx = {f"k{i:02d}": "a" * 128 for i in range(16)}
    oversized = objects.MessageToken.new(
        ISSUER, DEPLOYMENT, OWNER, TENANT, THREAD, 12, "jti", NOW, messages
    ).with_ctx(big_ctx)
    with pytest.raises(objects.ObjectError) as caught:
        oversized.sign(key)
    assert caught.value.rule == "too_large"

    no_outputs = objects.MessageToken.new(
        ISSUER, DEPLOYMENT, OWNER, TENANT, THREAD, 12, "jti", NOW, messages
    )
    assert no_outputs.inputs is None and no_outputs.outputs is None
    assert objects.MessageToken.new(
        ISSUER, DEPLOYMENT, OWNER, TENANT, THREAD, 12, "jti", NOW, messages
    ).with_inputs([]).inputs is None


def test_commands_carry_no_nbf() -> None:
    key = make_key()
    approval = objects.ApprovalCommand.new(
        ISSUER,
        DEPLOYMENT,
        TENANT,
        THREAD,
        "msg_1",
        RUN,
        APPROVAL,
        "sha256:" + "a" * 64,
        OWNER,
        "approve",
        "apv_jti_1",
        NOW,
    )
    raw = approval.sign(key)
    claims = decode_payload(raw)
    assert "nbf" not in claims
    assert claims["exp"] == NOW + 300
    assert claims["confirmation"] == ""

    control = objects.ControlCommand.new(
        ISSUER,
        DEPLOYMENT,
        TENANT,
        "stop",
        objects.ControlTarget(kind="skill", name="org/assistant"),
        "policy",
        1,
        NOW,
        "ctl_jti_1",
        NOW,
    ).with_duration_seconds(60)
    raw = control.sign(key)
    claims = decode_payload(raw)
    assert "nbf" not in claims
    assert claims["exp"] == NOW + 300
    assert claims["duration_seconds"] == 60

    for kind, mutate in [
        (approval, lambda o: setattr(o, "exp", o.iat + 301)),
        (control, lambda o: setattr(o, "exp", o.iat + 301)),
    ]:
        mutate(kind)
        with pytest.raises(objects.ObjectError) as caught:
            kind.sign(key)
        assert caught.value.rule == "lifetime"


def test_settings_approval_control_watch_builders() -> None:
    key = make_key()
    settings = objects.ThreadSettings.new(
        ISSUER,
        DEPLOYMENT,
        NOW,
        THREAD,
        TENANT,
        OWNER,
        1,
        Label(level="confidential", compartments=["hr"]),
        objects.Limits(
            model_calls=5,
            seconds=60,
            max_approvals_per_run=1,
            max_run_seconds=120,
        ),
        30,
        60,
        objects.ModelPolicy(allowed_classes=["MODEL_CLASS_LOCAL"], allowed_models=[]),
    ).with_space(SPACE).with_ctx({"project": CTX_VALUE})
    raw = settings.sign(key)
    assert len(raw.encode("utf-8")) <= objects.MAX_SETTINGS_BYTES
    claims = decode_payload(raw)
    assert "exp" not in claims and "nbf" not in claims
    assert claims["space"] == SPACE
    assert claims["ceiling"] == {"level": "confidential", "compartments": ["hr"]}
    assert claims["settings_version"] == 1

    approval = objects.ApprovalCommand.new(
        ISSUER,
        DEPLOYMENT,
        TENANT,
        THREAD,
        "msg_1",
        RUN,
        APPROVAL,
        "sha256:" + "a" * 64,
        OWNER,
        "reject",
        "apv_jti_2",
        NOW,
    ).with_confirmation("delete report.md")
    claims = decode_payload(approval.sign(key))
    assert claims["decision"] == "reject"
    assert claims["confirmation"] == "delete report.md"

    watch = objects.WatchToken.new(ISSUER, DEPLOYMENT, TENANT, RUN, "watch_jti_1", NOW)
    claims = decode_payload(watch.sign(key))
    assert claims["exp"] == NOW + 60
    assert set(claims) == {"iss", "aud", "tenant", "run", "jti", "iat", "exp"}
    watch.exp = NOW + 61
    with pytest.raises(objects.ObjectError) as caught:
        watch.sign(key)
    assert caught.value.rule == "lifetime"

    # App-signed objects are ES256 only.
    ed_key = secret.SigningKey.generate_ed25519("ed")
    fresh_watch = objects.WatchToken.new(ISSUER, DEPLOYMENT, TENANT, RUN, "watch_jti_1", NOW)
    with pytest.raises(jws.JwsError) as caught:
        fresh_watch.sign(ed_key)
    assert caught.value.rule == "alg"
