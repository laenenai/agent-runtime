"""Generated types and the typed Connect client."""

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import ssl
import subprocess
import tempfile
from collections.abc import AsyncIterator, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from agent_runtime_sdk import client
from agent_runtime_sdk.core import digest, jws, objects, secret
from agent_runtime_sdk.gen.laenenai.agentruntime.threads.v1 import (
    threads_connect,
    threads_pb,
)
from agent_runtime_sdk.gen.laenenai.agentruntime.v1 import (
    runtime_connect,
    runtime_pb,
)
from asgi_server import AsgiServer, RoutingApp
from helpers import decode_payload

ISSUER = "https://app.example"
DEPLOYMENT = "agent-runtime:test"
SUBJECT = "idn_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
TENANT = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
THREAD = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
RUN = "run_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
SETTINGS_VERSION = 3
NOW = 1_700_000_000


@dataclass
class CapturedSend:
    request: threads_pb.SendMessageRequest | None = None
    authorization: str = ""


@dataclass
class CapturedWatch:
    run_id: str = ""
    after_seq: int = 0
    authorization: str = ""


@dataclass
class ThreadService:
    captured: CapturedSend = field(default_factory=CapturedSend)
    models: threads_pb.ListModelsResponse | None = None
    create_response: threads_pb.CreateThreadResponse | None = None

    async def create_thread(
        self,
        request: threads_pb.CreateThreadRequest,
        ctx: Any,
    ) -> threads_pb.CreateThreadResponse:
        del ctx
        if self.create_response is not None:
            return self.create_response
        return threads_pb.CreateThreadResponse(
            thread_id=request.settings, settings_version=1
        )

    async def update_thread_settings(
        self, request: threads_pb.UpdateThreadSettingsRequest, ctx: Any
    ) -> threads_pb.UpdateThreadSettingsResponse:
        del request, ctx
        return threads_pb.UpdateThreadSettingsResponse(settings_version=2)

    async def list_models(
        self, request: threads_pb.ListModelsRequest, ctx: Any
    ) -> threads_pb.ListModelsResponse:
        del request, ctx
        assert self.models is not None
        return self.models

    async def send_message(
        self, request: threads_pb.SendMessageRequest, ctx: Any
    ) -> threads_pb.SendMessageResponse:
        clone = threads_pb.SendMessageRequest.from_binary(request.to_binary())
        self.captured.request = clone
        self.captured.authorization = ctx.request_headers.get("authorization", "")
        return threads_pb.SendMessageResponse(run_id="run_1")

    async def shred_thread(
        self, request: threads_pb.ShredThreadRequest, ctx: Any
    ) -> threads_pb.ShredThreadResponse:
        del request, ctx
        return threads_pb.ShredThreadResponse(state="shredded")

    async def shred_run(
        self, request: threads_pb.ShredRunRequest, ctx: Any
    ) -> threads_pb.ShredRunResponse:
        del request, ctx
        return threads_pb.ShredRunResponse(state="shredded")


@dataclass
class RunService:
    captured: CapturedWatch = field(default_factory=CapturedWatch)
    events: Sequence[runtime_pb.RunEvent] = field(default_factory=list)

    async def watch_run(
        self, request: runtime_pb.WatchRunRequest, ctx: Any
    ) -> AsyncIterator[runtime_pb.RunEvent]:
        self.captured.run_id = request.run_id
        self.captured.after_seq = request.after_seq
        self.captured.authorization = ctx.request_headers.get("authorization", "")
        for event in self.events:
            yield event

    async def cancel_run(
        self, request: runtime_pb.CancelRunRequest, ctx: Any
    ) -> runtime_pb.CancelRunResponse:
        del request, ctx
        return runtime_pb.CancelRunResponse()

    async def approve(
        self, request: runtime_pb.ApproveRequest, ctx: Any
    ) -> runtime_pb.ApproveResponse:
        del request, ctx
        return runtime_pb.ApproveResponse()

    async def get_run_status(
        self, request: runtime_pb.GetRunStatusRequest, ctx: Any
    ) -> runtime_pb.GetRunStatusResponse:
        del request, ctx
        return runtime_pb.GetRunStatusResponse()


def routing_app(threads: ThreadService, runs: RunService) -> RoutingApp:
    return RoutingApp(
        {
            "/laenenai.agentruntime.threads.v1.ThreadService/": (
                threads_connect.ThreadServiceASGIApplication(threads)
            ),
            "/laenenai.agentruntime.v1.RunService/": (
                runtime_connect.RunServiceASGIApplication(runs)
            ),
        }
    )


def _pem_cert(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _pem_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _leaf(
    ca_cert: x509.Certificate,
    ca_key: ec.EllipticCurvePrivateKey,
    usage: x509.ObjectIdentifier,
    *,
    server: bool,
) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            True,
        )
        .add_extension(x509.ExtendedKeyUsage([usage]), False)
    )
    if server:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.DNSName("localhost"),
                ]
            ),
            False,
        )
    cert = builder.sign(ca_key, hashes.SHA256())
    return _pem_cert(cert), _pem_key(key)


@contextmanager
def mtls_contexts() -> Iterator[tuple[ssl.SSLContext, bytes, bytes, bytes]]:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-ca")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-ca")]))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    server_cert, server_key = _leaf(
        ca_cert, ca_key, ExtendedKeyUsageOID.SERVER_AUTH, server=True
    )
    client_cert, client_key = _leaf(
        ca_cert, ca_key, ExtendedKeyUsageOID.CLIENT_AUTH, server=False
    )
    ca_pem = _pem_cert(ca_cert)
    with tempfile.TemporaryDirectory() as tmp:
        cert_path = Path(tmp) / "server.pem"
        key_path = Path(tmp) / "server.key"
        cert_path.write_bytes(server_cert)
        key_path.write_bytes(server_key)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(cert_path), str(key_path))
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cadata=ca_pem.decode("ascii"))
        ctx.set_alpn_protocols(["http/1.1"])
        yield ctx, ca_pem, client_cert, client_key


def make_signer() -> secret.SigningKey:
    return secret.SigningKey.generate("app-signing-kid")


def test_generated_matches_contract() -> None:
    root = Path(__file__).resolve().parents[3]
    with tempfile.TemporaryDirectory() as tmp:
        result = subprocess.run(
            [
                "buf",
                "generate",
                "docs/contracts/app-runtime-v1",
                "--template",
                "buf.gen.sdk-python.yaml",
                "-o",
                tmp,
            ],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        generated = Path(tmp) / "sdk/python/src/agent_runtime_sdk/gen"
        committed = root / "sdk/python/src/agent_runtime_sdk/gen"

        def files(directory: Path) -> dict[Path, bytes]:
            if not directory.exists():
                return {}
            out: dict[Path, bytes] = {}
            for path in directory.rglob("*"):
                if not path.is_file():
                    continue
                if "__pycache__" in path.parts or path.suffix == ".pyc":
                    continue
                out[path.relative_to(directory)] = path.read_bytes()
            return out

        want = files(generated)
        got = files(committed)
        assert want, "buf generate produced no files"
        missing = sorted(str(rel) for rel in want if rel not in got)
        extra = sorted(str(rel) for rel in got if rel not in want)
        assert not missing, f"missing committed generated files: {missing}"
        assert not extra, f"unexpected committed generated files: {extra}"
        for rel, data in want.items():
            assert got[rel] == data, (
                f"committed {rel} differs from buf generate output; "
                "run buf generate with buf.gen.sdk-python.yaml"
            )


def sample_messages() -> list[runtime_pb.Message]:
    return [
        runtime_pb.Message(
            id="m1",
            role="assistant",
            content="calling a tool",
            tool_calls=[
                runtime_pb.ToolCall(
                    id="call_1",
                    name="write_file",
                    arguments_json='{"path":"report.md"}',
                )
            ],
        ),
        runtime_pb.Message(
            id="m2",
            role="tool",
            content="ok",
            tool_call_id="call_1",
            label="internal",
        ),
        runtime_pb.Message(id="m3", role="user", content="and now summarise"),
    ]


def test_send_message_signs_digests() -> None:
    signer = make_signer()
    threads = ThreadService()
    runs = RunService()
    messages = sample_messages()
    input_files = [
        runtime_pb.InputFile(
            name="brief.txt",
            url="https://storage.example/brief",
            sha256="a" * 64,
            level="internal",
            compartments=["zeta", "alpha", "alpha"],
        )
    ]
    # Imported lazily so the generated types are the ones under test.
    from protobuf.wkt.google.protobuf.timestamp_pb import Timestamp

    recipient = "age1" + "q" * 58
    grant = threads_pb.OutputGrant(
        url="https://storage.example/upload",
        fields=[threads_pb.FormField(name="key", value="out/${filename}")],
        max_bytes=1024,
        expires=Timestamp(seconds=NOW + 600),
        recipient=recipient,
    )

    async def run() -> None:
        with AsgiServer(routing_app(threads, runs)) as server:
            async with client.Client(server.url) as c:
                res = await c.send_message(
                    signer,
                    client.SendMessageRequest(
                        thread_id=THREAD,
                        messages=messages,
                        input_files=input_files,
                        output_grant=grant,
                        iss=ISSUER,
                        aud=DEPLOYMENT,
                        sub=SUBJECT,
                        tenant=TENANT,
                        settings_version=SETTINGS_VERSION,
                        now=NOW,
                        jti="msg_jti_1",
                    ),
                )
        assert res.run_id == "run_1"

    asyncio.run(run())

    captured = threads.captured.request
    assert captured is not None
    assert captured.thread_id == THREAD
    assert len(captured.messages) == len(messages)
    for got, want in zip(captured.messages, messages, strict=True):
        assert got.id == want.id
        assert got.role == want.role
        assert got.content == want.content
        assert got.tool_call_id == want.tool_call_id
        assert got.label == want.label
        assert len(got.tool_calls) == len(want.tool_calls)
        for got_call, want_call in zip(got.tool_calls, want.tool_calls, strict=True):
            assert got_call.id == want_call.id
            assert got_call.name == want_call.name
            assert got_call.arguments_json == want_call.arguments_json
    assert len(captured.input_files) == 1
    assert captured.input_files[0].name == "brief.txt"
    assert captured.output_grant.url == grant.url

    assert threads.captured.authorization.startswith("Bearer ")
    token = threads.captured.authorization.removeprefix("Bearer ")
    verified = jws.verify_compact(
        token, signer.jwks(), jws.ALG_ES256, objects.TYP_MESSAGE
    )
    assert verified.header.kid == signer.kid
    claims = decode_payload(token)
    assert claims["iss"] == ISSUER
    assert claims["aud"] == DEPLOYMENT
    assert claims["sub"] == SUBJECT
    assert claims["tenant"] == TENANT
    assert claims["thread"] == THREAD
    assert claims["settings_version"] == SETTINGS_VERSION
    assert claims["jti"] == "msg_jti_1"
    assert claims["iat"] == NOW
    assert claims["exp"] == NOW + objects.MESSAGE_MAX_LIFETIME_SECONDS

    expected_messages = [
        digest.DigestMessage(
            id=m.id,
            role=m.role,
            content=m.content,
            tool_calls=[
                digest.ToolCall(
                    id=call.id, name=call.name, arguments_json=call.arguments_json
                )
                for call in m.tool_calls
            ],
            tool_call_id=m.tool_call_id,
            label=m.label,
        )
        for m in captured.messages
    ]
    expected_inputs = [
        digest.InputEntry(
            set="input",
            name=f.name,
            sha256=f.sha256,
            label=digest.Label(
                level=f.level, compartments=["alpha", "zeta"]
            ),
        )
        for f in captured.input_files
    ]
    assert captured.output_grant.expires is not None
    expected_grant = digest.OutputGrant(
        url=captured.output_grant.url,
        fields=[
            digest.FormField(name=f.name, value=f.value)
            for f in captured.output_grant.fields
        ],
        max_bytes=captured.output_grant.max_bytes,
        expires_unix=captured.output_grant.expires.seconds,
        recipient=captured.output_grant.recipient,
    )
    assert claims["messages"] == digest.messages_digest(expected_messages)
    assert claims["inputs"] == digest.inputs_digest(expected_inputs)
    assert claims["outputs"] == digest.outputs_digest(expected_grant)


def test_watch_run_streams_events() -> None:
    threads = ThreadService()
    events = [
        runtime_pb.RunEvent(
            seq=1,
            type="RUN_STARTED",
            step_id="step-1",
            attempt="1",
            payload_json='{"run_id":"run_1"}',
        ),
        runtime_pb.RunEvent(
            seq=2,
            type="TEXT_MESSAGE_CONTENT",
            step_id="step-1",
            attempt="1",
            payload_json='{"delta":"hello"}',
        ),
    ]
    runs = RunService(events=events)
    watch_token = "watch-token-value"

    async def run() -> list[runtime_pb.RunEvent]:
        with AsgiServer(routing_app(threads, runs)) as server:
            async with client.Client(server.url) as c:
                return [
                    event
                    async for event in c.watch_run(watch_token, RUN, after_seq=5)
                ]

    got = asyncio.run(run())
    assert [event.seq for event in got] == [1, 2]
    assert [event.type for event in got] == [
        "RUN_STARTED",
        "TEXT_MESSAGE_CONTENT",
    ]
    assert got[0].step_id == "step-1"
    assert got[0].attempt == "1"
    assert got[1].payload_json == '{"delta":"hello"}'
    assert runs.captured.run_id == RUN
    assert runs.captured.after_seq == 5
    assert runs.captured.authorization == f"Bearer {watch_token}"


def test_client_mtls_option() -> None:
    threads = ThreadService()
    runs = RunService()
    with mtls_contexts() as (ssl_ctx, ca_pem, client_cert, client_key):
        with AsgiServer(routing_app(threads, runs), ssl_context=ssl_ctx) as server:
            cert = client.ClientCertificate(
                cert_pem=client_cert, key_pem=client_key
            )
            assert repr(cert) == "ClientCertificate()"
            assert "BEGIN" not in repr(cert)
            assert "BEGIN" not in str(cert)

            async def with_cert() -> None:
                async with client.Client(
                    server.url,
                    tls_ca_cert=ca_pem,
                    client_certificate=cert,
                ) as c:
                    res = await c.create_thread("signed-settings")
                assert res.thread_id == "signed-settings"
                assert res.settings_version == 1

            asyncio.run(with_cert())

            with client.SyncClient(
                server.url,
                tls_ca_cert=ca_pem,
                client_certificate=client.ClientCertificate(
                    cert_pem=client_cert, key_pem=client_key
                ),
            ) as sync_client:
                sync_res = sync_client.create_thread("signed-settings")
            assert sync_res.thread_id == "signed-settings"

            async def without_cert() -> None:
                async with client.Client(server.url, tls_ca_cert=ca_pem) as c:
                    with pytest.raises(Exception):
                        await c.create_thread("signed-settings")

            asyncio.run(without_cert())

            with pytest.raises(client.ClientError) as caught:
                client.Client(
                    server.url,
                    tls_ca_cert=ca_pem,
                    client_certificate=client.ClientCertificate(
                        cert_pem=client_cert, key_pem=b""
                    ),
                )
            assert caught.value.rule == "config"

            with pytest.raises(client.ClientError) as caught:
                client.Client("https://user:secret-password@example.test")
            assert caught.value.rule == "config"
            assert "secret-password" not in str(caught.value)


def test_list_models() -> None:
    models = threads_pb.ListModelsResponse(
        models=[
            threads_pb.ModelInfo(
                name="fast",
                class_=threads_pb.ModelClass.LOCAL,
                context_window=8192,
                available=True,
            ),
            threads_pb.ModelInfo(
                name="smart",
                class_=threads_pb.ModelClass.PUBLIC,
                context_window=32768,
                available=False,
            ),
        ],
        default_model="fast",
        catalog_stale=False,
    )
    threads = ThreadService(models=models)
    runs = RunService()

    with AsgiServer(routing_app(threads, runs)) as server:
        async def run() -> threads_pb.ListModelsResponse:
            async with client.Client(server.url) as c:
                return await c.list_models()

        got = asyncio.run(run())
        with client.SyncClient(server.url) as sync_client:
            sync_got = sync_client.list_models()

    for response in (got, sync_got):
        assert response.default_model == "fast"
        assert response.catalog_stale is False
        assert [model.name for model in response.models] == ["fast", "smart"]
        assert [model.class_ for model in response.models] == [
            threads_pb.ModelClass.LOCAL,
            threads_pb.ModelClass.PUBLIC,
        ]
        assert [model.context_window for model in response.models] == [8192, 32768]
        assert [model.available for model in response.models] == [True, False]
