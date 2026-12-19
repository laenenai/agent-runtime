"""Typed async and sync Connect clients for the app-runtime-v1 API.

The client signs message and watch tokens through the pure core in
``agent_runtime_sdk.core`` and supports the app's mTLS client certificate.
No secret (private key, token or presigned URL) is logged or placed in an
error string. GetRunStatus is not in the contract protos yet; it arrives
with the protos.
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from types import TracebackType
from typing import Any
from urllib.parse import urlsplit

from pyqwest import Client as PyqwestClient
from pyqwest import HTTPTransport
from pyqwest import SyncClient as PyqwestSyncClient
from pyqwest import SyncHTTPTransport

from agent_runtime_sdk.core import digest, objects
from agent_runtime_sdk.core.digest import (
    DigestMessage,
    FormField,
    InputEntry,
    Label,
    OutputGrant,
    ToolCall,
)
from agent_runtime_sdk.core.secret import SigningKey
from agent_runtime_sdk.gen.laenenai.agentruntime.threads.v1 import (
    threads_connect,
    threads_pb,
)
from agent_runtime_sdk.gen.laenenai.agentruntime.v1 import (
    runtime_connect,
    runtime_pb,
)

__all__ = [
    "Client",
    "AsyncClient",
    "ClientCertificate",
    "ClientError",
    "SendMessageRequest",
    "SyncClient",
]


class ClientError(ValueError):
    """A client configuration or request refusal; the rule names the failure."""

    def __init__(self, rule: str) -> None:
        self.rule = rule
        super().__init__(rule)


@dataclass(frozen=True, repr=False)
class ClientCertificate:
    """The app's mTLS client certificate and private key in PEM form."""

    cert_pem: bytes
    key_pem: bytes

    def __repr__(self) -> str:
        return "ClientCertificate()"

    def __str__(self) -> str:
        return self.__repr__()


@dataclass
class SendMessageRequest:
    """One SendMessage call, with the fields needed to sign its message token."""

    thread_id: str
    messages: Sequence[runtime_pb.Message] = field(default_factory=list)
    input_files: Sequence[runtime_pb.InputFile] = field(default_factory=list)
    continuation: threads_pb.Continuation | None = None
    output_grant: threads_pb.OutputGrant | None = None
    iss: str = ""
    aud: str = ""
    sub: str = ""
    tenant: str = ""
    settings_version: int = 0
    agent: str = ""
    grant: str = ""
    ctx: Mapping[str, str] | None = None
    lifetime_seconds: int = objects.MESSAGE_MAX_LIFETIME_SECONDS
    jti: str = ""
    now: int | None = None


def _base_url(base_url: str) -> str:
    if not isinstance(base_url, str) or base_url == "":
        raise ClientError("config")
    parsed = urlsplit(base_url)
    if (
        parsed.scheme not in ("http", "https")
        or parsed.hostname is None
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ClientError("config")
    return base_url.rstrip("/")


def _tls_kwargs(
    tls_ca_cert: bytes | None, client_certificate: ClientCertificate | None
) -> dict[str, Any]:
    kwargs: dict[str, Any] = {}
    if tls_ca_cert is not None:
        if not isinstance(tls_ca_cert, (bytes, bytearray)) or len(tls_ca_cert) == 0:
            raise ClientError("config")
        kwargs["tls_ca_cert"] = bytes(tls_ca_cert)
        kwargs["tls_include_system_certs"] = False
    else:
        kwargs["tls_include_system_certs"] = True
    if client_certificate is not None:
        if not isinstance(client_certificate, ClientCertificate):
            raise ClientError("config")
        if (
            not isinstance(client_certificate.cert_pem, bytes)
            or not isinstance(client_certificate.key_pem, bytes)
            or len(client_certificate.cert_pem) == 0
            or len(client_certificate.key_pem) == 0
        ):
            raise ClientError("config")
        kwargs["tls_cert"] = client_certificate.cert_pem
        kwargs["tls_key"] = client_certificate.key_pem
    return kwargs


def _digest_messages(
    messages: Sequence[runtime_pb.Message],
) -> list[DigestMessage]:
    return [
        DigestMessage(
            id=message.id,
            role=message.role,
            content=message.content,
            tool_calls=[
                ToolCall(
                    id=call.id,
                    name=call.name,
                    arguments_json=call.arguments_json,
                )
                for call in message.tool_calls
            ],
            tool_call_id=message.tool_call_id,
            label=message.label,
        )
        for message in messages
    ]


def _digest_inputs(
    files: Sequence[runtime_pb.InputFile],
) -> list[InputEntry]:
    entries: list[InputEntry] = []
    for item in files:
        entries.append(
            InputEntry(
                set="input",
                name=item.name,
                sha256=item.sha256,
                label=Label(
                    level=item.level,
                    compartments=sorted(set(item.compartments)),
                ),
            )
        )
    return entries


def _digest_output_grant(
    raw: threads_pb.OutputGrant | None,
) -> OutputGrant | None:
    if raw is None:
        return None
    expires = raw.expires
    if expires is None or expires.nanos != 0:
        raise ClientError("request")
    seen: set[str] = set()
    fields: list[FormField] = []
    for item in raw.fields:
        if item.name in seen:
            raise ClientError("request")
        seen.add(item.name)
        fields.append(FormField(name=item.name, value=item.value))
    return OutputGrant(
        url=raw.url,
        fields=fields,
        max_bytes=raw.max_bytes,
        expires_unix=expires.seconds,
        recipient=raw.recipient,
    )


def _proto_request(
    request: SendMessageRequest,
) -> threads_pb.SendMessageRequest:
    return threads_pb.SendMessageRequest(
        thread_id=request.thread_id,
        messages=list(request.messages),
        input_files=list(request.input_files),
        continuation=request.continuation,
        output_grant=request.output_grant,
    )


def _sign_message(signer: SigningKey, request: SendMessageRequest) -> str:
    if (
        request.iss == ""
        or request.aud == ""
        or request.sub == ""
        or request.tenant == ""
        or request.thread_id == ""
        or request.settings_version <= 0
    ):
        raise ClientError("request")
    if request.grant and not request.agent:
        raise ClientError("request")
    if (
        request.lifetime_seconds < 1
        or request.lifetime_seconds > objects.MESSAGE_MAX_LIFETIME_SECONDS
    ):
        raise ClientError("lifetime")
    now = request.now if request.now is not None else int(time.time())
    token = objects.MessageToken.new(
        request.iss,
        request.aud,
        request.sub,
        request.tenant,
        request.thread_id,
        request.settings_version,
        request.jti,
        now,
        _digest_messages(request.messages),
    )
    input_entries = _digest_inputs(request.input_files)
    if input_entries:
        token = token.with_inputs(input_entries)
    output_grant = _digest_output_grant(request.output_grant)
    if output_grant is not None:
        token = token.with_outputs(output_grant)
    if request.agent:
        token = token.with_agent(request.agent, request.grant or None)
    if request.ctx:
        token = token.with_ctx(request.ctx)
    if request.lifetime_seconds != objects.MESSAGE_MAX_LIFETIME_SECONDS:
        token = replace(token, exp=token.iat + request.lifetime_seconds)
    return token.sign(signer)


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class Client:
    """Asynchronous typed client for the app-runtime-v1 Connect API."""

    def __init__(
        self,
        base_url: str,
        *,
        tls_ca_cert: bytes | None = None,
        client_certificate: ClientCertificate | None = None,
        http_client: PyqwestClient | None = None,
        timeout_ms: int | None = None,
    ) -> None:
        url = _base_url(base_url)
        if http_client is not None and (
            tls_ca_cert is not None or client_certificate is not None
        ):
            raise ClientError("config")
        if timeout_ms is not None and timeout_ms <= 0:
            raise ClientError("config")
        self._owned_transport: HTTPTransport | None = None
        if http_client is None:
            transport = HTTPTransport(
                **_tls_kwargs(tls_ca_cert, client_certificate)
            )
            self._owned_transport = transport
            http_client = PyqwestClient(transport=transport)
        self._threads = threads_connect.ThreadServiceClient(
            url, http_client=http_client, timeout_ms=timeout_ms
        )
        self._runs = runtime_connect.RunServiceClient(
            url, http_client=http_client, timeout_ms=timeout_ms
        )

    async def __aenter__(self) -> Client:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._threads.close()
        await self._runs.close()
        if self._owned_transport is not None:
            await self._owned_transport.aclose()
            self._owned_transport = None

    async def create_thread(
        self, signed_settings: str
    ) -> threads_pb.CreateThreadResponse:
        if signed_settings == "":
            raise ClientError("request")
        return await self._threads.create_thread(
            threads_pb.CreateThreadRequest(settings=signed_settings)
        )

    async def create_thread_with_signer(
        self, signer: SigningKey, settings: objects.ThreadSettings
    ) -> threads_pb.CreateThreadResponse:
        return await self.create_thread(settings.sign(signer))

    async def send_message(
        self, signer: SigningKey, request: SendMessageRequest
    ) -> threads_pb.SendMessageResponse:
        token = _sign_message(signer, request)
        return await self.send_message_with_token(token, request)

    async def send_message_with_token(
        self, token: str, request: SendMessageRequest
    ) -> threads_pb.SendMessageResponse:
        if token == "":
            raise ClientError("request")
        return await self._threads.send_message(
            _proto_request(request), headers=_bearer(token)
        )

    def watch_run(
        self, watch_token: str, run_id: str, after_seq: int = 0
    ) -> AsyncIterator[runtime_pb.RunEvent]:
        if watch_token == "" or run_id == "" or after_seq < 0:
            raise ClientError("request")
        return self._runs.watch_run(
            runtime_pb.WatchRunRequest(run_id=run_id, after_seq=after_seq),
            headers=_bearer(watch_token),
        )

    def watch_run_with_signer(
        self, signer: SigningKey, watch: objects.WatchToken, after_seq: int = 0
    ) -> AsyncIterator[runtime_pb.RunEvent]:
        return self.watch_run(watch.sign(signer), watch.run, after_seq)

    async def list_models(self) -> threads_pb.ListModelsResponse:
        return await self._threads.list_models(threads_pb.ListModelsRequest())


AsyncClient = Client


class SyncClient:
    """Synchronous typed client for the app-runtime-v1 Connect API."""

    def __init__(
        self,
        base_url: str,
        *,
        tls_ca_cert: bytes | None = None,
        client_certificate: ClientCertificate | None = None,
        http_client: PyqwestSyncClient | None = None,
        timeout_ms: int | None = None,
    ) -> None:
        url = _base_url(base_url)
        if http_client is not None and (
            tls_ca_cert is not None or client_certificate is not None
        ):
            raise ClientError("config")
        if timeout_ms is not None and timeout_ms <= 0:
            raise ClientError("config")
        self._owned_transport: SyncHTTPTransport | None = None
        if http_client is None:
            transport = SyncHTTPTransport(
                **_tls_kwargs(tls_ca_cert, client_certificate)
            )
            self._owned_transport = transport
            http_client = PyqwestSyncClient(transport=transport)
        self._threads = threads_connect.ThreadServiceClientSync(
            url, http_client=http_client, timeout_ms=timeout_ms
        )
        self._runs = runtime_connect.RunServiceClientSync(
            url, http_client=http_client, timeout_ms=timeout_ms
        )

    def __enter__(self) -> SyncClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._threads.close()
        self._runs.close()
        if self._owned_transport is not None:
            self._owned_transport.close()
            self._owned_transport = None

    def create_thread(
        self, signed_settings: str
    ) -> threads_pb.CreateThreadResponse:
        if signed_settings == "":
            raise ClientError("request")
        return self._threads.create_thread(
            threads_pb.CreateThreadRequest(settings=signed_settings)
        )

    def create_thread_with_signer(
        self, signer: SigningKey, settings: objects.ThreadSettings
    ) -> threads_pb.CreateThreadResponse:
        return self.create_thread(settings.sign(signer))

    def send_message(
        self, signer: SigningKey, request: SendMessageRequest
    ) -> threads_pb.SendMessageResponse:
        token = _sign_message(signer, request)
        return self.send_message_with_token(token, request)

    def send_message_with_token(
        self, token: str, request: SendMessageRequest
    ) -> threads_pb.SendMessageResponse:
        if token == "":
            raise ClientError("request")
        return self._threads.send_message(
            _proto_request(request), headers=_bearer(token)
        )

    def watch_run(
        self, watch_token: str, run_id: str, after_seq: int = 0
    ) -> Iterator[runtime_pb.RunEvent]:
        if watch_token == "" or run_id == "" or after_seq < 0:
            raise ClientError("request")
        return self._runs.watch_run(
            runtime_pb.WatchRunRequest(run_id=run_id, after_seq=after_seq),
            headers=_bearer(watch_token),
        )

    def watch_run_with_signer(
        self, signer: SigningKey, watch: objects.WatchToken, after_seq: int = 0
    ) -> Iterator[runtime_pb.RunEvent]:
        return self.watch_run(watch.sign(signer), watch.run, after_seq)

    def list_models(self) -> threads_pb.ListModelsResponse:
        return self._threads.list_models(threads_pb.ListModelsRequest())
