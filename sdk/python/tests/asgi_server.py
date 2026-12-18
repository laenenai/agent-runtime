"""A tiny in-process HTTP/1.1 server for ASGI Connect apps in tests."""

from __future__ import annotations

import asyncio
import contextlib
import http
import ssl
import threading
from collections.abc import Awaitable, Callable, Mapping
from types import TracebackType
from typing import Any

Scope = dict[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class RoutingApp:
    """Routes HTTP requests to an ASGI app by path prefix."""

    def __init__(self, routes: Mapping[str, ASGIApp]) -> None:
        self._routes = dict(routes)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return
        path = str(scope["path"])
        for prefix, app in self._routes.items():
            if path.startswith(prefix):
                await app(scope, receive, send)
                return
        await send(
            {
                "type": "http.response.start",
                "status": 404,
                "headers": [(b"content-type", b"text/plain")],
            }
        )
        await send(
            {"type": "http.response.body", "body": b"not found", "more_body": False}
        )


class AsgiServer:
    """Runs an ASGI app on loopback in a background event-loop thread."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        ssl_context: ssl.SSLContext | None = None,
        host: str = "127.0.0.1",
    ) -> None:
        self._app = app
        self._ssl_context = ssl_context
        self._host = host
        self._loop = asyncio.new_event_loop()
        self._server: asyncio.AbstractServer | None = None
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._ready = threading.Event()
        self._error: BaseException | None = None
        self._port = 0

    @property
    def url(self) -> str:
        scheme = "https" if self._ssl_context is not None else "http"
        return f"{scheme}://{self._host}:{self._port}"

    def __enter__(self) -> AsgiServer:
        self._thread.start()
        if not self._ready.wait(timeout=10):
            raise RuntimeError("ASGI test server did not start")
        if self._error is not None:
            raise self._error
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        if not self._thread.is_alive():
            return

        def stop() -> None:
            if self._server is not None:
                self._server.close()
            self._loop.stop()

        self._loop.call_soon_threadsafe(stop)
        self._thread.join(timeout=10)

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_until_complete(self._start())
            self._ready.set()
            self._loop.run_forever()
        except BaseException as exc:  # pragma: no cover - surfaced by __enter__
            self._error = exc
            self._ready.set()
        finally:
            self._loop.run_until_complete(self._loop.shutdown_asyncgens())
            self._loop.close()

    async def _start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle, self._host, 0, ssl=self._ssl_context
        )
        sockets = self._server.sockets
        assert sockets is not None
        self._port = int(sockets[0].getsockname()[1])

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            await self._serve(reader, writer)
        except Exception:
            if not writer.is_closing():
                writer.write(
                    b"HTTP/1.1 500 Internal Server Error\r\n"
                    b"content-length: 0\r\nconnection: close\r\n\r\n"
                )
                with contextlib.suppress(Exception):
                    await writer.drain()
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def _serve(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
        lines = raw.decode("latin-1").split("\r\n")
        method, target, _version = lines[0].split(" ", 2)
        headers: list[tuple[bytes, bytes]] = []
        header_map: dict[str, str] = {}
        for line in lines[1:]:
            if not line:
                continue
            key, value = line.split(":", 1)
            lower = key.strip().lower()
            stripped = value.strip()
            headers.append((lower.encode("latin-1"), stripped.encode("latin-1")))
            header_map[lower] = stripped
        body = await self._read_body(reader, header_map)
        path, _, query = target.partition("?")
        scope: Scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "https" if self._ssl_context is not None else "http",
            "path": path,
            "raw_path": path.encode("latin-1"),
            "query_string": query.encode("latin-1"),
            "root_path": "",
            "headers": headers,
            "server": (self._host, self._port),
            "client": ("127.0.0.1", 0),
            "state": {},
        }
        body_sent = False

        async def receive() -> Message:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            await asyncio.Event().wait()
            raise AssertionError("unreachable")

        started = False
        finished = False

        async def send(message: Message) -> None:
            nonlocal started, finished
            if message["type"] == "http.response.start":
                status = int(message["status"])
                response_headers = list(message.get("headers", []))
                reason = http.HTTPStatus(status).phrase
                head = f"HTTP/1.1 {status} {reason}\r\n".encode("ascii")
                for name, value in response_headers:
                    lower = bytes(name).lower()
                    if lower in (b"content-length", b"transfer-encoding", b"connection"):
                        continue
                    head += bytes(name) + b": " + bytes(value) + b"\r\n"
                head += b"transfer-encoding: chunked\r\nconnection: close\r\n\r\n"
                writer.write(head)
                started = True
            elif message["type"] == "http.response.body":
                if not started:
                    raise RuntimeError("body before response.start")
                data = bytes(message.get("body", b""))
                more = bool(message.get("more_body", False))
                if data:
                    writer.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
                if not more:
                    writer.write(b"0\r\n\r\n")
                    finished = True
                await writer.drain()

        await self._app(scope, receive, send)
        if not finished:
            raise RuntimeError("ASGI app returned without finishing the response")

    async def _read_body(
        self, reader: asyncio.StreamReader, headers: Mapping[str, str]
    ) -> bytes:
        transfer = headers.get("transfer-encoding", "").lower()
        if "chunked" in transfer:
            chunks: list[bytes] = []
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=5)
                size = int(line.split(b";", 1)[0].strip(), 16)
                if size == 0:
                    while True:
                        trailer = await asyncio.wait_for(
                            reader.readline(), timeout=5
                        )
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    break
                data = await asyncio.wait_for(reader.readexactly(size), timeout=5)
                chunks.append(data)
                await asyncio.wait_for(reader.readexactly(2), timeout=5)
            return b"".join(chunks)
        length = headers.get("content-length")
        if length is None:
            return b""
        return await asyncio.wait_for(reader.readexactly(int(length)), timeout=5)
