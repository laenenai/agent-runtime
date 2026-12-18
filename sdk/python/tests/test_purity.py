"""The core is I/O-free and depends only on cryptography."""

from __future__ import annotations

import ast
import tomllib
from pathlib import Path

BANNED = {
    "asyncio",
    "socket",
    "ssl",
    "http",
    "urllib",
    "http.client",
    "requests",
    "httpx",
    "aiohttp",
    "anyio",
    "trio",
    "ftplib",
    "smtplib",
    "telnetlib",
    "xmlrpc",
    "subprocess",
    "websockets",
    "grpc",
    "connectrpc",
    "protobuf",
}


def test_core_has_no_io() -> None:
    root = Path(__file__).parent.parent
    core = root / "src" / "agent_runtime_sdk" / "core"
    files = sorted(core.glob("*.py"))
    assert files
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"open", "exec", "eval"}, (
                    f"{path}: calls {node.func.id}"
                )
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    continue
                names = [node.module or ""]
            else:
                continue
            for name in names:
                top = name.split(".")[0]
                full = ".".join(name.split(".")[:2])
                assert top not in BANNED and full not in BANNED, f"{path}: imports {name}"

    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    deps = pyproject["project"]["dependencies"]
    assert deps
    assert all(dep.startswith("cryptography") for dep in deps), deps
    extras = pyproject["project"]["optional-dependencies"]
    assert "client" in extras and "server" in extras
    for group in extras.values():
        assert all(dep.split(">=")[0].split("<")[0] in {"connectrpc", "protobuf"} for dep in group)
