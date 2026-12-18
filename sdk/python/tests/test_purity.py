"""The core is I/O-free and depends only on cryptography."""

from __future__ import annotations

import ast
import importlib.metadata
import re
import sys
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
    "google",
}

ALLOWED_EXTRA_DEPENDENCIES = {"connectrpc", "protobuf-py"}


def _requirement_name(requirement: str) -> str:
    return re.split(r"[<>=!~;\s\[]", requirement, maxsplit=1)[0].strip()


def _normalize_distribution(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _extra_import_owners(root: Path) -> set[str]:
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    extras = pyproject["project"]["optional-dependencies"]
    pending = [
        _normalize_distribution(_requirement_name(dep))
        for group in extras.values()
        for dep in group
    ]
    seen: set[str] = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        for requirement in importlib.metadata.requires(name) or []:
            dependency = _normalize_distribution(_requirement_name(requirement))
            if dependency not in seen:
                pending.append(dependency)
    return seen


def _imported_top_level_modules(directory: Path) -> dict[str, set[str]]:
    imported: dict[str, set[str]] = {}
    for path in sorted(directory.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level or node.module is None:
                    continue
                names = [node.module]
            else:
                continue
            for name in names:
                top = name.split(".")[0]
                imported.setdefault(top, set()).add(str(path.relative_to(directory)))
    return imported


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
        names = {_requirement_name(dep) for dep in group}
        assert names == ALLOWED_EXTRA_DEPENDENCIES, names
        assert all("==" in dep for dep in group), group


def test_generated_imports_declared() -> None:
    root = Path(__file__).parent.parent
    generated = root / "src" / "agent_runtime_sdk" / "gen"
    allowed_owners = _extra_import_owners(root)
    module_owners = importlib.metadata.packages_distributions()
    imported = _imported_top_level_modules(generated)
    assert imported
    for module, files in sorted(imported.items()):
        if module in sys.stdlib_module_names:
            continue
        owners = {
            _normalize_distribution(owner)
            for owner in module_owners.get(module, [])
        }
        assert owners, f"{module} is not provided by any installed distribution"
        assert owners & allowed_owners, (
            f"generated files {sorted(files)} import {module}, provided by "
            f"{sorted(owners)}, which no declared extra depends on"
        )
