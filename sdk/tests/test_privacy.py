"""GuardTrellis sends nothing anywhere (WS1.7): no network code in the SDK, and the
no-telemetry statement in docs/privacy.md lists exactly what is stored locally."""

from __future__ import annotations

import ast
import io
import re
import tokenize
from pathlib import Path

import pytest

from guardtrellis import audit

SDK = Path(__file__).resolve().parents[1]
SOURCE = SDK / "src" / "guardtrellis"
PRIVACY = SDK.parent / "docs" / "privacy.md"

# Files (relative to src/guardtrellis) allowed to use a network API, each with its reason.
# Empty: the SDK has no network code. An entry here is a change to docs/privacy.md too.
NETWORK_ALLOWLIST: dict[str, str] = {}

# Modules whose only purpose is talking over a network.
NETWORK_MODULES = frozenset(
    {
        "aiohttp",
        "asyncssh",
        "ftplib",
        "grpc",
        "http",
        "httpx",
        "httpx2",
        "imaplib",
        "nntplib",
        "paramiko",
        "poplib",
        "requests",
        "smtplib",
        "socket",
        "socketserver",
        "ssl",
        "telnetlib",
        "urllib",
        "urllib3",
        "webbrowser",
        "websocket",
        "websockets",
        "xmlrpc",
    }
)
# Calls that open a connection without importing one of the modules above by name.
NETWORK_CALLS = frozenset(
    {
        "create_connection",
        "create_datagram_endpoint",
        "create_server",
        "create_unix_connection",
        "getaddrinfo",
        "open_connection",
        "open_unix_connection",
        "sock_connect",
        "start_server",
        "start_unix_server",
        "urlopen",
    }
)
# The names the plan lists, also caught as bare tokens wherever code (not prose) says them.
GREP_NAMES = frozenset({"socket", "urllib", "requests", "httpx"})
_MODULE_PATH = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*")


def _is_network_module(name: str) -> bool:
    return name.split(".", 1)[0] in NETWORK_MODULES


def _docstrings(tree: ast.AST) -> set[int]:
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                ids.add(id(body[0].value))
    return ids


def network_uses(source: str) -> list[str]:
    """Each use of a network API in ``source``, as "line N: what"."""
    uses: list[str] = []
    tree = ast.parse(source)
    docstrings = _docstrings(tree)
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Import):
            uses += [
                f"line {line}: import {a.name}" for a in node.names if _is_network_module(a.name)
            ]
        elif isinstance(node, ast.ImportFrom) and node.module and _is_network_module(node.module):
            uses.append(f"line {line}: from {node.module} import")
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
            if name in {"__import__", "import_module"} and node.args:
                first = node.args[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    if _is_network_module(first.value):
                        uses.append(f"line {line}: dynamic import of {first.value}")
        elif isinstance(node, ast.Attribute) and node.attr in NETWORK_CALLS:
            uses.append(f"line {line}: .{node.attr}")
        elif isinstance(node, ast.Name) and node.id in NETWORK_CALLS:
            uses.append(f"line {line}: {node.id}")
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in docstrings
            and _MODULE_PATH.fullmatch(node.value)
            and _is_network_module(node.value)
        ):
            uses.append(f"line {line}: module name {node.value!r} in a string")
    # The grep: bare names in code tokens, so prose in comments and docstrings is not code.
    tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    for index, token in enumerate(tokens):
        if token.type != tokenize.NAME:
            continue
        following = tokens[index + 1 : index + 3]
        dotted_client = (
            token.string == "http"
            and len(following) == 2
            and following[0].string == "."
            and following[1].string == "client"
        )
        if token.string in GREP_NAMES or dotted_client:
            uses.append(f"line {token.start[0]}: name {token.string}")
    return sorted(set(uses))


def _sources() -> list[Path]:
    return sorted(SOURCE.rglob("*.py"))


def test_the_sdk_has_no_network_code_outside_the_allowlist() -> None:
    sources = _sources()
    assert len(sources) > 10
    found = {}
    for path in sources:
        relative = path.relative_to(SOURCE).as_posix()
        uses = network_uses(path.read_text(encoding="utf-8"))
        if uses and relative not in NETWORK_ALLOWLIST:
            found[relative] = uses
    assert found == {}, "network APIs in the SDK; see docs/privacy.md before allowlisting"


def test_every_allowlisted_file_still_needs_its_entry() -> None:
    for relative, reason in NETWORK_ALLOWLIST.items():
        assert reason
        path = SOURCE / relative
        assert path.is_file(), f"stale allowlist entry {relative}"
        assert network_uses(path.read_text(encoding="utf-8")), f"stale allowlist entry {relative}"


@pytest.mark.parametrize(
    "planted",
    [
        "import socket",
        "import urllib.request",
        "from urllib.request import urlopen",
        "import http.client",
        "from http import client",
        "import requests",
        "import httpx as h",
        "from httpx2 import Client",
        "import ssl",
        "import importlib\nimportlib.import_module('socket')",
        "mod = __import__('requests')",
        "import sys\nsys.modules['socket']",
        "import asyncio\nasyncio.open_connection('h', 1)",
        "loop.create_connection(lambda: None, 'h', 1)",
        "requests = load()\nrequests.get('x')",
        "def f(socket): return socket",
        "x = http.client",
    ],
)
def test_the_check_catches_a_planted_network_use(planted: str) -> None:
    assert network_uses(planted)


@pytest.mark.parametrize(
    "harmless",
    [
        '"""Talks about socket, urllib, requests and httpx in prose."""',
        "# import socket would be wrong here",
        "def f():\n    'Docstrings may say http.client.'\n    return 1",
        "pattern = r'https?://[^/]+'",
        "message = 'requests per second'",
        "scheme = 'https'",
    ],
)
def test_the_check_ignores_prose(harmless: str) -> None:
    assert network_uses(harmless) == []


# --- The no-telemetry statement ----------------------------------------------------------


@pytest.fixture(scope="module")
def privacy() -> str:
    return PRIVACY.read_text(encoding="utf-8")


def test_the_statement_says_nothing_is_sent(privacy: str) -> None:
    assert privacy.startswith("# Privacy")
    assert "sends nothing" in privacy
    for word in ("telemetry", "analytics", "crash report", "update check"):
        assert word in privacy


def test_the_statement_lists_every_location(privacy: str) -> None:
    for location in (
        "~/.local/state/guardtrellis/audit.jsonl",
        "$XDG_STATE_HOME/guardtrellis/audit.jsonl",
        "~/Library/Logs/GuardTrellis/audit.jsonl",
        r"%LOCALAPPDATA%\GuardTrellis\logs\audit.jsonl",
    ):
        assert location in privacy
    for name in ("audit.jsonl.1", "audit.jsonl.5", "audit.jsonl.lock"):
        assert name in privacy


def test_the_statement_lists_every_field_and_outcome(privacy: str) -> None:
    for field in audit.FIELDS:
        assert f"`{field}`" in privacy
    for outcome in audit.OUTCOMES:
        assert f"`{outcome}`" in privacy
    assert "5 MB" in privacy and "0700" in privacy and "0600" in privacy


def test_the_statement_says_how_to_delete(privacy: str) -> None:
    assert "rm -rf ~/.local/state/guardtrellis" in privacy
    assert "rm -rf ~/Library/Logs/GuardTrellis" in privacy
    assert r'Remove-Item -Recurse -Force "$env:LOCALAPPDATA\GuardTrellis\logs"' in privacy
    assert "enabled=False" in privacy
