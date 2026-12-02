"""GuardTrellis sends nothing anywhere (WS1.7): no network or process code in the SDK, by
source scan and at run time, and the no-telemetry statement in docs/privacy.md lists exactly
what is stored locally and what these checks can and cannot show."""

from __future__ import annotations

import ast
import io
import json
import re
import subprocess
import sys
import textwrap
import tokenize
from collections import Counter
from pathlib import Path

import pytest

from guardtrellis import audit

SDK = Path(__file__).resolve().parents[1]
SOURCE = SDK / "src" / "guardtrellis"
PRIVACY = SDK.parent / "docs" / "privacy.md"

# Each allowed use, by (file relative to src/guardtrellis, use): how many, and why. A new use
# of the same kind in the same file fails the count. Any network entry here is a change to
# docs/privacy.md too.
ALLOWLIST: dict[tuple[str, str], tuple[int, str]] = {
    ("engine.py", "dynamic import: import_module"): (
        1,
        "imports guardtrellis.detectors.catalogue, this package's own module, by its fixed "
        "name, so the engine runs before detection lands",
    ),
}

# Modules that reach a network or another process, or load native code. A name matches the
# module, its submodules, and the same module inside another package (pip._vendor.requests).
FORBIDDEN_MODULES = frozenset(
    {
        "_ctypes",
        "_socket",
        "_ssl",
        "aiohttp",
        "asyncio.subprocess",
        "asyncssh",
        "cffi",
        "ctypes",
        "ftplib",
        "grpc",
        "http",
        "httpx",
        "httpx2",
        "imaplib",
        "logging.config",
        "logging.handlers",
        "multiprocessing.connection",
        "multiprocessing.managers",
        "nntplib",
        "paramiko",
        "poplib",
        "pty",
        "requests",
        "runpy",
        "smtplib",
        "socket",
        "socketserver",
        "ssl",
        "subprocess",
        "telnetlib",
        "urllib",
        "urllib3",
        "webbrowser",
        "websocket",
        "websockets",
        "xmlrpc",
    }
)
# Built-ins that run code given as data, by bare name (re.compile is an attribute: fine).
CODE_BUILTINS = frozenset({"exec", "eval", "compile", "breakpoint", "__builtins__"})
DYNAMIC_IMPORTS = frozenset(
    {
        "__import__",
        "import_module",
        "spec_from_file_location",
        "spec_from_loader",
        "module_from_spec",
        "exec_module",
        "load_module",
    }
)
# Calls that open a connection without importing one of the modules above by name.
CONNECTION_CALLS = frozenset(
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
# os functions that start another program.
OS_PROCESS = re.compile(r"system|popen|startfile|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?")
# The names the plan lists, also caught as bare tokens wherever code (not prose) says them.
GREP_NAMES = frozenset({"socket", "urllib", "requests", "httpx"})
_MODULE_PATH = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*")


def _forbidden_module(name: str) -> str | None:
    """The forbidden module ``name`` is, contains or vendors, if any."""
    parts = name.split(".")
    for start in range(len(parts)):
        for end in range(len(parts), start, -1):
            candidate = ".".join(parts[start:end])
            if candidate in FORBIDDEN_MODULES:
                return candidate
    return None


def _docstrings(tree: ast.AST) -> set[int]:
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                ids.add(id(body[0].value))
    return ids


def _os_aliases(tree: ast.AST) -> set[str]:
    aliases = {"os"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases |= {item.asname for item in node.names if item.name == "os" and item.asname}
    return aliases


def _called_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    return func.attr if isinstance(func, ast.Attribute) else ""


def network_uses(source: str) -> list[tuple[int, str]]:
    """Each use of a network, process, dynamic-import or code-running API in ``source``,
    as (line, what)."""
    uses: list[tuple[int, str]] = []
    tree = ast.parse(source)
    docstrings = _docstrings(tree)
    os_names = _os_aliases(tree)
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Import):
            for item in node.names:
                if found := _forbidden_module(item.name):
                    uses.append((line, f"import {found}"))
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for item in node.names:
                full = f"{module}.{item.name}" if module else item.name
                if found := _forbidden_module(full):
                    uses.append((line, f"import {found}"))
                elif module in os_names and OS_PROCESS.fullmatch(item.name):
                    uses.append((line, f"starts a process: os.{item.name}"))
        elif isinstance(node, ast.Call):
            name = _called_name(node)
            if name in DYNAMIC_IMPORTS:
                uses.append((line, f"dynamic import: {name}"))
            elif name in CONNECTION_CALLS:
                uses.append((line, f"connection call: {name}"))
            elif name == "getattr" and len(node.args) >= 2:
                attribute = node.args[1]
                if not (isinstance(attribute, ast.Constant) and isinstance(attribute.value, str)):
                    continue
                target = attribute.value
                if (
                    target in CODE_BUILTINS | DYNAMIC_IMPORTS | CONNECTION_CALLS
                    or OS_PROCESS.fullmatch(target)
                ):
                    uses.append((line, f"getattr of {target}"))
        elif isinstance(node, ast.Attribute):
            value = node.value
            if isinstance(value, ast.Name) and value.id in os_names:
                if OS_PROCESS.fullmatch(node.attr):
                    uses.append((line, f"starts a process: os.{node.attr}"))
            if node.attr == "__import__":
                uses.append((line, "dynamic import: __import__"))
            elif node.attr in {"exec", "eval"}:  # builtins.exec; compile is re.compile too
                uses.append((line, f"runs code: {node.attr}"))
        elif isinstance(node, ast.Name) and node.id in CODE_BUILTINS:
            uses.append((line, f"runs code: {node.id}"))
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in docstrings
            and _MODULE_PATH.fullmatch(node.value)
            and (found := _forbidden_module(node.value))
        ):
            uses.append((line, f"module name in a string: {found}"))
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
            uses.append((token.start[0], f"name {token.string}"))
    return sorted(set(uses))


def _sources() -> list[Path]:
    return sorted(SOURCE.rglob("*.py"))


def _violations() -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    seen: Counter[tuple[str, str]] = Counter()
    for path in _sources():
        relative = path.relative_to(SOURCE).as_posix()
        for line, what in network_uses(path.read_text(encoding="utf-8")):
            seen[(relative, what)] += 1
            if (relative, what) not in ALLOWLIST:
                found.setdefault(relative, []).append(f"line {line}: {what}")
    for key, (count, _) in ALLOWLIST.items():
        if seen[key] != count:
            found.setdefault(key[0], []).append(f"{key[1]}: {seen[key]} uses, {count} allowed")
    return found


def test_the_sdk_has_no_network_or_process_code_outside_the_allowlist() -> None:
    assert len(_sources()) > 10
    assert _violations() == {}, "see docs/privacy.md before allowlisting anything"


def test_every_allowlist_entry_has_a_reason() -> None:
    for (relative, what), (count, reason) in ALLOWLIST.items():
        assert (SOURCE / relative).is_file(), relative
        assert count > 0 and len(reason) > 20, what


@pytest.mark.parametrize(
    "planted",
    [
        "import socket",
        "import _socket\n_socket.SocketType().connect(('h', 1))",
        "import urllib.request",
        "from urllib.request import urlopen",
        "import http.client",
        "from http import client",
        "import requests",
        "import httpx as h",
        "from httpx2 import Client",
        "import ssl",
        "import _ssl",
        "import ftplib",
        "from smtplib import SMTP",
        "import importlib\nimportlib.import_module('pip._vendor.requests')",
        "import importlib\nimportlib.import_module('socket')",
        "import importlib\nname = 'sock' + 'et'\nm = importlib.import_module(name)",
        "from importlib import import_module\nimport_module(name)",
        "mod = __import__('requests')",
        "name = 'sock' + 'et'\nmod = __import__(name)",
        "import builtins\nbuiltins.__import__('x')",
        "import builtins\nbuiltins.exec('x')",
        "exec('import socket as s')",
        "eval('1')",
        "code = compile('x', 'f', 'exec')",
        "f = getattr(__builtins__, 'exec')",
        "import sys\nsys.modules['socket']",
        "import sys\nsys.modules['pip._vendor.urllib3']",
        "import asyncio\nasyncio.open_connection('h', 1)",
        "loop.create_connection(lambda: None, 'h', 1)",
        "import logging.handlers",
        "import logging\nimport logging.handlers\nlogging.handlers.HTTPHandler('h', '/')",
        "from logging import handlers",
        "from logging.handlers import SysLogHandler",
        "import logging.config\nlogging.config.listen(9999)",
        "from multiprocessing.connection import Client",
        "import multiprocessing.managers",
        "import subprocess\nsubprocess.run(['curl', 'https://example.invalid'])",
        "from subprocess import Popen",
        "import os\nos.system('curl https://example.invalid')",
        "import os\nos.popen('curl x')",
        "import os as o\no.execv('/usr/bin/curl', [])",
        "import os\nos.spawnlp(os.P_WAIT, 'curl', 'curl')",
        "import os\nos.posix_spawn('/usr/bin/curl', [], {})",
        "from os import system",
        "import os\ngetattr(os, 'system')('curl x')",
        "import ctypes\nctypes.CDLL(None)",
        "requests = load()\nrequests.get('x')",
        "def f(socket): return socket",
        "x = http.client",
    ],
)
def test_the_check_catches_a_planted_use(planted: str) -> None:
    assert network_uses(planted)


@pytest.mark.parametrize(
    "harmless",
    [
        '"""Talks about socket, urllib, requests, httpx and subprocess in prose."""',
        "# import socket would be wrong here",
        "def f():\n    'Docstrings may say http.client and exec.'\n    return 1",
        "pattern = r'https?://[^/]+'",
        "message = 'requests per second'",
        "scheme = 'https'",
        "import re\nPATTERN = re.compile('x')",
        "import platform\nplatform.system()",
        "import logging\nlogger = logging.getLogger(__name__)",
        "import os\nos.path.join('a', 'b')",
    ],
)
def test_the_check_ignores_harmless_code_and_prose(harmless: str) -> None:
    assert network_uses(harmless) == []


# --- At run time ------------------------------------------------------------------------------

_WATCHED = (
    "socket.",
    "subprocess.",
    "os.system",
    "os.exec",
    "os.posix_spawn",
    "os.spawn",
    "os.startfile",
    "urllib.Request",
    "http.client.",
    "ftplib.",
    "smtplib.",
    "webbrowser.",
)

_RUNTIME = textwrap.dedent(
    """
    import json, sys
    events = []
    WATCHED = {watched!r}
    def hook(event, args):
        if event.startswith(WATCHED):
            events.append(event)
    sys.addaudithook(hook)

    import random, string, tempfile
    from pathlib import Path
    from guardtrellis import _cli, audit, engine, policies, protocol
    from guardtrellis.json_check import JSONScanner
    from guardtrellis.models import Stage

    rng = random.Random(7)
    token = "ghp_" + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(36))
    texts = [f"export GITHUB_TOKEN={{token}}", "mail mira@example.org", "plain text"]
    log = Path(tempfile.mkdtemp()) / "logs" / "audit.jsonl"
    for item in policies.host_events():
        for policy in policies.policy_names():
            for text in texts:
                if item.kind == "file_read_pre":
                    decision = None
                else:
                    decision = engine.decide(text, host=item.host, event=item.event, policy=policy)
                assert audit.record(decision, host=item.host, event=item.event, policy=policy,
                                    duration_ms=1, action="block", path=log)
    audit.last_records(10, path=log)
    audit.counts_by_action(path=log)
    schema = {{"$defs": {{"n": {{"type": "integer"}}}}, "type": "object",
              "properties": {{"a": {{"$ref": "#/$defs/n"}}}}}}
    JSONScanner(schema).scan('{{"a": 1}}', stage=Stage.TOOL)
    try:  # a remote reference must fail closed, never be fetched
        remote = {{"$ref": "https://example.invalid/schema.json"}}
        JSONScanner(remote).scan("{{}}", stage=Stage.TOOL)
    except Exception:
        pass
    request = {{"stage": "input", "profile": "privacy", "formattedPhones": False,
               "connectionStrings": False, "stripeKeys": False, "literals": [], "text": texts[0]}}
    protocol.handle(json.dumps(request))
    source = log.parent / "input.txt"
    source.write_text(texts[0] + "\\n" + texts[1])
    _cli.main(["check", "--file", str(source), "--stage", "input", "--policy", "privacy",
               "--format", "json"])
    sdk_events = sorted(set(events))
    import socket
    socket.socket().close()  # the control: the hook does see a socket
    sys.stderr.write("RESULT " + json.dumps([sdk_events, sorted(set(events))]) + "\\n")
    """
)


def test_the_sdk_opens_no_socket_and_starts_no_process_at_run_time() -> None:
    script = _RUNTIME.format(watched=_WATCHED)
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=120, check=False
    )
    assert result.returncode == 0, result.stderr[-2000:]
    line = [item for item in result.stderr.splitlines() if item.startswith("RESULT ")][-1]
    sdk_events, with_control = json.loads(line.removeprefix("RESULT "))
    assert sdk_events == []
    assert "socket.__new__" in with_control  # the hook works: it would have seen one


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


def test_the_statement_says_what_the_checks_show_and_cannot(privacy: str) -> None:
    assert "enforced" not in privacy  # a scan and a run-time test are evidence, not proof
    for phrase in ("source scan", "audit hooks", "cannot", "dependencies"):
        assert phrase in privacy


def test_the_statement_says_what_the_counts_count(privacy: str) -> None:
    assert "`over_cap: 1` means there were more" in privacy and "listed findings" in privacy
    assert "how many times it was found" not in privacy
