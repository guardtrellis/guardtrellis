"""GuardTrellis sends nothing anywhere (WS1.7): no network or process code in the SDK, by
source scan and at run time, and the no-telemetry statement in docs/privacy.md lists exactly
what is stored locally and what these checks can and cannot show."""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import textwrap
from collections import Counter
from pathlib import Path

import pytest

from guardtrellis import audit

SDK = Path(__file__).resolve().parents[1]
SOURCE = SDK / "src" / "guardtrellis"
PRIVACY = SDK.parent / "docs" / "privacy.md"

# Each allowed use, by (file relative to src/guardtrellis, use): how many, and why. A new use
# of the same kind in the same file fails the count, and so does an entry no longer needed.
# Any network entry here is a change to docs/privacy.md too.
_CATALOGUE_LANDED = (SOURCE / "detectors" / "catalogue.py").exists()
ALLOWLIST: dict[tuple[str, str], tuple[int, str]] = {
    ("engine.py", "dynamic import: import_module"): (
        # Gone once WS1.1's catalogue is merged and the engine imports it directly.
        0 if _CATALOGUE_LANDED else 1,
        "imports guardtrellis.detectors.catalogue, this package's own module, by its fixed "
        "name, so the engine runs before detection lands",
    ),
    ("__init__.py", "dynamic import: import_module"): (
        1,
        "the lazy public API imports only the SDK's own submodules, by names from the fixed "
        "_EXPORTS and _SUBMODULES tables",
    ),
    ("hooks/__init__.py", "dynamic import: import_module"): (
        1,
        "loads a host's contract module by a name from the fixed HOSTS table; an unknown host "
        "raises before any import",
    ),
    ("cli/_hostconfig.py", "import subprocess"): (
        1,
        "only subprocess.list2cmdline, to quote the hook command written into a Windows host "
        "config; nothing is run",
    ),
    ("cli/doctor.py", "import subprocess"): (
        1,
        "doctor asks each installed host CLI for its version (`<host> --version`, no shell, "
        "5 s timeout, stdin closed); run only when a person runs doctor",
    ),
    ("hooks/_shell.py", "import subprocess"): (
        0,
        "none left: self-protection reads whether a host config is tracked from .git/index "
        "(hooks/_gitindex.py) and never runs git, whose repo config (core.fsmonitor, hooks) "
        "would run a command the agent planted",
    ),
    ("delivery.py", "import subprocess"): (
        1,
        "doctor --verify-attestation runs gh or cosign to check the binary's Sigstore "
        "attestation: absolute path from a cleaned PATH (never the cwd), no shell, a timeout; "
        "only when a person asks for it",
    ),
    ("cli/self_install.py", "import subprocess"): (
        1,
        "self-install runs the copy it just made (`<copy> version --json`, no shell, a "
        "timeout, stdin closed) to check it before switching to it; run only when the VS Code "
        "extension or a person runs self-install",
    ),
    ("cli/self_install.py", "import _winapi"): (
        1,
        "Windows only: self-install creates the `current` directory junction "
        "(_winapi.CreateJunction), as install.ps1 does; no network or process calls",
    ),
    ("cli/self_install.py", "import ctypes"): (
        2,
        "Windows only: self-install retargets the `current` junction in place "
        "(kernel32 CreateFileW and DeviceIoControl FSCTL_SET_REPARSE_POINT), as install.ps1 "
        "does; no network or process calls",
    ),
    ("config/_locations.py", "import ctypes"): (
        3,
        "Windows only: reads known-folder paths (shell32 SHGetKnownFolderPath) and a managed "
        "config file's owner and DACL (advapi32 GetNamedSecurityInfoW), so an untrusted file "
        "cannot loosen policy; no network or process calls",
    ),
}

# Modules that reach a network or another process, or load native code. A name matches the
# module, its submodules, and the same module inside another package (pip._vendor.requests).
FORBIDDEN_MODULES = frozenset(
    {
        "_ctypes",
        "_posixsubprocess",
        "_socket",
        "_ssl",
        "_winapi",
        "aiohttp",
        "asyncio.subprocess",
        "asyncssh",
        "cffi",
        "concurrent.futures.process",
        "ctypes",
        "ftplib",
        "grpc",
        "http",
        "httpx",
        "httpx2",
        "imaplib",
        "logging.config",
        "logging.handlers",
        "multiprocessing",
        "nntplib",
        "nt",
        "paramiko",
        "poplib",
        "posix",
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
        "wsgiref",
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
        "resolve_name",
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
# Names that start processes from modules that are otherwise fine (asyncio,
# concurrent.futures), wherever they are used or imported.
PROCESS_NAMES = frozenset(
    {"create_subprocess_exec", "create_subprocess_shell", "ProcessPoolExecutor"}
)
# os functions that start another program or process.
OS_PROCESS = re.compile(
    r"system|popen|startfile|fork|forkpty|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?"
)
# Names whose value as a string, given to getattr, reaches one of the above.
RISKY_ATTRIBUTES = CODE_BUILTINS | DYNAMIC_IMPORTS | CONNECTION_CALLS | PROCESS_NAMES


def _forbidden_module(name: str) -> str | None:
    """The forbidden module ``name`` is, contains or vendors, if any."""
    parts = name.split(".")
    for start in range(len(parts)):
        for end in range(len(parts), start, -1):
            candidate = ".".join(parts[start:end])
            if candidate in FORBIDDEN_MODULES:
                return candidate
    return None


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


def _is_sys_modules(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "modules"
        and isinstance(node.value, ast.Name)
        and node.value.id == "sys"
    )


def _text(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def network_uses(source: str) -> list[tuple[int, str]]:
    """Each use of a network, process, dynamic-import or code-running API in ``source``,
    as (line, what). A module name in a string counts only where it is looked up: given to
    getattr or sys.modules (an import call counts whatever its argument)."""
    uses: list[tuple[int, str]] = []
    tree = ast.parse(source)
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
                elif item.name in DYNAMIC_IMPORTS:
                    uses.append((line, f"dynamic import: {item.name}"))
                elif item.name in PROCESS_NAMES:
                    uses.append((line, f"starts a process: {item.name}"))
        elif isinstance(node, ast.Call):
            name = _called_name(node)
            if name in DYNAMIC_IMPORTS:
                uses.append((line, f"dynamic import: {name}"))
            elif name in CONNECTION_CALLS:
                uses.append((line, f"connection call: {name}"))
            elif name == "getattr" and len(node.args) >= 2:
                target = _text(node.args[1])
                owner = node.args[0]
                on_os = isinstance(owner, ast.Name) and owner.id in os_names
                if target is None:
                    continue
                if target in RISKY_ATTRIBUTES or (on_os and OS_PROCESS.fullmatch(target)):
                    uses.append((line, f"getattr of {target}"))
                elif found := _forbidden_module(target):
                    uses.append((line, f"getattr of module {found}"))
            elif isinstance(node.func, ast.Attribute) and _is_sys_modules(node.func.value):
                target = _text(node.args[0]) if node.args else None
                if target and (found := _forbidden_module(target)):
                    uses.append((line, f"sys.modules lookup of {found}"))
        elif isinstance(node, ast.Subscript) and _is_sys_modules(node.value):
            target = _text(node.slice)
            if target and (found := _forbidden_module(target)):
                uses.append((line, f"sys.modules lookup of {found}"))
        elif isinstance(node, ast.Attribute):
            value = node.value
            if isinstance(value, ast.Name) and value.id in os_names:
                if OS_PROCESS.fullmatch(node.attr):
                    uses.append((line, f"starts a process: os.{node.attr}"))
            if node.attr == "__import__":
                uses.append((line, "dynamic import: __import__"))
            elif node.attr in {"exec", "eval"}:  # builtins.exec; compile is re.compile too
                uses.append((line, f"runs code: {node.attr}"))
            elif node.attr in PROCESS_NAMES:
                uses.append((line, f"starts a process: {node.attr}"))
        elif isinstance(node, ast.Name):
            if node.id in CODE_BUILTINS:
                uses.append((line, f"runs code: {node.id}"))
            elif node.id in PROCESS_NAMES:
                uses.append((line, f"starts a process: {node.id}"))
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
        assert count >= 0 and len(reason) > 20, what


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
        # Process starts an honest change could add (re-review, nit 5).
        "from importlib import import_module as load\nload(name)",
        "import importlib.util as u\nu.spec_from_file_location('m', 'p')",
        "import multiprocessing\nmultiprocessing.Process(target=print).start()",
        "from multiprocessing import Process",
        "from concurrent.futures import ProcessPoolExecutor",
        "import concurrent.futures\nconcurrent.futures.ProcessPoolExecutor()",
        "import concurrent.futures.process",
        "import asyncio\nasyncio.create_subprocess_exec('curl')",
        "import asyncio\nasyncio.create_subprocess_shell('curl x')",
        "import posix\nposix.system('x')",
        "import nt",
        "import _posixsubprocess",
        "import _winapi",
        "from wsgiref.simple_server import make_server",
        "import os\npid = os.fork()",
        "import os\nos.forkpty()",
        "import pkgutil\npkgutil.resolve_name('socket:socket')",
        "mod = getattr(package, 'socket')",
        "import sys\nsys.modules.get('socket')",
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
        # Detector-like code that only names schemes and options (re-review, nit 5).
        "SCHEMES = ('http', 'https')",
        "def secure(scheme):\n    return scheme in ('http', 'https')",
        "OPTIONS = {'sslmode', 'ssl'}",
        "KIND = 'pty'",
        "import platform\ngetattr(platform, 'system')()",
        "requests = []\nrequests.append(1)",
        "def f(socket): return socket",
        "from concurrent.futures import ThreadPoolExecutor",
        "import asyncio\nasyncio.run(main())",
    ],
)
def test_the_check_ignores_harmless_code_and_prose(harmless: str) -> None:
    assert network_uses(harmless) == []


# --- At run time ------------------------------------------------------------------------------

_WATCHED = (
    "socket.",
    "subprocess.",
    "_posixsubprocess.",
    "_winapi.CreateProcess",
    "ctypes.dlopen",
    "os.fork",
    "os.forkpty",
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
        if not event.startswith(WATCHED):
            return
        if event == "socket.__new__" and len(args) > 1 and args[1] == 1:
            return  # AF_UNIX: asyncio's own self-pipe, not a network connection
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
    import asyncio
    from guardtrellis import Guard, PIIScanner, SecretScanner, ToolGuard
    guard = Guard(input_scanners=[SecretScanner(), PIIScanner()],
                  tool_scanners=[SecretScanner()])
    for text in texts:
        guard.scan(text)
        asyncio.run(guard.ascan(text))
        guard.run(text, lambda prompt: "ok " + prompt)
        asyncio.run(guard.arun(text, lambda prompt: "ok"))
    tools = ToolGuard({{"t": {{"type": "object"}}}}, argument_scanners=[SecretScanner()])
    arguments = json.dumps({{"a": texts[0]}})
    tools.validate("t", arguments)
    asyncio.run(tools.avalidate("t", arguments))
    sdk_events = sorted(set(events))
    # The controls: the hook sees each kind it watches.
    import ctypes, os, socket
    socket.socket().close()
    ctypes.CDLL(None)
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    os.waitpid(pid, 0)
    sys.stderr.write("RESULT " + json.dumps([sdk_events, sorted(set(events))]) + "\\n")
    """
)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="the fork control needs os.fork")
def test_the_sdk_opens_no_socket_and_starts_no_process_at_run_time() -> None:
    script = _RUNTIME.format(watched=_WATCHED)
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=120, check=False
    )
    assert result.returncode == 0, result.stderr[-2000:]
    line = [item for item in result.stderr.splitlines() if item.startswith("RESULT ")][-1]
    sdk_events, with_control = json.loads(line.removeprefix("RESULT "))
    assert sdk_events == []
    # The hook works: it saw the controls' socket, native library and fork.
    assert {"socket.__new__", "ctypes.dlopen", "os.fork"} <= set(with_control)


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


def test_the_statement_says_shared_folders_are_refused(privacy: str) -> None:
    assert "`/tmp` included" in privacy and "loose_directory" in privacy
    assert "sticky bit (as" not in privacy
