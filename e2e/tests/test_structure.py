"""Structure: the suite's own code never touches a sandbox path except through the approved
helpers (``harness/safefs.py`` and the ``Sandbox`` methods built on it), e2e review 4, B1.

The binary under test may plant links, FIFOs or devices in its sandbox, and the suite runs
as root in CI; one ``Path.write_text`` on a planted link overwrites whatever it points at.
So every file access in the suite's code (reads, writes, removals, links, permission
changes, ``open``) is either in an approved helper or marked on its line with
``# fs-ok: <reason>``, saying why the path is not a sandbox's (a spec document, a report,
the suite's own temp files, a capture directory). A new unmarked access fails this test.
"""

from __future__ import annotations

import ast
from pathlib import Path

E2E = Path(__file__).resolve().parent.parent
# Modules exempt as a whole, with the reason.
EXEMPT = {
    "harness/safefs.py": "the approved helpers themselves",
    "harness/confine_run.py": "builds the namespace as root, reads only capture layers it made; never a sandbox file",
    "tests/test_structure.py": "this test",
    "tests/test_isolation.py": "tests the isolation guard on files it plants under tmp_path, where no binary runs",
    "selftest/fake_hook.py": "runs as the hook under test, confined, not as the harness",
    "selftest/leaky_gt.py": "runs as the binary under test, confined, not as the harness",
    "selftest/tty_probe.py": "runs as the binary under test, confined, not as the harness",
}
# Methods that touch files, whatever the receiver is called (e2e review 5, N2): no variable
# name approves a call. ``rename`` and ``replace`` count with exactly one argument
# (``Path.rename(target)``; ``str.replace`` takes two or more).
FILE_METHODS = {
    "write_text", "write_bytes", "read_text", "read_bytes", "open", "touch", "mkdir", "unlink",
    "rmdir", "symlink_to", "hardlink_to", "chmod", "lchmod",
}  # fmt: skip
ONE_ARGUMENT_METHODS = {"rename", "replace"}
FILE_FUNCTIONS = {
    ("os", name)
    for name in (
        "open", "unlink", "remove", "rename", "renames", "replace", "symlink", "link", "chmod", "lchmod",
        "chown", "lchown", "mkdir", "makedirs", "rmdir", "removedirs", "truncate", "utime", "mkfifo",
        "mknod", "setxattr", "removexattr",
    )
} | {
    ("shutil", name)
    for name in ("rmtree", "copy", "copy2", "copyfile", "copytree", "move", "copymode", "copystat", "chown")
} | {("tarfile", "open"), ("io", "open")}  # fmt: skip
# tempfile functions that create in a directory given to them.
TEMPFILE = {"mkstemp", "mkdtemp", "NamedTemporaryFile", "TemporaryDirectory", "TemporaryFile", "SpooledTemporaryFile"}
MARK = "# fs-ok:"


def _safefs_names(tree: ast.AST) -> set[str]:
    """Names this module binds to harness.safefs by import: calls through them are the
    approved helpers (approval by what is called, not by a variable's name)."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[-1] in ("harness", ""):
            for alias in node.names:
                if alias.name == "safefs":
                    found.add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "harness.safefs" and alias.asname:
                    found.add(alias.asname)
    return found


def _sources() -> list[Path]:
    files = [E2E / "conftest.py", E2E / "run.py"]
    for directory in ("harness", "hosts", "tests", "selftest"):
        files += sorted((E2E / directory).glob("*.py"))
    return [f for f in files if f.relative_to(E2E).as_posix() not in EXEMPT]


def _is_file_access(node: ast.Call, safefs_names: set[str]) -> str | None:
    func = node.func
    if isinstance(func, ast.Name) and func.id == "open":
        return "open()"
    if not isinstance(func, ast.Attribute):
        return None
    receiver = func.value
    if isinstance(receiver, ast.Name):
        if receiver.id in safefs_names:
            return None  # the approved helpers
        if (receiver.id, func.attr) in FILE_FUNCTIONS:
            return f"{receiver.id}.{func.attr}()"
        if receiver.id == "tempfile" and func.attr in TEMPFILE and any(k.arg == "dir" for k in node.keywords):
            return f"tempfile.{func.attr}(dir=...)"
    if func.attr in FILE_METHODS:
        return f".{func.attr}()"
    if func.attr in ONE_ARGUMENT_METHODS and len(node.args) + len(node.keywords) == 1:
        return f".{func.attr}()"
    return None


def unmarked(sources: list[Path] | None = None) -> list[str]:
    found = []
    for path in _sources() if sources is None else sources:
        text = path.read_text(encoding="utf-8")  # fs-ok: the suite's own source files
        lines = text.splitlines()
        tree = ast.parse(text)
        safefs_names = _safefs_names(tree)
        # The innermost simple statement around each line: a mark anywhere in it counts.
        statements: dict[int, range] = {}
        for statement in ast.walk(tree):
            if isinstance(statement, ast.stmt):
                body = getattr(statement, "body", None)
                end = body[0].lineno - 1 if body else statement.end_lineno or statement.lineno
                span = range(statement.lineno, max(end, statement.lineno) + 1)
                for line in span:
                    if line not in statements or len(span) < len(statements[line]):
                        statements[line] = span
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            what = _is_file_access(node, safefs_names)
            if what is None:
                continue
            span = range(node.lineno, (node.end_lineno or node.lineno) + 1)
            around = statements.get(node.lineno, span)
            if any(MARK in lines[i - 1] for i in [*span, *around]):
                continue
            shown = path.relative_to(E2E) if E2E in path.parents else path.name
            found.append(f"{shown}:{node.lineno}: {what}: {lines[node.lineno - 1].strip()[:100]}")
    return found


def test_every_file_access_is_a_safe_helper_or_says_why_it_is_not_a_sandbox_path() -> None:
    problems = unmarked()
    assert problems == [], (
        "file access outside harness/safefs.py and the Sandbox helpers: use them for sandbox paths, or "
        f"mark the line '{MARK} <why this is not a sandbox path>':\n" + "\n".join(problems)
    )


def test_the_guard_catches_a_raw_write(tmp_path) -> None:
    """Approval is by what is called: a Path named ``sandbox`` is still a Path, and a
    variable named ``safefs`` that is not the module approves nothing."""
    probe = tmp_path / "probe.py"
    probe.write_text(  # fs-ok: tmp_path, not a sandbox
        "import os, tempfile\n"
        "from harness import safefs\n"
        "def f(sandbox, box, target):\n"
        "    (sandbox.home / 'x').write_text('y')\n"
        "    open(sandbox.root / 'z', 'w')\n"
        "    box.rename(target)\n"
        "    sandbox.root.replace(target)\n"
        "    os.utime(target)\n"
        "    os.mkfifo(target)\n"
        "    tempfile.mkdtemp(dir=sandbox.root)\n"
        "    'text'.replace('a', 'b')\n"
        "    safefs.write_text(sandbox.root, target, 'fine')\n"
        "    sandbox.write(sandbox.home / 'ok', 'fine')\n"
        "def g(target):\n"
        "    other = __import__('pathlib').Path('x')\n"
        "    other.symlink_to(target)\n"
    )
    found = [line.split(": ")[1] for line in unmarked([probe])]
    assert found == [
        ".write_text()", "open()", ".rename()", ".replace()", "os.utime()", "os.mkfifo()",
        "tempfile.mkdtemp(dir=...)", ".symlink_to()",
    ], found  # fmt: skip
