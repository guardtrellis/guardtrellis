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
}
# Methods that touch files whatever the receiver (str.replace and the like are not here).
FILE_METHODS = {
    "write_text", "write_bytes", "read_text", "read_bytes", "open", "touch", "mkdir", "unlink",
    "rmdir", "symlink_to", "hardlink_to", "chmod", "lchmod",
}  # fmt: skip
FILE_FUNCTIONS = {
    ("os", name)
    for name in (
        "open", "unlink", "remove", "rename", "replace", "symlink", "link", "chmod", "chown", "lchown",
        "mkdir", "makedirs", "rmdir", "truncate", "removedirs",
    )
} | {
    ("shutil", name) for name in ("rmtree", "copy", "copy2", "copyfile", "copytree", "move", "copymode", "copystat")
} | {("tarfile", "open"), ("io", "open")}  # fmt: skip
MARK = "# fs-ok:"
# Receivers whose file methods are the approved helpers: the safefs module, and Sandbox
# objects (the suite's code names them ``sandbox`` or ``box``, or ``self.sandbox``).
APPROVED_RECEIVERS = {"safefs", "sandbox", "box"}


def _sources() -> list[Path]:
    files = [E2E / "conftest.py", E2E / "run.py"]
    for directory in ("harness", "hosts", "tests", "selftest"):
        files += sorted((E2E / directory).glob("*.py"))
    return [f for f in files if f.relative_to(E2E).as_posix() not in EXEMPT]


def _is_file_access(node: ast.Call) -> str | None:
    func = node.func
    if isinstance(func, ast.Name) and func.id == "open":
        return "open()"
    if isinstance(func, ast.Attribute):
        if isinstance(func.value, ast.Name) and (func.value.id, func.attr) in FILE_FUNCTIONS:
            return f"{func.value.id}.{func.attr}()"
        if func.attr in FILE_METHODS:
            receiver = func.value
            name = receiver.id if isinstance(receiver, ast.Name) else getattr(receiver, "attr", None)
            if name in APPROVED_RECEIVERS:
                return None
            return f".{func.attr}()"
    return None


def unmarked(sources: list[Path] | None = None) -> list[str]:
    found = []
    for path in _sources() if sources is None else sources:
        text = path.read_text(encoding="utf-8")  # fs-ok: the suite's own source files
        lines = text.splitlines()
        tree = ast.parse(text)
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
            what = _is_file_access(node)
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
    probe = tmp_path / "probe.py"
    probe.write_text(  # fs-ok: tmp_path, not a sandbox
        "def f(sandbox):\n    (sandbox.home / 'x').write_text('y')\n    open(sandbox.root / 'z', 'w')\n"
        "    sandbox.write(sandbox.home / 'ok', 'fine')\n"
    )
    found = unmarked([probe])
    assert [line.split(": ")[1] for line in found] == [".write_text()", "open()"], found
