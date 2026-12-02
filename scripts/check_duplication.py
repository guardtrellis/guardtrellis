#!/usr/bin/env python3
"""Fail when detection logic appears outside sdk/.

The SDK (sdk/) is the only place detection and policy logic lives. Arms (arms/) and the
root examples (examples/) call the SDK's binary or protocol and never re-implement it.
This guard fails when a file there:

  signature       carries an SDK secret-format signature: a literal token prefix taken
                  from the SDK's secret patterns (ghp_, github_pat_, sk_live_, AKIA,
                  -----BEGIN, ...) at the start of a token;
  detector_regex  carries a regular expression shaped like a secret detector: a character
                  class repeated 16 or more times ([A-Za-z0-9]{36}, \\w{32,}), or a secret
                  keyword followed by a whitespace pattern and an assignment or a class
                  (password\\s*[:=], Bearer\\s+[...]);
  python          is a Python file in an arm outside a tests directory (arms only).

Test fixtures that must carry such text are listed, each with its checks and a reason, in
tests/structure/duplication_allowlist.toml (a protected path). The python check cannot be
allowlisted. An allowlist entry for a file that is gone, or that no longer needs it, is an
error, so the list can only shrink truthfully.

Signatures are derived from the SDK's source with `ast` and `re`'s parser, never by
importing it, so the guard needs only the standard library: every `re.compile` in the
secret pattern modules (sdk/src/guardtrellis/detectors, _secret_formats, _stripe_keys,
_connection_strings and scanners) gives the literal prefixes its matches start with.
Case-insensitive patterns and prefixes shorter than four characters are left out, as
ordinary words. Too few signatures means derivation broke, and the guard fails closed.

Output names the file, line, check and pattern, never the matched text: a planted token
or a real secret is not echoed. Exit codes: 0 clean, 1 violations, 2 the guard could not
run (missing SDK sources, a malformed allowlist).

Usage:  python scripts/check_duplication.py [--root DIR] [--list-signatures]
"""

from __future__ import annotations

import argparse
import ast
import bisect
import re
import subprocess
import sys
import tomllib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from re import _constants as sre  # type: ignore[attr-defined]
from re import _parser as sre_parse  # type: ignore[attr-defined]

ROOT = Path(__file__).resolve().parent.parent

SCANNED_DIRS = ("arms", "examples")
ALLOWLIST = Path("tests") / "structure" / "duplication_allowlist.toml"
SDK_SRC = Path("sdk") / "src" / "guardtrellis"
# Where the SDK keeps secret-format pattern data. WS1.1 moves it into detectors/.
SIGNATURE_SOURCES = (
    "detectors",
    "_secret_formats.py",
    "_stripe_keys.py",
    "_connection_strings.py",
    "scanners.py",
)
MIN_SIGNATURE_CHARS = 4
# The SDK gives 13 signatures before WS1.1 and 47 with it; fewer than this means derivation
# broke (the pattern data moved, or the folding no longer understands it).
MIN_SIGNATURES = 8
# A pattern whose prefixes branch out past this is not anchored on a literal prefix.
MAX_PREFIXES_PER_PATTERN = 256
# A small character class at a prefix position ([pousr]) is expanded; a wider one ends it.
MAX_CLASS_MEMBERS = 8
MIN_DETECTOR_REPEAT = 16

CHECKS = ("signature", "detector_regex", "python")
ALLOWLISTABLE = frozenset({"signature", "detector_regex"})
TEST_DIRS = frozenset({"tests", "test", "__tests__"})
SKIPPED_DIRS = frozenset({"node_modules", ".git"})
PYTHON_SUFFIXES = frozenset({".py", ".pyw"})

# A character class or class escape repeated a counted number of times.
COUNTED_CLASS = re.compile(
    r"(?:\[(?:\\.|[^\]\\\n]){1,120}\]|\\[wdWDsS]|\\p\{\w+\})\{(\d{1,5})(?:,\d{0,5})?\}"
)
# A secret keyword, then (within a line) a regex whitespace escape with a quantifier,
# then an assignment or a character class: the shape of a keyword-anchored detector.
KEYWORD_PATTERN = re.compile(
    r"(?i)(?:passw(?:or)?d|pwd|secret|token|api[^A-Za-z0-9\n]{0,6}key|apikey|credential"
    r"|bearer)[^\n]{0,40}?\\s[*+](?:\[|[:=])"
)


class GuardError(Exception):
    """The guard cannot run; it fails closed (exit 2)."""


@dataclass(frozen=True)
class Signature:
    text: str
    patterns: tuple[str, ...]  # where it was derived from, e.g. "secrets.github_classic"


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    check: str
    detail: str

    def render(self) -> str:
        where = f"{self.path}:{self.line}" if self.line else self.path
        return f"{where}: {self.check}: {self.detail}"


# --- deriving signatures from the SDK ---------------------------------------------------


def _fold_str(node: ast.AST | None, names: dict[str, str]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return names.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _fold_str(node.left, names), _fold_str(node.right, names)
        if left is not None and right is not None:
            return left + right
    return None


def _fold_flags(node: ast.AST | None) -> int | None:
    if node is None:
        return 0
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        flag = getattr(re, node.attr, None) if node.value.id == "re" else None
        return int(flag) if isinstance(flag, re.RegexFlag) else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left, right = _fold_flags(node.left), _fold_flags(node.right)
        return None if left is None or right is None else left | right
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    return None


def _module_strings(tree: ast.Module) -> dict[str, str]:
    """Module-level names bound to string constants (or sums of them), in order."""
    names: dict[str, str] = {}
    for statement in tree.body:
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
            target, value = statement.targets[0], statement.value
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            target, value = statement.target, statement.value
        else:
            continue
        if isinstance(target, ast.Name):
            folded = _fold_str(value, names)
            if folded is not None:
                names[target.id] = folded
    return names


def _pattern_name(call: ast.Call, parents: dict[ast.AST, ast.AST]) -> str:
    node: ast.AST = call
    parent = parents.get(node)
    if isinstance(parent, ast.Tuple):  # {"name": (re.compile(...), re.compile(...))}
        node, parent = parent, parents.get(parent)
    if isinstance(parent, ast.Dict):
        for key, value in zip(parent.keys, parent.values, strict=True):
            if value is node and isinstance(key, ast.Constant) and isinstance(key.value, str):
                return key.value
    if isinstance(parent, ast.Assign) and len(parent.targets) == 1:
        if isinstance(parent.targets[0], ast.Name):
            return parent.targets[0].id
    if isinstance(parent, ast.AnnAssign) and isinstance(parent.target, ast.Name):
        return parent.target.id
    return f"L{call.lineno}"


def compiled_patterns(path: Path) -> Iterator[tuple[str, str, int]]:
    """(name, pattern, flags) for each re.compile in a module whose pattern folds to a str."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names = _module_strings(tree)
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "compile"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "re"
            and node.args
        ):
            continue
        pattern = _fold_str(node.args[0], names)
        flag_node = node.args[1] if len(node.args) > 1 else None
        for keyword in node.keywords:
            if keyword.arg == "flags":
                flag_node = keyword.value
        flags = _fold_flags(flag_node)
        if pattern is None or flags is None:
            continue
        yield _pattern_name(node, parents), pattern, flags


def _class_members(items: list) -> list[str] | None:
    members = []
    for op, av in items:
        if op is not sre.LITERAL:
            return None  # a range, a category or a negation: not a literal prefix
        members.append(chr(av))
    return members if len(members) <= MAX_CLASS_MEMBERS else None


_ZERO_WIDTH = frozenset({sre.ASSERT, sre.ASSERT_NOT, sre.AT})


def _walk(items: Iterable, budget: list[int]) -> list[tuple[str, bool]]:
    """Literal prefixes a parsed sequence can start with, each flagged True while it is
    still open (the whole sequence so far was literal) and False once it stopped."""
    states: list[tuple[str, bool]] = [("", True)]
    for op, av in items:
        if not any(is_open for _, is_open in states):
            break
        if op in _ZERO_WIDTH:
            continue
        if op is sre.LITERAL:
            options = [(chr(av), True)]
        elif op is sre.IN:
            members = _class_members(av)
            options = [(c, True) for c in members] if members else [("", False)]
        elif op is sre.SUBPATTERN:
            _group, add_flags, _del_flags, sub = av
            if add_flags & re.IGNORECASE:
                options = [("", False)]
            else:
                options = _walk(sub, budget)
        elif op is sre.BRANCH:
            options = [state for alternative in av[1] for state in _walk(alternative, budget)]
        else:
            options = [("", False)]
        new_states = [(p, False) for p, is_open in states if not is_open]
        new_states += [(p + q, o) for p, is_open in states if is_open for q, o in options]
        budget[0] -= len(new_states)
        if budget[0] < 0:
            raise OverflowError
        states = new_states
    return states


def literal_prefixes(pattern: str, flags: int) -> set[str]:
    """The literal prefixes a case-sensitive pattern's matches start with, if every match
    starts with one. A pattern with a branch that can start anywhere (a placeholder
    filter, a PII shape) is not anchored on a format's prefix and gives none."""
    try:
        parsed = sre_parse.parse(pattern, flags)
    except (re.error, TypeError):
        return set()
    if parsed.state.flags & re.IGNORECASE:
        return set()
    try:
        states = _walk(list(parsed), [MAX_PREFIXES_PER_PATTERN * 8])
    except OverflowError:
        return set()
    prefixes = {prefix for prefix, _ in states}
    if "" in prefixes or len(prefixes) > MAX_PREFIXES_PER_PATTERN:
        return set()
    return prefixes


def signature_source_files(sdk_src: Path) -> list[Path]:
    files: list[Path] = []
    for name in SIGNATURE_SOURCES:
        path = sdk_src / name
        if path.is_dir():
            files.extend(sorted(path.rglob("*.py")))
        elif path.is_file():
            files.append(path)
    return files


def derive_signatures(sdk_src: Path) -> list[Signature]:
    files = signature_source_files(sdk_src)
    if not files:
        raise GuardError(f"no SDK secret pattern sources under {sdk_src}")
    found: dict[str, set[str]] = {}
    for path in files:
        module = path.stem if path.parent == sdk_src else f"{path.parent.name}.{path.stem}"
        for name, pattern, flags in compiled_patterns(path):
            for prefix in literal_prefixes(pattern, flags):
                if len(prefix) >= MIN_SIGNATURE_CHARS:
                    found.setdefault(prefix, set()).add(f"{module}.{name}")
    signatures = [Signature(text, tuple(sorted(found[text]))) for text in sorted(found)]
    if len(signatures) < MIN_SIGNATURES:
        raise GuardError(
            f"derived only {len(signatures)} signatures from {sdk_src} (expected at least "
            f"{MIN_SIGNATURES}); the SDK's pattern data moved or derivation broke"
        )
    return signatures


def signature_matcher(signatures: list[Signature]) -> re.Pattern[str]:
    # Longest first, so a match names the most specific signature.
    texts = sorted((s.text for s in signatures), key=lambda t: (-len(t), t))
    return re.compile(r"(?<![A-Za-z0-9_])(?:" + "|".join(map(re.escape, texts)) + ")")


# --- files under arms/ and examples/ --------------------------------------------------


def _git_files(root: Path) -> list[str] | None:
    if not (root / ".git").exists():
        return None  # not a checkout root (a test's temp tree): walk it instead
    try:
        result = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
                "--",
                *SCANNED_DIRS,
            ],
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return sorted({p for p in result.stdout.decode("utf-8").split("\0") if p})


def _walked_files(root: Path) -> list[str]:
    files = []
    for top in SCANNED_DIRS:
        base = root / top
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            relative = path.relative_to(root)
            if SKIPPED_DIRS.intersection(relative.parts) or not path.is_file():
                continue
            files.append(relative.as_posix())
    return sorted(files)


def scanned_files(root: Path) -> list[str]:
    """Tracked and new (not ignored) files in a git checkout; otherwise a walk that skips
    node_modules and .git."""
    listed = _git_files(root)
    files = listed if listed is not None else _walked_files(root)
    return [f for f in files if (root / f).is_file()]


def _is_test_path(relative: str) -> bool:
    return bool(TEST_DIRS.intersection(Path(relative).parts[:-1]))


def _read_text(path: Path) -> str | None:
    data = path.read_bytes()
    if b"\0" in data[:8192]:
        return None  # binary
    return data.decode("utf-8", errors="replace")


def _line_of(newlines: list[int], offset: int) -> int:
    return bisect.bisect_right(newlines, offset) + 1


def scan_file(
    relative: str, text: str | None, matcher: re.Pattern[str], owners: dict[str, Signature]
) -> list[Violation]:
    violations: list[Violation] = []
    parts = Path(relative).parts
    if (
        parts[0] == "arms"
        and Path(relative).suffix in PYTHON_SUFFIXES
        and not _is_test_path(relative)
    ):
        violations.append(
            Violation(relative, 0, "python", "Python outside tests in an arm; call the SDK binary")
        )
    if text is None:
        return violations
    newlines = [i for i, ch in enumerate(text) if ch == "\n"]
    seen: set[tuple[int, str, str]] = set()
    for match in matcher.finditer(text):
        signature = owners[match.group()]
        key = (_line_of(newlines, match.start()), "signature", signature.text)
        if key not in seen:
            seen.add(key)
            names = ", ".join(signature.patterns)
            violations.append(
                Violation(relative, key[0], "signature", f"SDK secret format ({names})")
            )
    for match in COUNTED_CLASS.finditer(text):
        if int(match.group(1)) >= MIN_DETECTOR_REPEAT:
            line = _line_of(newlines, match.start())
            if (line, "detector_regex", "class") not in seen:
                seen.add((line, "detector_regex", "class"))
                violations.append(
                    Violation(
                        relative, line, "detector_regex", "character class repeated 16+ times"
                    )
                )
    for match in KEYWORD_PATTERN.finditer(text):
        line = _line_of(newlines, match.start())
        if (line, "detector_regex", "keyword") not in seen:
            seen.add((line, "detector_regex", "keyword"))
            violations.append(
                Violation(relative, line, "detector_regex", "keyword-anchored secret pattern")
            )
    return violations


# --- the allowlist ------------------------------------------------------------------------


@dataclass(frozen=True)
class Allowance:
    path: str
    checks: frozenset[str]
    reason: str


def load_allowlist(path: Path) -> list[Allowance]:
    if not path.is_file():
        raise GuardError(f"allowlist {path} is missing")
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as error:
        raise GuardError(f"allowlist {path} is not valid TOML: {error}") from error
    unknown = set(data) - {"allow"}
    if unknown:
        raise GuardError(f"allowlist has unknown keys: {sorted(unknown)}")
    entries = data.get("allow", [])
    if not isinstance(entries, list):
        raise GuardError("allowlist `allow` must be an array of tables ([[allow]])")
    allowances: list[Allowance] = []
    seen: set[str] = set()
    for index, entry in enumerate(entries):
        where = f"allowlist entry {index + 1}"
        if not isinstance(entry, dict) or set(entry) != {"path", "checks", "reason"}:
            raise GuardError(f"{where} must have exactly path, checks and reason")
        target, checks, reason = entry["path"], entry["checks"], entry["reason"]
        if not isinstance(target, str) or not target or any(ch in target for ch in "*?[\\"):
            raise GuardError(f"{where}: path must be one exact file path (no globs)")
        if Path(target).is_absolute() or ".." in Path(target).parts:
            raise GuardError(f"{where}: path must be relative to the repo root")
        if Path(target).parts[0] not in SCANNED_DIRS:
            raise GuardError(f"{where}: path must be under {' or '.join(SCANNED_DIRS)}/")
        if target in seen:
            raise GuardError(f"{where}: {target} is listed twice")
        seen.add(target)
        if (
            not isinstance(checks, list)
            or not checks
            or not all(isinstance(c, str) for c in checks)
        ):
            raise GuardError(f"{where}: checks must be a non-empty list of check names")
        bad = set(checks) - ALLOWLISTABLE
        if bad:
            raise GuardError(
                f"{where}: checks {sorted(bad)} cannot be allowlisted "
                f"(allowed: {sorted(ALLOWLISTABLE)})"
            )
        if not isinstance(reason, str) or not reason.strip():
            raise GuardError(f"{where}: reason must say why this file may carry it")
        allowances.append(Allowance(target, frozenset(checks), reason.strip()))
    return allowances


# --- the check ----------------------------------------------------------------------------


@dataclass
class Report:
    violations: list[Violation]
    allowed: int
    stale: list[str]
    files: int
    signatures: int


def check(root: Path, sdk_src: Path | None = None, allowlist: Path | None = None) -> Report:
    sdk_src = sdk_src or root / SDK_SRC
    signatures = derive_signatures(sdk_src)
    owners = {s.text: s for s in signatures}
    matcher = signature_matcher(signatures)
    allowances = {a.path: a for a in load_allowlist(allowlist or root / ALLOWLIST)}
    files = scanned_files(root)
    violations: list[Violation] = []
    allowed = 0
    used: dict[str, set[str]] = {}
    for relative in files:
        text = _read_text(root / relative)
        for violation in scan_file(relative, text, matcher, owners):
            allowance = allowances.get(relative)
            if allowance is not None and violation.check in allowance.checks:
                used.setdefault(relative, set()).add(violation.check)
                allowed += 1
            else:
                violations.append(violation)
    stale = []
    present = set(files)
    for target, allowance in sorted(allowances.items()):
        if target not in present:
            stale.append(f"{target}: allowlisted but not present")
            continue
        unused = sorted(allowance.checks - used.get(target, set()))
        if unused:
            stale.append(f"{target}: allowlisted for {', '.join(unused)} but no longer needs it")
    return Report(violations, allowed, stale, len(files), len(signatures))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail when detection logic appears outside sdk/.")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--sdk-src", type=Path, help="default: <root>/sdk/src/guardtrellis")
    parser.add_argument("--allowlist", type=Path, help=f"default: <root>/{ALLOWLIST.as_posix()}")
    parser.add_argument("--list-signatures", action="store_true", help="print what is checked")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        if args.list_signatures:
            for signature in derive_signatures(args.sdk_src or root / SDK_SRC):
                print(f"{signature.text!r:32} {', '.join(signature.patterns)}")
            return 0
        report = check(root, args.sdk_src, args.allowlist)
    except (GuardError, OSError, SyntaxError) as error:
        print(f"check_duplication: cannot run: {error}", file=sys.stderr)
        return 2
    for violation in report.violations:
        print(violation.render())
    for line in report.stale:
        print(f"{line} (remove it from {ALLOWLIST.as_posix()})")
    if report.violations or report.stale:
        print(
            f"Detection logic belongs in sdk/. Violations: {len(report.violations)}; stale "
            f"allowlist entries: {len(report.stale)}. Arms call the SDK binary or protocol; "
            f"a test fixture that must carry such text goes in {ALLOWLIST.as_posix()} with "
            f"a reason."
        )
        return 1
    print(
        f"No detection logic outside sdk/: {report.files} file(s) under "
        f"{' and '.join(f'{d}/' for d in SCANNED_DIRS)} checked against {report.signatures} "
        f"SDK signatures ({report.allowed} allowlisted finding(s))."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
