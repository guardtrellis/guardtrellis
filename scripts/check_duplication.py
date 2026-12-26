#!/usr/bin/env python3
"""Fail when detection logic appears outside sdk/.

The SDK (sdk/) is the only place detection and policy logic lives. Arms (arms/), the root
examples (examples/), and the install and packaging folders call the SDK's binary or
protocol and never re-implement it (tools/, developer utilities, is not checked). This guard
fails when a file there carries:

  signature       an SDK secret-format signature: a token prefix (ghp_, github_pat_,
                  sk_live_, AKIA, xoxb-, -----BEGIN , ...) used as data (a quoted prefix,
                  or the start of a regular expression, however it is spelt:
                  /gh[pousr]_/, /(?:ghp|gho)_/, /(sk|rk)_(test|live)_/), a value in an SDK
                  secret format (a fixture token, a private key), or a connection string
                  with a password;
  detector_regex  a regular expression shaped like a detector: a character class or group
                  repeated 16 or more times, or at least 8 times up to 16 or more
                  ([A-Za-z0-9]{36}, [0-9a-z-]{10,48}, (?:\\d[ -]?){13,16}); a secret
                  keyword followed by a whitespace pattern and an assignment or a class
                  (password[ \\t]*[:=], Bearer\\s+[...]); a JWT (eyJ[...]); a connection
                  string with credentials; an email, SSN or phone number shape;
  python          (arms only) any Python: a .py or .pyw file, or a file whose first line is
                  a Python shebang, tests included;
  finding_code    (arms only) a quoted SDK finding code ("secret_github_classic"). Codes
                  come from the SDK's responses; only generated protocol types may list them.

Exceptions are listed in tests/structure/duplication_allowlist.toml (a protected path),
each with its checks, a reason and optionally `max`, the most findings it may hold:
  - signature and detector_regex: test fixtures only (a path under tests/, test/,
    __tests__/ or fixtures/);
  - python: any file in an arm, named explicitly;
  - finding_code: only a generated file, one whose first lines carry "@generated".
An entry whose file is gone, or that no longer needs it, is an error, so the list can only
shrink truthfully.

Signatures are derived from the SDK's source with `ast` and `re`'s parser, never by
importing it: every `re.compile` in the secret pattern modules gives the literal prefixes
its matches start with (case-sensitive patterns, every branch anchored, 4+ characters),
over a floor of well-known vendor prefixes so older SDKs are covered too. Finding codes
come from the SDK's detector catalogue (loaded on its own, it imports nothing else) or,
before WS1.1, from the engine's code table. Too few signatures or codes means derivation
broke, and the guard fails closed.

This is a tripwire for honest duplication, not a sandbox: string-building ("gh" + "p_",
"\\x67hp_", String.fromCharCode) defeats any text guard, and review stays the control.

Output names the file, line, check and pattern, never the matched text: a planted token or
a real secret is not echoed. Exit codes: 0 clean, 1 violations, 2 the guard could not run.

Usage:  python scripts/check_duplication.py [--root DIR] [--list-signatures]
"""

from __future__ import annotations

import argparse
import ast
import bisect
import codecs
import importlib
import importlib.util
import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from re import _constants as sre  # type: ignore[attr-defined]
from re import _parser as sre_parse  # type: ignore[attr-defined]

ROOT = Path(__file__).resolve().parent.parent

# What ships or is copied by users. tools/ (developer utilities, such as the capture
# scrubber) is left out on purpose.
SCANNED_DIRS = ("arms", "examples", "install", "packaging")
ARMS = "arms"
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
# Well-known vendor prefixes, checked whatever the SDK derives, so a guard run against an
# SDK without a family (Slack and GitLab before WS1.1) still covers it.
FLOOR_SIGNATURES = (
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "AKIA", "ASIA",
    "sk_live_", "sk_test_", "rk_live_", "rk_test_", "-----BEGIN ",
    "xoxa-", "xoxb-", "xoxe-", "xoxo-", "xoxp-", "xoxr-", "xoxs-", "xapp-",
    "glpat-", "gldt-", "glptt-", "AIza", "sk-ant-", "sk-proj-", "sk-svcacct-", "sk-admin-",
)  # fmt: skip
MIN_SIGNATURE_CHARS = 4
# Derived from the SDK alone: 47 since WS1.1 (13 before). Fewer than this means the
# pattern data moved or the folding no longer understands it.
MIN_SIGNATURES = 45
MIN_CODES = 10
# A pattern whose prefixes branch out past this is not anchored on a literal prefix.
MAX_PREFIXES_PER_PATTERN = 256
# A small character class at a prefix position ([pousr]) is expanded; a wider one ends it.
MAX_CLASS_MEMBERS = 8
# A value in a signature's format: the prefix, then this many token characters.
MIN_TOKEN_BODY = 10

CHECKS = ("signature", "detector_regex", "python", "finding_code")
TEST_DIRS = frozenset({"tests", "test", "__tests__", "fixtures"})
SKIPPED_DIRS = frozenset({"node_modules", ".git"})
PYTHON_SUFFIXES = frozenset({".py", ".pyw"})
PYTHON_SHEBANG = re.compile(rb"\A#![^\n]*python")
GENERATED_MARKER = "@generated"

# A character class, class escape or group repeated a counted number of times.
COUNTED = re.compile(
    r"(\[(?:\\.|[^\]\\\n]){1,120}\]|\\[wdWDsS]|\\p\{\w+\}|\))\{(\d{1,5})(?:(,)(\d{0,5}))?\}"
)
HEX_CLASS = re.compile(r"\[(?:a-f|A-F|0-9|\\d)+\]")
DIGEST_LENGTHS = frozenset({40, 64})  # a git commit or SHA-256 digest, not a secret
_WS = r"(?:\\s|\[(?:\\t| |\\s){1,3}\])"
_DIGIT = r"(?:\\d|\[0-9\])"
SHAPES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "keyword-anchored secret pattern",
        re.compile(
            r"(?i)(?:passw(?:or)?d|pwd|secret|token|api[^A-Za-z0-9\n]{0,6}key|apikey"
            r"|credential|bearer)[^\n]{0,40}?" + _WS + r"(?:[*+?]|\{\d*,?\d*\})(?:\[|[:=]|\\s)"
        ),
    ),
    ("JWT pattern", re.compile(r"eyJ(?:\[|\\w|\(|\\\.)")),
    (
        "connection string with credentials",
        re.compile(
            r"(?i)(?:postgres(?:ql)?|mysql|mongodb|rediss?|amqps?|mssql|sqlserver|mariadb)\b"
            r"[^\n]{0,40}?:(?:\\?/){2}[^\n]{0,80}?(?:\[\^[^\]\n]*\]|\\S|\\w|\.)[*+]"
            r"[^\n]{0,60}?@"
        ),
    ),
    (
        "email pattern",
        re.compile(r"(?:\]|\\[wS])(?:[+*]|\{\d*,?\d*\})\)?@\(?(?:\?:)?(?:\[|\\[wS])"),
    ),
    (
        "SSN pattern",
        re.compile(
            _DIGIT + r"\{3\}[^\n]{0,24}?" + _DIGIT + r"\{2\}[^\n]{0,24}?" + _DIGIT + r"\{4\}"
        ),
    ),
    (
        "phone pattern",
        re.compile(
            r"\\\+\??(?:\(\?:)?(?:\[1-9\]|" + _DIGIT + r")\)?" + _DIGIT + r"\{([6-9]|1\d),\d*\}"
            r"|" + _DIGIT + r"\{3\}[^\n]{0,24}?" + _DIGIT + r"\{3\}[^\n]{0,24}?" + _DIGIT + r"\{4\}"
        ),
    ),
)
# A connection string that carries a password (not a ${VAR}, <placeholder> or ***).
CONNECTION_STRING = re.compile(
    r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|mssql|mariadb)://"
    r"[^\s:/@\"'`<>]+:(?!\$\{|<|\*+@)[^\s@/\"'`<>]+@"
)
# Regular-expression literals in arm files: /.../flags, RegExp("..."), re.compile("..."),
# and JSON "pattern" values.
JS_REGEX = re.compile(
    r"(?<![\w$)\]])/(?![/*\s])((?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+)/([a-z]*)"
)
REGEXP_CALL = re.compile(
    r"\bRegExp\(\s*([\"'`])((?:\\.|(?!\1)[^\\\n])*)\1(?:\s*,\s*[\"'`]([a-z]*)[\"'`])?"
)
PY_REGEX_CALL = re.compile(
    r"\bre\.(?:compile|search|match|fullmatch|findall|finditer|sub|split)\(\s*"
    r"(r?)([\"'])((?:\\.|(?!\2)[^\\\n])*)\2"
)
JSON_PATTERN = re.compile(r"\"pattern\"\s*:\s*\"((?:\\.|[^\"\\\n])*)\"")
_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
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


class _Folder:
    """Constant-folds the string expressions of one module, without running it: string
    constants, names bound to folded strings, `+`, f-strings of folded parts, re.escape(),
    and calls to the module's own small string-building functions (a docstring, then
    assignments and one return of the same kinds of expression), such as the _after() and
    _token() helpers WS1.4b uses to put a pattern's literal prefix first."""

    MAX_DEPTH = 16

    def __init__(self, tree: ast.Module) -> None:
        self.functions = {s.name: s for s in tree.body if isinstance(s, ast.FunctionDef)}
        self.strings: dict[str, str] = {}
        for statement in tree.body:
            if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
                target, value = statement.targets[0], statement.value
            elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
                target, value = statement.target, statement.value
            else:
                continue
            if isinstance(target, ast.Name):
                folded = self.fold(value)
                if folded is not None:
                    self.strings[target.id] = folded

    def fold(
        self, node: ast.AST | None, env: dict[str, str] | None = None, depth: int = 0
    ) -> str | None:
        env = env if env is not None else {}
        if node is None or depth > self.MAX_DEPTH:
            return None
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.Name):
            return env[node.id] if node.id in env else self.strings.get(node.id)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self.fold(node.left, env, depth + 1)
            right = self.fold(node.right, env, depth + 1)
            return left + right if left is not None and right is not None else None
        if isinstance(node, ast.JoinedStr):
            parts = []
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    if value.conversion != -1 or value.format_spec is not None:
                        return None
                    folded = self.fold(value.value, env, depth + 1)
                else:
                    folded = self.fold(value, env, depth + 1)
                if folded is None:
                    return None
                parts.append(folded)
            return "".join(parts)
        if isinstance(node, ast.Call):
            return self._call(node, env, depth)
        return None

    def _call(self, call: ast.Call, env: dict[str, str], depth: int) -> str | None:
        func = call.func
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "escape"
            and isinstance(func.value, ast.Name)
            and func.value.id == "re"
            and len(call.args) == 1
            and not call.keywords
        ):
            folded = self.fold(call.args[0], env, depth + 1)
            return re.escape(folded) if folded is not None else None
        if not isinstance(func, ast.Name) or func.id not in self.functions:
            return None
        definition = self.functions[func.id]
        arguments = definition.args
        if (
            arguments.vararg
            or arguments.kwarg
            or arguments.kwonlyargs
            or arguments.posonlyargs
            or arguments.defaults
        ):
            return None
        params = [a.arg for a in arguments.args]
        if len(call.args) > len(params):
            return None
        local: dict[str, str] = {}
        for param, argument in zip(params, call.args, strict=False):
            folded = self.fold(argument, env, depth + 1)
            if folded is None:
                return None
            local[param] = folded
        for keyword in call.keywords:
            if keyword.arg not in params or keyword.arg in local:
                return None
            folded = self.fold(keyword.value, env, depth + 1)
            if folded is None:
                return None
            local[keyword.arg] = folded
        if set(local) != set(params):
            return None
        for index, statement in enumerate(definition.body):
            if (
                index == 0
                and isinstance(statement, ast.Expr)
                and isinstance(statement.value, ast.Constant)
                and isinstance(statement.value.value, str)
            ):
                continue  # the docstring
            if (
                isinstance(statement, ast.Assign)
                and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Name)
            ):
                folded = self.fold(statement.value, local, depth + 1)
                if folded is None:
                    return None
                local[statement.targets[0].id] = folded
            elif isinstance(statement, ast.Return):
                return self.fold(statement.value, local, depth + 1)
            else:
                return None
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


def _in_function(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    parent = parents.get(node)
    while parent is not None:
        if isinstance(parent, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
            return True
        parent = parents.get(parent)
    return False


def compiled_patterns(path: Path) -> Iterator[tuple[str, str, int]]:
    """(name, pattern, flags) for each re.compile (or LazyPattern) in a module.

    A compile at module or class level is pattern data, and must fold to a string: one the
    guard cannot read raises GuardError, so a reshape of the SDK's data never drops a
    family silently. A compile inside a function is built at run time and is skipped."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    folder = _Folder(tree)
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and node.args
            and (
                (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "compile"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "re"
                )
                # detectors.lazy.LazyPattern: a pattern compiled on first use, read alike
                or (isinstance(node.func, ast.Name) and node.func.id == "LazyPattern")
            )
        ):
            continue
        first = node.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, bytes):
            continue  # a bytes pattern, read and skipped: the guard checks text
        pattern = folder.fold(first)
        flag_node = node.args[1] if len(node.args) > 1 else None
        for keyword in node.keywords:
            if keyword.arg == "flags":
                flag_node = keyword.value
        flags = _fold_flags(flag_node)
        name = _pattern_name(node, parents)
        if pattern is None or flags is None:
            if _in_function(node, parents):
                continue
            raise GuardError(
                f"cannot read the pattern {name} at {path.name}:{node.lineno}; the SDK's "
                f"pattern data changed shape, so teach scripts/check_duplication.py to fold it"
            )
        yield name, pattern, flags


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


@dataclass
class Derived:
    signatures: list[Signature]
    # Full SDK formats (a prefix and more), compiled: a value in one is a fixture or a secret.
    formats: list[tuple[str, re.Pattern[str]]] = field(default_factory=list)


def derive(sdk_src: Path) -> Derived:
    files = signature_source_files(sdk_src)
    if not files:
        raise GuardError(f"no SDK secret pattern sources under {sdk_src}")
    found: dict[str, set[str]] = {}
    formats: list[tuple[str, re.Pattern[str]]] = []
    for path in files:
        module = path.stem if path.parent == sdk_src else f"{path.parent.name}.{path.stem}"
        for name, pattern, flags in compiled_patterns(path):
            prefixes = {p for p in literal_prefixes(pattern, flags)}
            for prefix in prefixes:
                if len(prefix) >= MIN_SIGNATURE_CHARS:
                    found.setdefault(prefix, set()).add(f"{module}.{name}")
            if not prefixes or min(map(len, prefixes)) < MIN_SIGNATURE_CHARS:
                continue
            try:
                compiled = re.compile(pattern, flags)
            except re.error:
                continue
            low, _high = sre_parse.parse(pattern, flags).getwidth()
            if low >= 8 and low > max(map(len, prefixes)):
                formats.append((f"{module}.{name}", compiled))
    if len(found) < MIN_SIGNATURES:
        raise GuardError(
            f"derived only {len(found)} signatures from {sdk_src} (expected at least "
            f"{MIN_SIGNATURES}); the SDK's pattern data moved or derivation broke"
        )
    for prefix in FLOOR_SIGNATURES:
        found.setdefault(prefix, {"floor"})
    signatures = [Signature(text, tuple(sorted(found[text]))) for text in sorted(found)]
    return Derived(signatures, formats)


def derive_signatures(sdk_src: Path) -> list[Signature]:
    return derive(sdk_src).signatures


# --- deriving finding codes from the SDK --------------------------------------------------------


def _finding_classes(sdk_src: Path) -> set[str]:
    table = sdk_src / "decision-table.json"
    try:
        return set(json.loads(table.read_text(encoding="utf-8"))["finding_classes"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise GuardError(f"cannot read the finding classes from {table}: {error}") from error


def _catalogue_codes(sdk_src: Path) -> tuple[set[str], set[str]]:
    """The codes (CLASS_BY_CODE) and classes (FINDING_CLASSES) in detectors/catalogue.py,
    loading the detectors package on its own under a private name (it imports nothing
    outside itself: sdk/.importlinter)."""
    name = "_gt_duplication_detectors"
    package = sdk_src / "detectors"
    spec = importlib.util.spec_from_file_location(
        name, package / "__init__.py", submodule_search_locations=[str(package)]
    )
    if spec is None or spec.loader is None:
        raise GuardError(f"cannot load {package}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
        catalogue = importlib.import_module(f"{name}.catalogue")
        return set(catalogue.CLASS_BY_CODE), set(catalogue.FINDING_CLASSES)
    except Exception as error:  # the SDK's own code failed to load: fail closed
        raise GuardError(f"cannot load the detector catalogue: {error!r}") from error
    finally:
        for loaded in [m for m in sys.modules if m == name or m.startswith(f"{name}.")]:
            del sys.modules[loaded]


def _engine_codes(sdk_src: Path) -> set[str]:
    """Before WS1.1: the strings in the engine's code tables (the shim and its own codes)."""
    path = sdk_src / "engine.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    folder = _Folder(tree)
    codes: set[str] = set()
    for statement in tree.body:
        targets = (
            statement.targets
            if isinstance(statement, ast.Assign)
            else [statement.target]
            if isinstance(statement, ast.AnnAssign)
            else []
        )
        if not any(isinstance(t, ast.Name) and t.id.endswith("CLASS_BY_CODE") for t in targets):
            if not any(isinstance(t, ast.Name) and t.id == "_ENGINE_CLASSES" for t in targets):
                continue
        for node in ast.walk(statement):
            value = folder.fold(node) if isinstance(node, ast.Name) else None
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                value = node.value
            if value and re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)+", value):
                codes.add(value)
    return codes


def derive_codes(sdk_src: Path) -> set[str]:
    if (sdk_src / "detectors" / "catalogue.py").is_file():
        codes, classes = _catalogue_codes(sdk_src)
    elif (sdk_src / "engine.py").is_file():
        codes, classes = _engine_codes(sdk_src), _finding_classes(sdk_src)
    else:
        raise GuardError(f"no detector catalogue or engine under {sdk_src}")
    codes -= classes
    if len(codes) < MIN_CODES:
        raise GuardError(f"derived only {len(codes)} finding codes from {sdk_src}")
    return codes


# --- files ---------------------------------------------------------------------------------------


def _git_files(root: Path) -> list[str] | None:
    if not (root / ".git").exists():
        return None  # not a checkout root (a test's temp tree): walk it instead
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others",
             "--exclude-standard", "--", *SCANNED_DIRS],
            capture_output=True,
            check=True,
        )  # fmt: skip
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
    return [f for f in files if (root / f).is_file() and not SKIPPED_DIRS & set(Path(f).parts)]


def _is_test_path(relative: str) -> bool:
    return bool(TEST_DIRS.intersection(Path(relative).parts[:-1]))


def decode(data: bytes) -> str | None:
    """Text, from a BOM if there is one (UTF-8, UTF-16, UTF-32); None for binary data."""
    for bom, encoding in _BOMS:
        if data.startswith(bom):
            return data.decode(encoding, errors="replace")
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def _line_of(newlines: list[int], offset: int) -> int:
    return bisect.bisect_right(newlines, offset) + 1


# --- regular expressions inside arm files ---------------------------------------------------------


def _unescape(text: str) -> str:
    try:
        return codecs.decode(text, "unicode_escape")
    except (UnicodeDecodeError, ValueError):
        return text


def embedded_regexes(text: str) -> Iterator[tuple[int, str, bool]]:
    """(offset, pattern, case-insensitive) for each regular expression written in the text."""
    for match in JS_REGEX.finditer(text):
        yield match.start(), match.group(1), "i" in match.group(2)
    for match in REGEXP_CALL.finditer(text):
        yield match.start(), _unescape(match.group(2)), "i" in (match.group(3) or "")
    for match in PY_REGEX_CALL.finditer(text):
        raw, body = match.group(1), match.group(3)
        yield match.start(), body if raw else _unescape(body), False
    for match in JSON_PATTERN.finditer(text):
        try:
            body = json.loads(f'"{match.group(1)}"')
        except ValueError:
            continue
        yield match.start(), body, False


def regex_prefixes(pattern: str) -> set[str]:
    """Every literal prefix a regular expression (JavaScript or Python syntax) starts with."""
    pattern = re.sub(r"\(\?<(?=[A-Za-z_])", "(?P<", pattern)  # JS named groups
    try:
        parsed = sre_parse.parse(pattern, 0)
        states = _walk(list(parsed), [MAX_PREFIXES_PER_PATTERN * 8])
    except (re.error, OverflowError, RecursionError, TypeError, ValueError):
        return set()
    return {prefix for prefix, _ in states if prefix}


# --- scanning one file --------------------------------------------------------------------------


@dataclass
class Rules:
    signatures: list[Signature]
    formats: list[tuple[str, re.Pattern[str]]]
    codes: set[str]
    bare: re.Pattern[str] = field(init=False)
    token: re.Pattern[str] = field(init=False)
    code: re.Pattern[str] | None = field(init=False)
    owners: dict[str, Signature] = field(init=False)

    def __post_init__(self) -> None:
        texts = sorted((s.text for s in self.signatures), key=lambda t: (-len(t), t))
        alternation = "|".join(map(re.escape, texts))
        # A prefix used as data: right after a quote, a slash, ^, ( or |, and followed by
        # the end of a string or a regex continuation.
        self.bare = re.compile(
            r"(?:(?<=[\"'`/^(|])|(?<=\\b))(" + alternation + r")(?=[\"'`/$\\\[\](|.?*+{}])"
        )
        # A value: a prefix joined to its token body (not "-----BEGIN " and a word).
        joined = [t for t in texts if not t[-1].isspace()]
        self.token = re.compile(
            r"(?<![A-Za-z0-9_])("
            + "|".join(map(re.escape, joined))
            + r")[A-Za-z0-9]{"
            + str(MIN_TOKEN_BODY)
            + ",}"
        )
        codes = sorted(self.codes, key=lambda c: (-len(c), c))
        self.code = (
            re.compile(r"[\"'`](" + "|".join(map(re.escape, codes)) + r")[\"'`]") if codes else None
        )
        self.owners = {s.text: s for s in self.signatures}


def _repeat_flags(match: re.Match[str]) -> bool:
    atom, low, comma, high = match.group(1), int(match.group(2)), match.group(3), match.group(4)
    if not comma and low in DIGEST_LENGTHS and HEX_CLASS.fullmatch(atom):
        return False
    if low >= 16:
        return True
    return low >= 8 and bool(comma) and (high == "" or int(high) >= 16)


def scan_file(relative: str, data: bytes, rules: Rules) -> list[Violation]:
    violations: list[Violation] = []
    in_arm = Path(relative).parts[0] == ARMS
    if in_arm and (Path(relative).suffix in PYTHON_SUFFIXES or PYTHON_SHEBANG.match(data)):
        violations.append(Violation(relative, 0, "python", "Python in an arm; call the SDK binary"))
    text = decode(data)
    if text is None:
        return violations
    newlines = [i for i, ch in enumerate(text) if ch == "\n"]
    seen: set[tuple[int, str]] = set()  # one finding per line and check

    def add(offset: int, check: str, detail: str) -> None:
        line = _line_of(newlines, offset)
        if (line, check) not in seen:
            seen.add((line, check))
            violations.append(Violation(relative, line, check, detail))

    def owner(prefix: str) -> str:
        return ", ".join(rules.owners[prefix].patterns)

    for match in rules.bare.finditer(text):
        add(match.start(), "signature", f"SDK secret-format prefix ({owner(match.group(1))})")
    for match in rules.token.finditer(text):
        add(match.start(), "signature", f"value in an SDK secret format ({owner(match.group(1))})")
    for name, pattern in rules.formats:
        for match in pattern.finditer(text):
            add(match.start(), "signature", f"value in an SDK secret format ({name})")
    for match in CONNECTION_STRING.finditer(text):
        add(match.start(), "signature", "connection string with a password")
    lowered = [(s.text.lower(), s) for s in rules.signatures]
    for offset, source, insensitive in embedded_regexes(text):
        for prefix in regex_prefixes(source):
            candidate = prefix.lower() if insensitive else prefix
            for text_lower, signature in lowered:
                wanted = text_lower if insensitive else signature.text
                if candidate.startswith(wanted):
                    add(offset, "signature", f"regex for an SDK format ({owner(signature.text)})")
    for match in COUNTED.finditer(text):
        if _repeat_flags(match):
            add(match.start(), "detector_regex", "repeat of 16+ (or 8 to 16+) characters")
    for detail, shape in SHAPES:
        for match in shape.finditer(text):
            add(match.start(), "detector_regex", detail)
    if in_arm and rules.code is not None:
        for match in rules.code.finditer(text):
            add(match.start(), "finding_code", "SDK finding code; take codes from the response")
    return violations


# --- the allowlist ------------------------------------------------------------------------


@dataclass(frozen=True)
class Allowance:
    path: str
    checks: frozenset[str]
    reason: str
    max: int | None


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
        if not isinstance(entry, dict) or not {"path", "checks", "reason"} <= set(entry):
            raise GuardError(f"{where} must have path, checks and reason")
        if set(entry) - {"path", "checks", "reason", "max"}:
            raise GuardError(f"{where} has unknown keys")
        target, checks, reason = entry["path"], entry["checks"], entry["reason"]
        limit = entry.get("max")
        if not isinstance(target, str) or not target or any(ch in target for ch in "*?[\\"):
            raise GuardError(f"{where}: path must be one exact file path (no globs)")
        parts = Path(target).parts
        if Path(target).is_absolute() or ".." in parts:
            raise GuardError(f"{where}: path must be relative to the repo root")
        if parts[0] not in SCANNED_DIRS:
            raise GuardError(f"{where}: path must be under {', '.join(SCANNED_DIRS)}")
        if target in seen:
            raise GuardError(f"{where}: {target} is listed twice")
        seen.add(target)
        if not isinstance(checks, list) or not checks or not all(c in CHECKS for c in checks):
            raise GuardError(f"{where}: checks must be a non-empty list from {list(CHECKS)}")
        if {"signature", "detector_regex"} & set(checks) and not _is_test_path(target):
            raise GuardError(
                f"{where}: signature and detector_regex may be allowed only in a test fixture "
                f"(under {', '.join(sorted(TEST_DIRS))}/)"
            )
        if {"python", "finding_code"} & set(checks) and parts[0] != ARMS:
            raise GuardError(f"{where}: python and finding_code apply to arms/ only")
        if not isinstance(reason, str) or not reason.strip():
            raise GuardError(f"{where}: reason must say why this file may carry it")
        if limit is not None and (type(limit) is not int or limit < 1):
            raise GuardError(f"{where}: max must be a positive whole number")
        allowances.append(Allowance(target, frozenset(checks), reason.strip(), limit))
    return allowances


# --- the check ----------------------------------------------------------------------------


@dataclass
class Report:
    violations: list[Violation]
    allowed: int
    stale: list[str]
    files: int
    signatures: int


def _is_generated(data: bytes) -> bool:
    text = decode(data) or ""
    return GENERATED_MARKER in "\n".join(text.splitlines()[:5])


def check(root: Path, sdk_src: Path | None = None, allowlist: Path | None = None) -> Report:
    sdk_src = sdk_src or root / SDK_SRC
    derived = derive(sdk_src)
    rules = Rules(derived.signatures, derived.formats, derive_codes(sdk_src))
    allowances = {a.path: a for a in load_allowlist(allowlist or root / ALLOWLIST)}
    files = scanned_files(root)
    violations: list[Violation] = []
    allowed = 0
    used: dict[str, set[str]] = {}
    for relative in files:
        data = (root / relative).read_bytes()
        allowance = allowances.get(relative)
        if allowance and "finding_code" in allowance.checks and not _is_generated(data):
            raise GuardError(
                f"allowlist: {relative} may list finding codes only if it is a generated file "
                f'("{GENERATED_MARKER}" in its first lines)'
            )
        count = 0
        for violation in scan_file(relative, data, rules):
            if allowance is not None and violation.check in allowance.checks:
                used.setdefault(relative, set()).add(violation.check)
                count += 1
                if allowance.max is not None and count > allowance.max:
                    violations.append(
                        Violation(
                            relative,
                            violation.line,
                            violation.check,
                            f"more than the {allowance.max} allowed findings",
                        )
                    )
                else:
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
    return Report(violations, allowed, stale, len(files), len(derived.signatures))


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
                print(f"{signature.text!r:36} {', '.join(signature.patterns)}")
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
        f"{', '.join(f'{d}/' for d in SCANNED_DIRS)} checked against {report.signatures} "
        f"signatures ({report.allowed} allowlisted finding(s))."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
