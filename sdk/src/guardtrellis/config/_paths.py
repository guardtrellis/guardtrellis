"""Path excludes: glob patterns relative to the project root, for file-read events only.

A path is excluded when its resolved form lies inside the project root and matches an
exclude pattern, and neither its lexical nor its resolved form is protected. Protected
paths are GuardTrellis's own config, the agent hosts' hook files and credential files
(``PROTECTED``, matched at any depth), plus anything the managed config lists in
``never_exclude`` (anchored at the project root, ignoring case); only managed ``unprotect``
patterns (matched at any depth, like ``PROTECTED``) lift the built-in protection.

How paths are normalised, so tricks cannot escape a pattern or dodge a protection:

- ``..`` and symlinks are resolved (``os.path.realpath``); a path outside the project root
  is never excluded. Both the path as written and where it leads are checked against the
  protected list, so neither a symlink named ``.env`` nor one pointing at ``~/.ssh`` passes.
- A file that is missing, not a regular file, has more than one hard link, or is not the
  same file by its written and resolved names is never excluded: it cannot be re-checked.
  So excludes do nothing under pnpm's ``node_modules``, where every file is hard-linked.
- Protection matching ignores case, Unicode compatibility forms, trailing dots and spaces
  and NTFS stream suffixes (``.env::$DATA``), which Windows and macOS treat as the same
  file. Exclude matching is exact, so a case trick can only make GuardTrellis scan more.

Patterns: ``*`` and ``?`` match within one path segment, ``**`` matches any number of
segments, and a pattern that matches a directory covers everything under it. Patterns are
anchored at the project root (``**/name`` matches anywhere). Absolute patterns, ``..`` or
``.`` segments, backslashes, character classes and braces are rejected.
"""

from __future__ import annotations

import os
import re
import stat
import unicodedata
from collections.abc import Iterable
from functools import cache
from pathlib import Path

MAX_PATTERN_CHARS = 256

# Never excluded unless the managed config's ``unprotect`` names them. Matched against
# absolute paths, case-insensitively.
PROTECTED: tuple[str, ...] = (
    # GuardTrellis's own config, salt and managed locations.
    "**/.guardtrellis.toml",
    "**/.config/guardtrellis/**",
    "**/appdata/roaming/guardtrellis/**",
    "**/programdata/guardtrellis/**",
    "**/application support/guardtrellis/**",
    "etc/guardtrellis/**",
    # Agent hosts' hook and settings files.
    "**/.claude/settings.json",
    "**/.claude/settings.local.json",
    "**/.claude/managed-settings.json",
    "**/.claude/hooks/**",
    "**/claudecode/managed-settings.json",
    "**/.codex/**",
    "**/.cursor/hooks.json",
    "**/.cursor/hooks/**",
    "**/.github/hooks/**",
    "**/.copilot/**",
    "**/hooks/hooks.json",
    # Credential files.
    "**/.env",
    "**/.env*",
    "**/*.env",
    "**/.aws/**",
    "**/.ssh/**",
    "**/.gnupg/**",
    "**/.azure/**",
    "**/.kube/**",
    "**/.docker/config.json",
    "**/.config/gcloud/**",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/*.jks",
    "**/*.keystore",
    "**/id_rsa*",
    "**/id_dsa*",
    "**/id_ecdsa*",
    "**/id_ed25519*",
    "**/.netrc",
    "**/_netrc",
    "**/.npmrc",
    "**/.pypirc",
    "**/.git-credentials",
    "**/credentials",
    "**/credentials.json",
    "**/*.tfvars",
    "**/terraform.tfstate*",
)

_SEGMENT_SPECIALS = r"[\[\]{}\\]"


class PatternError(ValueError):
    """A glob pattern the config cannot use. Says why, never echoes the pattern."""


def check_pattern(pattern: object) -> str:
    """``pattern`` if it is a usable exclude glob, else PatternError saying why."""
    if not isinstance(pattern, str):
        raise PatternError("must be a string")
    if not pattern or pattern.strip() != pattern:
        raise PatternError("must be non-empty, without surrounding spaces")
    if len(pattern) > MAX_PATTERN_CHARS:
        raise PatternError(f"must be at most {MAX_PATTERN_CHARS} characters")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in pattern):
        raise PatternError("must not contain control characters")
    if re.search(_SEGMENT_SPECIALS, pattern):
        raise PatternError("backslashes, character classes and braces are not supported")
    if pattern.startswith("/") or re.match(r"[A-Za-z]:", pattern):
        raise PatternError("must be relative to the project root, not absolute")
    trimmed = pattern[:-1] if pattern.endswith("/") else pattern
    segments = trimmed.split("/")
    if any(segment in ("", ".", "..") for segment in segments):
        raise PatternError("must not contain empty, '.' or '..' segments")
    return pattern


def _segment(segment: str) -> str:
    out = []
    for char in segment:
        if char == "*":
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(char))
    return "".join(out)


@cache
def compile_pattern(pattern: str, fold: bool = False) -> re.Pattern[str]:
    """A regex matching relative POSIX paths the pattern covers: the path itself or any
    path under a directory it matches. ``fold`` matches the folded form (``fold_path``)."""
    if fold:
        pattern = _fold(pattern)
    trimmed = pattern[:-1] if pattern.endswith("/") else pattern
    parts: list[str] = []
    segments = trimmed.split("/")
    for index, segment in enumerate(segments):
        last = index == len(segments) - 1
        if segment == "**":
            parts.append("(?:.*)" if last else "(?:[^/]+/)*")
        else:
            parts.append(_segment(segment) + ("" if last else "/"))
    return re.compile("".join(parts) + "(?:/.*)?", re.DOTALL)


def _fold(text: str) -> str:
    return unicodedata.normalize("NFKC", text).casefold()


def _fold_segment(segment: str) -> str:
    # NTFS alternate streams (name:stream:$DATA) and the trailing dots and spaces Windows
    # drops from names.
    segment = segment.split(":", 1)[0] if ":" in segment[2:] else segment
    return _fold(segment).rstrip(". ") or segment


def _segments(path: str) -> list[str]:
    path = path.replace("\\", "/")
    drive, rest = (path[:2], path[2:]) if re.match(r"[A-Za-z]:", path) else ("", path)
    parts = [part for part in rest.split("/") if part]
    return ([drive] if drive else []) + parts


def fold_path(path: str) -> str:
    """The case-, width- and Windows-insensitive form used to match protected paths."""
    return "/".join(_fold_segment(segment) for segment in _segments(path))


@cache
def _anywhere(patterns: tuple[str, ...]) -> re.Pattern[str]:
    """One regex matching a folded path with any of ``patterns`` at any segment boundary:
    the patterns are anchored, but an absolute path's prefix (home, drive) is unknown."""
    alternatives = "|".join(compile_pattern(pattern, True).pattern for pattern in patterns)
    return re.compile(f"(?:.*/)?(?:{alternatives})", re.DOTALL)


def _matches_any(folded: str, patterns: Iterable[str]) -> bool:
    patterns = tuple(patterns)
    return bool(patterns) and _anywhere(patterns).fullmatch(folded) is not None


def _absolute(path: str | os.PathLike[str], root: Path | None) -> str:
    raw = os.fspath(path)
    if not isinstance(raw, str):
        raise TypeError("path must be text")
    if "\x00" in raw:
        raise ValueError("path contains a NUL character")
    if not os.path.isabs(raw):
        if root is None:
            raise ValueError("a relative path needs a project root")
        raw = os.path.join(root, raw)
    return os.path.normpath(raw)


def protected_path(
    path: str | os.PathLike[str],
    project_root: str | os.PathLike[str] | None = None,
    *,
    never: Iterable[str] = (),
    unprotect: Iterable[str] = (),
) -> bool:
    """Whether ``path`` is one GuardTrellis never lets an exclude cover: its own config,
    a host's hook files or a credential file, as written or as resolved. Errors count as
    protected (fail closed)."""
    try:
        root = Path(project_root) if project_root is not None else None
        lexical = _absolute(path, root)
        resolved = os.path.realpath(lexical)
        unprotect, never = tuple(unprotect), tuple(never)
        for form in (lexical, resolved):
            folded = fold_path(form)
            if _matches_any(folded, PROTECTED) and not _matches_any(folded, unprotect):
                return True
            if root is not None and never:
                relative = _relative(form, root)
                if relative is not None and any(
                    compile_pattern(pattern, True).fullmatch(fold_path(relative))
                    for pattern in never
                ):
                    return True
    except Exception:
        return True
    return False


def _relative(path: str, root: Path) -> str | None:
    """``path`` relative to the resolved project root as a POSIX string, or None when it
    lies outside it."""
    try:
        base = Path(os.path.realpath(root))
        relative = Path(path).relative_to(base)
    except ValueError:
        try:
            relative = Path(path).relative_to(Path(os.path.normpath(root)))
        except ValueError:
            return None
    text = relative.as_posix()
    return None if text in ("", ".") else text


def excluded(
    path: str | os.PathLike[str],
    project_root: str | os.PathLike[str] | None,
    patterns: Iterable[str],
    *,
    never: Iterable[str] = (),
    unprotect: Iterable[str] = (),
) -> int | None:
    """The index of the first pattern that excludes a file read of ``path``, or None.

    ``path`` must be absolute. Any doubt means it is scanned (None): no project root, a
    relative or unresolvable path, a file that is missing, not a regular file, hard-linked
    or not the same file by its written and resolved names, or a protected path.
    """
    patterns = tuple(patterns)
    if not patterns or project_root is None:
        return None
    try:
        raw = os.fspath(path)
        if not isinstance(raw, str) or not os.path.isabs(raw):
            return None
        root = Path(project_root)
        lexical = _absolute(raw, root)
        resolved = os.path.realpath(lexical)
        relative = _relative(resolved, Path(os.path.realpath(root)))
        if relative is None:
            return None
        index = next(
            (
                i
                for i, pattern in enumerate(patterns)
                if compile_pattern(pattern).fullmatch(relative)
            ),
            None,
        )
        if index is None or protected_path(lexical, root, never=never, unprotect=unprotect):
            return None
        # The file must exist, be one regular file with one name, and be the same file by
        # the name the host gave and by where it leads: a missing, swapped or linked file
        # cannot be re-checked, so it is scanned.
        written, target = os.stat(lexical), os.stat(resolved)
        if (written.st_dev, written.st_ino) != (target.st_dev, target.st_ino):
            return None
        if not stat.S_ISREG(target.st_mode) or target.st_nlink != 1:
            return None
    except Exception:
        return None
    return index
