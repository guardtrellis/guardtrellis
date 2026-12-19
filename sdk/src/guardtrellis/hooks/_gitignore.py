"""Whether git ignores an untracked path, read without running git (int-fix 1 review 4, S4b).

``git clean`` without ``-x`` and ``git stash -u`` leave ignored files alone, so an ignored
host config (``.claude/settings.local.json`` in ``.gitignore``, Claude Code's convention for
local settings) is not at risk from them. The rules come from where git reads them, lowest
precedence first: ``core.excludesFile`` (or ``$XDG_CONFIG_HOME/git/ignore``), the
repository's ``info/exclude``, then each ``.gitignore`` from the work tree's root down to the
path's directory. The last pattern that matches decides; a path under an ignored directory
is ignored whatever follows. The matcher follows gitignore(5): ``!``, a trailing ``/``,
anchoring by a ``/``, ``*``, ``?``, ``[...]`` and ``**``.

The answer is None when it cannot be told (a rules file that cannot be read, or config
``include``s that could name another excludes file and nothing matched): callers then take
the precise side and allow.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from . import _gitindex, _paths

__all__ = ["ignored"]

_MAX_RULES_BYTES = 1 << 20


@dataclass(frozen=True)
class _Rule:
    base: str  # the directory of the rules file, relative to the root ("" for the root)
    regex: re.Pattern[str]
    negated: bool
    directory_only: bool
    anchored: bool


def _glob(pattern: str) -> str:
    """A gitignore glob as a regular expression over a ``/``-separated path."""
    out = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if pattern.startswith("**/", index) and (index == 0 or pattern[index - 1] == "/"):
            out.append("(?:.*/)?")
            index += 3
            continue
        if (
            pattern.startswith("**", index)
            and index + 2 == len(pattern)
            and (index == 0 or pattern[index - 1] == "/")
        ):
            out.append(".*")
            index += 2
            continue
        if char == "*":
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        elif char == "[":
            close = pattern.find("]", index + 2)
            if close < 0:
                out.append(re.escape(char))
            else:
                body = pattern[index + 1 : close]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                index = close
        elif char == "\\" and index + 1 < len(pattern):
            index += 1
            out.append(re.escape(pattern[index]))
        else:
            out.append(re.escape(char))
        index += 1
    return "".join(out)


def _rules(text: str, base: str) -> list[_Rule]:
    rules = []
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        while line.endswith(" ") and not line.endswith("\\ "):
            line = line[:-1]
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:]
        elif line.startswith("\\!") or line.startswith("\\#"):
            line = line[1:]
        directory_only = line.endswith("/")
        line = line.rstrip("/")
        if not line:
            continue
        anchored = "/" in line
        line = line.lstrip("/")
        try:
            regex = re.compile(_glob(line), re.DOTALL)
        except re.error:
            continue
        rules.append(_Rule(base, regex, negated, directory_only, anchored))
    return rules


def _matches(rule: _Rule, path: str, directory: bool) -> bool:
    if rule.directory_only and not directory:
        return False
    if rule.base:
        if not path.startswith(rule.base + "/"):
            return False
        path = path[len(rule.base) + 1 :]
    if rule.anchored:
        return rule.regex.fullmatch(path) is not None
    return rule.regex.fullmatch(path.rsplit("/", 1)[-1]) is not None


def _config_files(gitdir: str) -> list[str]:
    home = _paths.expanduser("~")  # $HOME, as git reads it on Windows too
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    common = gitdir
    pointer = _gitindex._read(os.path.join(gitdir, "commondir"), 4096)
    if pointer is not None:
        target = pointer.decode("utf-8", "replace").strip()
        common = os.path.normpath(target if os.path.isabs(target) else os.path.join(gitdir, target))
    # Lowest precedence first: global (XDG, then ~/.gitconfig), then the repository's.
    return [
        os.path.join(xdg, "git", "config"),
        os.path.join(home, ".gitconfig"),
        os.path.join(common, "config"),
    ]


def _excludes_file(gitdir: str) -> tuple[str, bool]:
    """core.excludesFile from the configs (the last one set wins), or git's default; and
    whether a config ``include`` could set another."""
    found: str | None = None
    includes = False
    for path in _config_files(gitdir):
        data = _gitindex._read(path, _MAX_RULES_BYTES)
        if data is None:
            continue
        section = b""
        for raw in data.splitlines():
            line = raw.strip()
            if line.startswith(b"["):
                end = line.find(b"]")
                section = line[1:end].strip().lower() if end > 0 else b""
                header = section.split(None, 1)[0] if section else b""
                includes = includes or header in (b"include", b"includeif")
                line = line[end + 1 :].strip() if end > 0 else b""
            if section != b"core" or not line:
                continue
            key, separator, value = line.partition(b"=")
            if separator and key.strip().lower() == b"excludesfile":
                found = _gitindex._config_value(value).decode("utf-8", "surrogateescape")
    if found:
        return _paths.expanduser(found), includes
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(_paths.expanduser("~"), ".config")
    return os.path.join(xdg, "git", "ignore"), includes


def ignored(root: str, relative: str, gitdir: str | None = None) -> bool | None:
    """Whether git ignores ``relative`` (``/``-separated, from the work tree ``root``, a
    file); None when that cannot be told."""
    try:
        gitdir = gitdir or _gitindex.git_dir(root)
        if gitdir is None:
            return None
        path = relative.replace(os.sep, "/").strip("/")
        parts = path.split("/")
        rules: list[_Rule] = []
        excludes, includes = _excludes_file(gitdir)
        sources: list[tuple[str, str]] = [(excludes, "")]
        common = os.path.dirname(_config_files(gitdir)[-1])
        sources.append((os.path.join(common, "info", "exclude"), ""))
        for depth in range(len(parts)):
            base = "/".join(parts[:depth])
            sources.append((os.path.join(root, *parts[:depth], ".gitignore"), base))
        for source, base in sources:
            if not os.path.lexists(source):
                continue
            data = _gitindex._read(source, _MAX_RULES_BYTES)
            if data is None:
                return None  # a rules file that cannot be read
            rules += _rules(data.decode("utf-8", "surrogateescape"), base)

        def decide(candidate: str, directory: bool) -> bool:
            result = False
            for rule in rules:
                if _matches(rule, candidate, directory):
                    result = not rule.negated
            return result

        for depth in range(1, len(parts)):
            if decide("/".join(parts[:depth]), True):
                return True  # under an ignored directory: nothing re-includes it
        if decide(path, False):
            return True
        return None if includes else False
    except Exception:
        return None
