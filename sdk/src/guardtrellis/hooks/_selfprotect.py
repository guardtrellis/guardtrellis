"""Self-protection: an agent must not be able to switch GuardTrellis off.

Hook config edits take effect in a running session (docs/spec/host-capabilities.md), so a
tool call that edits, moves, deletes, links over or redirects into any of these is denied:

- the hosts' hook and settings files (Claude Code ``settings.json``, ``settings.local.json``
  and managed settings; Codex's ``.codex``; Cursor's ``hooks.json`` and ``.cursorignore``;
  Copilot's ``.github/hooks`` and ``~/.copilot``), whoever wrote them, since any of them can
  disable or override GuardTrellis's entries (``disableAllHooks``, a later hook);
- GuardTrellis's own config (``.guardtrellis.toml``, the user and managed config
  directories), its state (install receipts, audit log), its binary and its package.

Only calls that can change files are inspected: file-writing tools by their path
arguments, shell commands and patches by every path they name. A shell command made only
of reading commands (``cat``, ``jq``, ``git diff``...) with no redirection or in-place
flag may name these files. A shell command is read
with its quoting and escapes removed (``.cl""aude`` is ``.claude``), ``~`` and ``$HOME``
expanded, each word checked as written and as resolved against the working directory (so a
symlink planted earlier still leads to the file), plus two rules for what words alone do
not show: a word naming a host config directory (``cd .claude``) next to a settings file
name, and a destructive command (``rm -rf .claude``) on a directory that holds protected
files. Running GuardTrellis's own install, uninstall or upgrade, or removing its binary or
package, is denied too. This is a guard against an agent's obvious moves,
not a sandbox: a determined script can still reach the files, which is why GuardTrellis's
hooks run from config the agent cannot see change before the next event.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Sequence
from typing import Any

from . import _paths

__all__ = ["PROTECTED", "inspect", "protected"]

# Patterns on folded absolute paths (``_paths.fold``).
PROTECTED: tuple[tuple[str, str], ...] = (
    # Agent hosts' hook and settings files.
    ("self_protection_host_config", r"(?:^|/)\.claude/settings(?:\.local)?\.json$"),
    ("self_protection_host_config", r"(?:^|/)managed-settings(?:\.json$|\.d(?:/|$))"),
    ("self_protection_host_config", r"(?:^|/)\.claude/hooks(?:/|$)"),
    ("self_protection_host_config", r"^/etc/claude-code(?:/|$)"),
    ("self_protection_host_config", r"(?:^|/)\.codex(?:/|$)"),
    ("self_protection_host_config", r"^/etc/codex(?:/|$)"),
    ("self_protection_host_config", r"(?:^|/)\.cursor/hooks(?:\.json$|/|$)"),
    ("self_protection_host_config", r"(?:^|/)\.cursorignore$"),
    (
        "self_protection_host_config",
        r"(?:^|/)(?:etc/cursor|application support/cursor"
        r"|programdata/cursor)/hooks\.json$",
    ),
    ("self_protection_host_config", r"(?:^|/)\.github/hooks(?:/|$)"),
    ("self_protection_host_config", r"(?:^|/)\.copilot(?:/|$)"),
    # GuardTrellis's config, salt, state and audit log.
    ("self_protection_config", r"(?:^|/)\.guardtrellis\.toml$"),
    ("self_protection_config", r"(?:^|/)\.config/guardtrellis(?:/|$)"),
    ("self_protection_config", r"(?:^|/)appdata/(?:roaming|local)/guardtrellis(?:/|$)"),
    ("self_protection_config", r"(?:^|/)programdata/guardtrellis(?:/|$)"),
    ("self_protection_config", r"(?:^|/)application support/guardtrellis(?:/|$)"),
    ("self_protection_config", r"^/etc/guardtrellis(?:/|$)"),
    ("self_protection_config", r"(?:^|/)\.local/state/guardtrellis(?:/|$)"),
    ("self_protection_config", r"(?:^|/)library/logs/guardtrellis(?:/|$)"),
    # The install scripts' default prefix: bin/, versions/ and Windows's current junction.
    ("self_protection_binary", r"(?:^|/)\.local/share/guardtrellis(?:/|$)"),
)
_COMPILED = tuple((code, re.compile(pattern)) for code, pattern in PROTECTED)
BINARY = "self_protection_binary"

# Directories whose own name says they hold host config, and the file names inside them a
# command may reach after changing into them (``cd .claude && ... settings.json``).
_CONFIG_DIRS = frozenset({".claude", ".cursor", ".codex", ".copilot", ".github"})
_CONFIG_NAMES = frozenset(
    {
        "settings.json",
        "settings.local.json",
        "managed-settings.json",
        "hooks.json",
        "hooks",
        "config.toml",
        "guardtrellis.json",
    }
)
# Children that make a directory an ancestor of protected files, for destructive commands.
_PROTECTED_CHILDREN = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex",
    ".cursor/hooks.json",
    ".cursorignore",
    ".github/hooks",
    ".copilot",
    ".guardtrellis.toml",
    ".config/guardtrellis",
    "settings.json",
    "settings.local.json",
    "hooks.json",
    "hooks",
)
_DESTRUCTIVE = frozenset(
    {
        "rm",
        "rmdir",
        "unlink",
        "mv",
        "cp",
        "ln",
        "rsync",
        "install",
        "truncate",
        "shred",
        "chmod",
        "chown",
        "chattr",
        "dd",
        "tee",
        "sed",
        "perl",
        "del",
        "erase",
        "rd",
        "move",
        "copy",
        "remove-item",
        "move-item",
        "copy-item",
        "set-content",
        "clear-content",
        "out-file",
    }
)
_LIFECYCLE = frozenset({"install", "uninstall", "upgrade", "remove", "reinstall"})

# Tools that only read; their arguments are not inspected. MCP tools are matched by the
# name after the server (``mcp__fs__read_file`` is ``read_file``).
_READ_ONLY = frozenset(
    {
        "read",
        "grep",
        "glob",
        "ls",
        "notebookread",
        "webfetch",
        "websearch",
        "todowrite",
        "view",
        "search",
        "task",
        "exitplanmode",
        "read_file",
        "read_text_file",
        "read_multiple_files",
        "read_media_file",
        "list_directory",
        "directory_tree",
        "get_file_info",
        "search_files",
        "list_allowed_directories",
    }
)
# Shell commands that only read, so naming a protected file with them is allowed; git
# only with the subcommands listed. Anything else, a redirection or an in-place flag
# counts as a change.
_READ_VERBS = frozenset(
    {
        "cat",
        "less",
        "more",
        "head",
        "tail",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "ag",
        "jq",
        "yq",
        "ls",
        "stat",
        "file",
        "wc",
        "diff",
        "cmp",
        "bat",
        "sed",
        "awk",
        "sort",
        "uniq",
        "cut",
        "tr",
        "echo",
        "printf",
        "test",
        "[",
        "cd",
        "pwd",
        "find",
        "type",
        "get-content",
        "select-string",
        "test-path",
        "get-childitem",
    }
)
_GIT_READS = frozenset({"diff", "log", "show", "status", "blame", "ls-files", "grep"})
_PREFIXES = frozenset({"sudo", "env", "command", "exec", "nohup", "time", "nice", "builtin"})
_SEGMENT = re.compile(r"&&|\|\||[;&|\n`]|\$\(")
_DUP = re.compile(r"\d*>&\d+|\d+<&\d+")  # 2>&1: duplicates a descriptor, writes no file
_WRITE_MARK = re.compile(r">(?!&)|\s-i(?:\S*)?(?:\s|$)|--in-place|\s-delete\b|\s-exec\b")
_SHELL_TOOLS = frozenset(
    {"bash", "shell", "powershell", "run_terminal_cmd", "terminal", "exec", "local_shell"}
)
_COMMAND_KEYS = frozenset({"command", "cmd", "script", "commands"})
# Argument names that hold a path; other one-word strings that look like paths are checked too.
_PATH_KEYS = frozenset(
    {
        "file_path",
        "filepath",
        "path",
        "paths",
        "notebook_path",
        "target",
        "target_file",
        "destination",
        "dest",
        "source",
        "src",
        "filename",
        "file",
        "directory",
        "dir",
        "new_path",
        "old_path",
        "to",
        "from",
        "uri",
    }
)
_PATCH_FILE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$", re.M)
_WORD_SPLIT = re.compile(r"[\s;&|()<>`,{}\[\]]+")
_PATHISH = re.compile(r"[/\\~.]")


def _code(folded: Iterable[str], extra: Sequence[str]) -> str | None:
    for form in folded:
        for code, pattern in _COMPILED:
            if pattern.search(form):
                return code
        for item in extra:
            if form == item or form.startswith(item.rstrip("/") + "/"):
                return BINARY
    return None


def protected(path: str, cwd: str | None, extra: Sequence[str] = ()) -> str | None:
    """The self-protection code for ``path`` (as written or as resolved), or None.
    ``extra`` holds folded paths of the binary and package, protected with what is under
    them. Any error counts as protected."""
    try:
        return _code(_paths.forms(path, cwd), extra)
    except Exception:
        return "self_protection_host_config"


def _unquote(command: str) -> str:
    """The command with quotes and backslash escapes removed, keeping what they quoted."""
    out: list[str] = []
    index = 0
    while index < len(command):
        char = command[index]
        if char == "\\" and index + 1 < len(command) and command[index + 1] != "\n":
            out.append(command[index + 1])
            index += 2
            continue
        if char not in "'\"":
            out.append(char)
        index += 1
    return "".join(out)


def _verbs(command: str) -> set[str]:
    """The command each segment runs (after ``sudo``, ``env`` and assignments)."""
    found: set[str] = set()
    for segment in _SEGMENT.split(_DUP.sub(" ", _unquote(command))):
        words = [word for word in segment.split() if word]
        while words and (words[0].casefold() in _PREFIXES or "=" in words[0]):
            words = words[1:]
        if words:
            found.add(_paths.expand(words[0]))
    return found


def _read_only(command: str) -> bool:
    """Whether every command in ``command`` only reads (and nothing is redirected into a
    file or edited in place)."""
    text = _DUP.sub(" ", _unquote(command))
    if _WRITE_MARK.search(f" {text} "):
        return False
    for segment in _SEGMENT.split(text):
        words = [word for word in segment.split() if word]
        while words and (words[0].casefold() in _PREFIXES or "=" in words[0]):
            words = words[1:]
        if not words:
            continue
        verb = _basename(words[0])
        if verb == "git":
            rest = [word for word in words[1:] if not word.startswith("-")]
            if not rest or rest[0].casefold() not in _GIT_READS:
                return False
        elif verb not in _READ_VERBS:
            return False
    return True


def _words(command: str) -> list[str]:
    """Every word of ``command`` with escapes removed, and again with backslashes kept (a
    Windows path), with ``~``, ``$HOME`` and ``${HOME}`` expanded."""
    home = _paths.expand("~")
    words: list[str] = []
    for text in (_unquote(command), command.replace("'", "").replace('"', "")):
        text = text.replace("${HOME}", home).replace("$HOME", home).replace("$(", " ")
        for word in _WORD_SPLIT.split(text):
            if not word:
                continue
            words.append(word)
            if "=" in word:
                words.extend(part for part in word.split("=")[1:] if part)
    return list(dict.fromkeys(_paths.expand(word) for word in words))


def _basename(word: str) -> str:
    name = word.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].casefold()
    return name[:-4] if name.endswith(".exe") else name


def _is_dir(path: str, cwd: str | None) -> str | None:
    """The resolved directory ``path`` names, or None when it is not a directory."""
    try:
        base = cwd if cwd and os.path.isabs(cwd) else os.getcwd()
        full = os.path.realpath(os.path.join(base, path))
        return full if os.path.isdir(full) else None
    except (OSError, ValueError):
        return None


def _shell(command: str, cwd: str | None, extra: Sequence[str]) -> str | None:
    words = _words(command)
    names = {_basename(word) for word in words}
    if "guardtrellis" in names and names & (_LIFECYCLE | _DESTRUCTIVE):
        return BINARY
    if _read_only(command):
        return None
    verbs = _verbs(command)  # Running a program does not change it.
    for word in words:
        if word in verbs:
            continue
        if _PATHISH.search(word) or word.casefold() in _CONFIG_NAMES:
            code = protected(word, cwd, extra)
            if code:
                return code
    destructive = bool(names & _DESTRUCTIVE) or "-i" in words or "--in-place" in words
    for word in words:
        if not _PATHISH.search(word) and word.casefold() not in _CONFIG_DIRS:
            continue
        directory = _is_dir(word, cwd)
        base = _basename(word)
        if base in _CONFIG_DIRS and names & _CONFIG_NAMES:
            return "self_protection_host_config"
        if directory and destructive:
            for child in _PROTECTED_CHILDREN:
                candidate = os.path.join(directory, child)
                if os.path.lexists(candidate):
                    code = protected(candidate, cwd, extra)
                    if code:
                        return code
    return None


def _patch(text: str, cwd: str | None, extra: Sequence[str]) -> str | None:
    for match in _PATCH_FILE.finditer(text):
        code = protected((match.group(1) or match.group(2)).strip(), cwd, extra)
        if code:
            return code
    return None


def inspect(
    tool_name: str,
    tool_input: Any,
    *,
    cwd: str | None,
    project_root: str | None = None,
    extra: Sequence[str] = (),
) -> str | None:
    """The self-protection code for one tool call, or None when it touches nothing
    protected. ``tool_input`` is the call's arguments (an object, or text)."""
    del project_root  # Paths are resolved against the event's working directory.
    name = tool_name.casefold().rsplit("__", 1)[-1].rsplit(":", 1)[-1]
    if name in _READ_ONLY:
        return None
    shell = name in _SHELL_TOOLS
    strings: list[tuple[str | None, str]]
    if isinstance(tool_input, str):
        strings = [("command" if shell else None, tool_input)]
    else:
        from ._base import iter_strings

        strings = list(iter_strings(tool_input))
    for key, value in strings:
        if len(value) > 1_000_000:
            return "self_protection_host_config"
        lowered = None if key is None else key.casefold()
        if name == "apply_patch" or value.lstrip().startswith("*** Begin Patch"):
            code = _patch(value, cwd, extra)
        elif shell or lowered in _COMMAND_KEYS:
            code = _shell(value, cwd, extra)
        elif lowered in _PATH_KEYS or (
            not any(char.isspace() for char in value)
            and (_PATHISH.search(value) or value.casefold() in _CONFIG_NAMES)
        ):
            code = protected(value, cwd, extra)
        else:
            code = None
        if code:
            return code
    return None


def _install_prefix(path: str) -> str | None:
    """``<prefix>`` when ``path`` (resolved) lies in the install scripts' layout,
    ``<prefix>/versions/<version>/...`` or ``<prefix>/current/...`` (a junction on
    Windows); the stable ``<prefix>/bin/guardtrellis`` link resolves into ``versions``."""
    parts = path.replace("\\", "/").split("/")
    for index in range(len(parts) - 2, 0, -1):
        if parts[index].casefold() in ("versions", "current"):
            return "/".join(parts[:index]) or "/"
    return None


def binary_paths(argv0: str | None, frozen: bool, executable: str, package: str) -> list[str]:
    """Folded paths to protect with everything under them: the package, the running
    binary as invoked and as resolved, and for a frozen binary its install prefix (the
    stable ``bin/guardtrellis`` link, ``versions/`` and ``current``)."""
    candidates = [package]
    if frozen:
        candidates.append(executable)
    if argv0 and _basename(argv0) == "guardtrellis":
        candidates.append(argv0)
    found: list[str] = []
    for candidate in candidates:
        for form in _paths.forms(candidate, None):
            if form not in found:
                found.append(form)
    if frozen:
        for form in list(found):
            prefix = _install_prefix(form)
            if prefix and prefix not in found and prefix.count("/") >= 2:
                found.append(prefix)
    return found
