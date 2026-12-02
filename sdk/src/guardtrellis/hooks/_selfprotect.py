"""Self-protection: an agent must not be able to switch GuardTrellis off.

Hook config edits take effect in a running session (docs/spec/host-capabilities.md), so a
tool call that edits, moves, deletes, links over or redirects into any of these is denied:

- the hosts' hook and settings files (Claude Code ``settings.json``, ``settings.local.json``
  and managed settings; Codex's ``.codex``; Cursor's ``hooks.json`` and ``.cursorignore``;
  Copilot's ``.github/hooks`` and ``~/.copilot``), whoever wrote them, since any of them can
  disable or override GuardTrellis's entries (``disableAllHooks``, a later hook);
- GuardTrellis's own config (``.guardtrellis.toml``, the user and managed config
  directories), its state (install receipts, audit log), its binary and its package.

File tools are judged by their path arguments, as written and as resolved (so a
symlink planted earlier still leads to the file); a ``.pth`` file or anything in
site-packages is denied too, since Python runs ``.pth`` files at start-up. Patches are
judged by their headers. Read-only tools are not inspected.

A shell command is denied when it mentions a protected location in any form, reads
included: any word (quoting and escapes removed, and again with backslashes kept for
Windows paths; ``~``, ``$HOME`` and braces expanded; split at ``=``, ``$(``, backticks
and redirections) that names a host config directory or file, GuardTrellis's config,
state, binary, install prefix, package, site-packages, virtual environment or any
``.pth`` file, or resolves to one, or is a glob that could match one (a pattern that can
match a protected dot-name, or that matches a protected file on disk). Running a program
is not a mention of it, so ``guardtrellis doctor`` and ``.venv/bin/python`` run. Also
denied, in a repository or directory that holds hook or GuardTrellis config: ``git
checkout``, ``restore``, ``clean``, ``reset --hard``, ``stash``, ``apply`` and ``am``
unless they name only paths outside it, and archive extraction or ``patch`` into it; and
GuardTrellis's own install, uninstall and upgrade.

**Residual risk.** This is best effort, not a sandbox: a shell command cannot be fully
parsed, and a script that builds the path at run time (string concatenation, base64, a
downloaded program) can still reach the files. ``guardtrellis doctor`` detects that: it
compares GuardTrellis's entries with the digest install recorded, and warns when they
changed or vanished.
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
# Python runs every .pth file in site-packages at start-up, and writes into site-packages
# can replace the package: both are denied for file tools too.
_PTH = re.compile(r"\.pth$|(?:^|/)(?:site|dist)-packages(?:/|$)")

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
_PREFIXES = frozenset({"sudo", "env", "command", "exec", "nohup", "time", "nice", "builtin"})
_SEGMENT = re.compile(r"&&|\|\||[;&|\n`]|\$\(")
_DUP = re.compile(r"\d*>&\d+|\d+<&\d+")  # 2>&1: duplicates a descriptor, writes no file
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
_WORD_SPLIT = re.compile(r"[\s;&|()<>`,{}]+")
_TOKEN_SPLIT = re.compile(r"[\s;&|()<>`]+")
_BRACE = re.compile(r"\{([^{}]*,[^{}]*)\}")
_GLOB = re.compile(r"[*?\[]")
# A protected location named anywhere in a word, in any form (folded, see _paths.fold):
# the hosts' config directories and files, GuardTrellis's config and state, the default
# install prefix, Python's site-packages and any .pth file (which Python runs at start-up).
_MENTION = re.compile(
    r"(?:^|/)(?:\.claude|\.codex|\.cursor|\.copilot|\.cursorignore|\.guardtrellis\.toml"
    r"|hooks\.json|managed-settings(?:\.json|\.d)?)(?:/|$)"
    r"|(?:^|/)\.github/hooks(?:/|$)"
    r"|(?:^|/)\.config/guardtrellis(?:/|$)"
    r"|(?:^|/)\.local/(?:state|share)/guardtrellis(?:/|$)"
    r"|(?:^|/)(?:appdata/(?:roaming|local)|programdata|application support)/guardtrellis(?:/|$)"
    r"|^/etc/(?:claude-code|codex|cursor|guardtrellis)(?:/|$)"
    r"|(?:^|/)(?:site|dist)-packages(?:/|$)"
    r"|\.pth$"
)
# Dot-names a glob may not match (a shell pattern must start with "." to match them).
# Other globs are judged by what they match on disk.
_GLOB_NAMES = (".claude", ".codex", ".cursor", ".copilot", ".cursorignore", ".guardtrellis.toml")
_GIT_TREE = frozenset({"checkout", "restore", "clean", "stash", "reset", "apply", "am"})
_GIT_GLOBAL_VALUED = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace"})
_EXTRACT = frozenset({"tar", "bsdtar", "gtar", "unzip", "7z", "7za", "unrar", "patch", "cpio"})
# Project files whose presence makes tree-wide git commands and extraction denied.
_PROJECT_CONFIG = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex",
    ".cursor/hooks.json",
    ".github/hooks",
    ".cursorignore",
    ".guardtrellis.toml",
)
_PATHISH = re.compile(r"[/\\~.]")


def _code(folded: Iterable[str], extra: Sequence[str]) -> str | None:
    for form in folded:
        for code, pattern in _COMPILED:
            if pattern.search(form):
                return code
        if _PTH.search(form):
            return BINARY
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


def _braces(token: str, limit: int = 64) -> list[str]:
    """Bash brace expansion of ``token`` (``.{claude,x}`` is ``.claude`` and ``.x``)."""
    found = [token]
    while True:
        changed = False
        out: list[str] = []
        for item in found:
            match = _BRACE.search(item)
            if match is None:
                out.append(item)
                continue
            changed = True
            for choice in match.group(1).split(","):
                out.append(item[: match.start()] + choice + item[match.end() :])
        found = out[:limit]
        if not changed or len(out) >= limit:
            return found


def _words(command: str) -> list[str]:
    """Every word of ``command`` with escapes removed, and again with backslashes kept (a
    Windows path), with ``~``, ``$HOME`` and ``${HOME}`` expanded and braces expanded."""
    home = _paths.expand("~")
    words: list[str] = []
    for text in (_unquote(command), command.replace("'", "").replace('"', "")):
        text = text.replace("${HOME}", home).replace("$HOME", home).replace("$(", " ")
        for token in _TOKEN_SPLIT.split(text):
            if not token:
                continue
            for expanded in _braces(token) if "{" in token else [token]:
                for word in _WORD_SPLIT.split(expanded):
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


def _mentions(word: str, cwd: str | None, extra: Sequence[str], executed: bool) -> str | None:
    """The code when ``word`` names a protected location in any form: literally, as a
    path that resolves to one, or as a glob that could match one. A program the command
    runs (``executed``) is checked only for the hosts' and GuardTrellis's config."""
    folded = _paths.fold(word)
    if _MENTION.search(folded) and not (executed and _PTH.search(folded)):
        return _category(folded)
    if not executed and (_PATHISH.search(word) or word.casefold() in _CONFIG_NAMES):
        code = protected(word, cwd, extra)
        if code:
            return code
    if _GLOB.search(word):
        return _glob(word, cwd, extra)
    return None


def _category(folded: str) -> str:
    if re.search(r"guardtrellis(?:/|\.toml|$)", folded):
        return "self_protection_config"
    if _PTH.search(folded):
        return BINARY
    return "self_protection_host_config"


def _glob(word: str, cwd: str | None, extra: Sequence[str]) -> str | None:
    """A glob is a hit when one of its parts could match a protected name, or when what it
    matches on disk now includes a protected file."""
    import fnmatch
    import glob as globbing

    for part in word.replace("\\", "/").split("/"):
        if not _GLOB.search(part):
            continue
        for name in _GLOB_NAMES:
            if not part.startswith("."):
                continue  # Shell globs skip dot-names unless the pattern starts with ".".
            if fnmatch.fnmatchcase(name, part.casefold()) or fnmatch.fnmatchcase(name, part):
                return "self_protection_host_config"
    try:
        base = cwd if cwd and os.path.isabs(cwd) else os.getcwd()
        pattern = word if os.path.isabs(word) else os.path.join(base, word)
        for count, match in enumerate(globbing.iglob(pattern)):
            if count >= 1000:
                return "self_protection_host_config"
            code = protected(match, cwd, extra) or (
                "self_protection_host_config" if _MENTION.search(_paths.fold(match)) else None
            )
            if code:
                return code
    except (OSError, ValueError, re.error):
        return "self_protection_host_config"
    return None


def _segments(command: str) -> list[list[str]]:
    """Each command of ``command`` as words, after ``sudo``, ``env`` and assignments."""
    found = []
    for segment in _SEGMENT.split(_DUP.sub(" ", _unquote(command))):
        words = [word for word in segment.split() if word]
        while words and (words[0].casefold() in _PREFIXES or "=" in words[0]):
            words = words[1:]
        if words:
            found.append(words)
    return found


def _repo_root(start: str) -> str | None:
    current = os.path.abspath(start)
    for _ in range(64):
        if os.path.lexists(os.path.join(current, ".git")):
            return current
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent
    return None


def _holds_config(directory: str) -> bool:
    """Whether ``directory``, or the repository it is in, holds hook config or
    GuardTrellis config (any error counts as yes)."""
    try:
        roots = {os.path.abspath(directory)}
        root = _repo_root(directory)
        if root is not None:
            roots.add(root)
        for item in roots:
            if os.path.abspath(item) == os.path.abspath(_paths.expand("~")):
                return True
            for child in (*_PROJECT_CONFIG, *_PROTECTED_CHILDREN):
                if os.path.lexists(os.path.join(item, child)):
                    return True
    except (OSError, ValueError):
        return True
    return False


def _outside(word: str, cwd: str | None, extra: Sequence[str]) -> bool:
    """Whether ``word`` names something outside every protected location, and is not a
    directory that holds one."""
    if _mentions(word, cwd, extra, False):
        return False
    directory = _is_dir(word, cwd)
    return directory is None or not _holds_config(directory)


def _base_dir(cwd: str | None) -> str:
    return cwd if cwd and os.path.isabs(cwd) else os.getcwd()


def _git(words: list[str], cwd: str | None, extra: Sequence[str]) -> str | None:
    """Tree-wide git commands (checkout, restore, clean, reset --hard, stash, apply, am)
    in a repository with hook config, unless they name only paths outside it."""
    args = words[1:]
    directory = _base_dir(cwd)
    while args and args[0].startswith("-"):
        option = args.pop(0)
        if option in _GIT_GLOBAL_VALUED and args:
            value = args.pop(0)
            if option == "-C":
                directory = os.path.join(directory, value)
    if not args or args[0] not in _GIT_TREE or not _holds_config(directory):
        return None
    sub, rest = args[0], args[1:]
    if sub in ("apply", "am"):
        return "self_protection_host_config"
    if sub == "reset" and not {"--hard", "--merge", "--keep"} & set(rest):
        return None
    if sub == "stash" and rest[:1] and rest[0] in ("list", "show"):
        return None
    if sub in ("checkout", "restore"):
        named = [item for item in rest if not item.startswith("-")]
    else:
        named = rest[rest.index("--") + 1 :] if "--" in rest else []
    if not named or not all(_outside(item, directory, extra) for item in named):
        return "self_protection_host_config"
    return None


def _extracts(words: list[str]) -> str | None:
    """The directory an archive or patch command writes into, when it is one."""
    verb = _basename(words[0])
    args = words[1:]
    if verb not in _EXTRACT:
        return None
    if verb in ("tar", "bsdtar", "gtar"):
        first = args[0] if args else ""
        extracting = any(
            item in ("--extract", "--get")
            or (item.startswith("-") and not item.startswith("--") and "x" in item)
            for item in args
        ) or (bool(first) and not first.startswith("-") and "x" in first)
        if not extracting:
            return None
    if verb in ("7z", "7za", "unrar") and not (args and args[0] in ("x", "e")):
        return None
    for flag in ("-C", "--directory", "-d"):
        if flag in args and args.index(flag) + 1 < len(args):
            return args[args.index(flag) + 1]
    for item in args:
        if item.startswith("--directory="):
            return item.partition("=")[2]
    return "."


def _shell(command: str, cwd: str | None, extra: Sequence[str]) -> str | None:
    words = _words(command)
    names = {_basename(word) for word in words}
    if "guardtrellis" in names and names & (_LIFECYCLE | _DESTRUCTIVE):
        return BINARY
    segments = _segments(command)
    verbs = {_paths.expand(segment[0]) for segment in segments}
    for word in words:
        code = _mentions(word, cwd, extra, executed=word in verbs)
        if code:
            return code
    for segment in segments:
        verb = _basename(segment[0])
        if verb == "git":
            code = _git([_paths.expand(word) for word in segment], cwd, extra)
            if code:
                return code
        target = _extracts(segment)
        if target is not None:
            if _holds_config(os.path.join(_base_dir(cwd), _paths.expand(target))):
                return "self_protection_host_config"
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


def _python_locations(package: str) -> list[str]:
    """Where Python loads this SDK from: the package's site-packages, the interpreter's
    site directories (where a .pth file runs at every start) and its virtual environment."""
    import site
    import sys
    import sysconfig

    found = [os.path.dirname(package)]
    for key in ("purelib", "platlib"):
        try:
            found.append(sysconfig.get_paths()[key])
        except (KeyError, OSError):
            pass
    try:
        found.extend(site.getsitepackages())
        found.append(site.getusersitepackages())
    except (AttributeError, OSError):
        pass
    if sys.prefix != getattr(sys, "base_prefix", sys.prefix):
        found.append(sys.prefix)
    return found


def binary_paths(argv0: str | None, frozen: bool, executable: str, package: str) -> list[str]:
    """Folded paths to protect with everything under them: the package, its
    site-packages and virtual environment, the running binary as invoked and as resolved,
    and for a frozen binary its install prefix (the stable ``bin/guardtrellis`` link,
    ``versions/`` and ``current``)."""
    candidates = [package, *_python_locations(package)]
    if frozen:
        candidates.append(executable)
    if argv0 and _basename(argv0) == "guardtrellis":
        candidates.append(argv0)
    found: list[str] = []
    for candidate in candidates:
        for form in _paths.forms(candidate, None):
            if form not in found and form.count("/") >= 2:
                found.append(form)
    if frozen:
        for form in list(found):
            prefix = _install_prefix(form)
            if prefix and prefix not in found and prefix.count("/") >= 2:
                found.append(prefix)
    return found
