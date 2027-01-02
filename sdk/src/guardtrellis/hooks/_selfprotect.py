"""Self-protection: an agent must not be able to switch GuardTrellis off.

Hook config edits take effect in a running session (docs/spec/host-capabilities.md), so a
tool call that edits, moves, deletes, links over or redirects into any of these is denied:

- the hosts' hook and settings files (Claude Code ``settings.json``, ``settings.local.json``
  and managed settings; Codex's ``.codex``; Cursor's ``hooks.json`` and ``.cursorignore``;
  Copilot's ``.github/hooks`` and ``~/.copilot``), whoever wrote them, since any of them can
  disable or override GuardTrellis's entries (``disableAllHooks``, a later hook);
- GuardTrellis's own config (``.guardtrellis.toml``, the user and managed config
  directories), its state (install receipts, audit log), its binary and its package;
- GuardTrellis's own plugins, the plugin route (WS2): Claude Code's copies of the
  guardtrellis@guardtrellis plugin, the plugin's folder in a marketplace it runs in place
  and that marketplace's own ``.claude-plugin`` manifest folder, and Cursor's
  guardtrellis-cursor plugin folder (by name, or by its manifest's name), and removing or
  moving a folder that holds one (``rm -rf ~/.cursor/plugins``). Running ``claude plugin
  disable|uninstall|remove`` on that plugin (``guardtrellis@guardtrellis``, or
  ``guardtrellis`` alone; ``--all`` included) or ``claude plugin marketplace remove
  guardtrellis`` is denied too, read by ``_shell`` like any command: behind wrappers and
  their options (``time -p``, ``nice -n 5``, ``sudo -E``, ``env -u X``), inside ``sh -c``
  or ``eval``, through ``xargs`` with the plugin's name earlier in the pipeline, and through
  ``npx``. Other plugins, and a ``guardtrellis@`` plugin of another marketplace, are not
  touched. (Settings edits that would switch the plugin off, ``enabledPlugins`` and
  ``disableAllHooks``, are writes to the protected settings files.)

Precision first: only writes are denied, never reads, and normal agent work is never
blocked. File tools are judged by their path arguments, as written and as resolved (so a
symlink planted earlier still leads to the file); a ``.pth`` file or anything in
site-packages is denied too, since Python runs ``.pth`` files at start-up. Patches are
judged by their headers. Read-only tools are not inspected. Shell commands are read by
``_shell`` for what they would write: redirections, writers' arguments, ``find``'s
destructive actions, git commands that could change a host config file GuardTrellis wrote,
and archives or patches that would write one; ``cd``, quoting, variables and globs
(``dotglob`` included) are followed. Running GuardTrellis's own install, uninstall or
upgrade, or removing it, is denied too. A tool call whose commands take more than
SHELL_SECONDS of CPU to read (a million characters built to be slow) is denied unread
(``self_protection_budget_exceeded``).

**Residual risk.** This is best effort, not a sandbox: a shell command cannot be fully
parsed, and a path built at run time (``printf '\\056…' | sh``, base64, string
concatenation in a script, ``curl … | sh``, or a script written with a file tool, or by
a here-doc in an earlier tool call, and then run) can still reach the files.
``guardtrellis doctor`` detects the result: it compares GuardTrellis's entries with the
digest install recorded, and warns when they changed or vanished.
"""

from __future__ import annotations

import os
import re
import time
import unicodedata
from collections.abc import Callable, Iterable, Sequence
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
    # GuardTrellis's own plugins (the plugin route): Claude Code's copy and clone of the
    # marketplace named guardtrellis, and Cursor's guardtrellis-cursor folder. Plugins
    # found by their manifest elsewhere are added at run time (_plugin_dirs).
    (
        "self_protection_host_config",
        r"(?:^|/)\.claude/plugins/(?:cache|marketplaces)/guardtrellis(?:/|$)",
    ),
    (
        "self_protection_host_config",
        r"(?:^|/)\.cursor/plugins/(?:[^/]+/){0,3}guardtrellis-cursor(?:/|$)",
    ),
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
_LIFECYCLE = frozenset({"install", "uninstall", "upgrade", "remove", "reinstall", "self-install"})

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
_PATHISH = re.compile(r"[/\\~.]")


def _state_roots() -> list[str]:
    """Folded GuardTrellis state directories (install receipts, the audit log) where the
    environment moves them away from the default locations ``PROTECTED`` names: under
    ``$XDG_STATE_HOME`` and ``%LOCALAPPDATA%`` (``cli.install.state_dir``)."""
    roots: list[str] = []
    for variable, name in (("XDG_STATE_HOME", "guardtrellis"), ("LOCALAPPDATA", "GuardTrellis")):
        base = os.environ.get(variable, "")
        if base and os.path.isabs(base):
            for form in _paths.forms(os.path.join(base, name), None):
                if form.count("/") >= 2 and form not in roots:
                    roots.append(form)
    return roots


# GuardTrellis's plugins found by their manifests (WS2 review 1, S2), read once per hook
# run, and only when a call writes or runs something: folded paths.
_PLUGIN_DIRS: list[str] | None = None
_PLUGIN_ID = "guardtrellis@guardtrellis"
_CURSOR_PLUGIN = "guardtrellis-cursor"


def _small_json(path: str) -> Any:
    import json
    import stat

    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4 * 1024 * 1024:
            return None
        with open(path, "rb") as handle:
            return json.loads(handle.read())
    except (OSError, ValueError):
        return None


def _claude_plugin_dirs(home: str) -> list[str]:
    """Where Claude Code keeps or runs GuardTrellis's plugin (guardtrellis@guardtrellis):
    the copies it installed, and the plugin's folder in a marketplace added from a local
    folder, which it runs in place."""
    base = os.path.join(home, ".claude", "plugins")
    found: list[str] = []
    installed = _small_json(os.path.join(base, "installed_plugins.json"))
    plugins = installed.get("plugins") if isinstance(installed, dict) else None
    records = plugins.get(_PLUGIN_ID) if isinstance(plugins, dict) else None
    for record in records if isinstance(records, list) else []:
        path = record.get("installPath") if isinstance(record, dict) else None
        if isinstance(path, str) and os.path.isabs(path):
            found.append(path)
    known = _small_json(os.path.join(base, "known_marketplaces.json"))
    entry = known.get("guardtrellis") if isinstance(known, dict) else None
    source = entry.get("source") if isinstance(entry, dict) else None
    if isinstance(entry, dict) and isinstance(source, dict) and source.get("source") == "directory":
        root = entry.get("installLocation") or source.get("path")
        manifest = (
            _small_json(os.path.join(root, ".claude-plugin", "marketplace.json"))
            if isinstance(root, str) and os.path.isabs(root)
            else None
        )
        items = manifest.get("plugins") if isinstance(manifest, dict) else None
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue  # a malformed entry must not hide the others
            relative = item.get("source")
            if item.get("name") == "guardtrellis" and isinstance(relative, str):
                parts = relative.split("/")
                if relative.startswith("./") and ".." not in parts and isinstance(root, str):
                    found.append(os.path.join(root, *parts[1:]))
        if isinstance(root, str) and os.path.isabs(root) and isinstance(items, list):
            # The marketplace's own manifest: Claude Code finds the plugin through it
            # (WS2 review 2, S2).
            found.append(os.path.join(root, ".claude-plugin"))
    return found


def _cursor_plugin_dirs(home: str) -> list[str]:
    """Folders up to three levels under ~/.cursor/plugins whose manifest names
    guardtrellis-cursor (links are not followed)."""
    root = os.path.join(home, ".cursor", "plugins")
    found: list[str] = []
    seen = 0
    for directory, dirs, _ in os.walk(root, followlinks=False):
        depth = 0 if directory == root else directory[len(root) :].count(os.sep)
        seen += len(dirs)
        if depth >= 3 or seen > 2000:
            dirs[:] = []
        manifest = _small_json(os.path.join(directory, ".cursor-plugin", "plugin.json"))
        if isinstance(manifest, dict) and manifest.get("name") == _CURSOR_PLUGIN:
            found.append(directory)
    return found


def _plugin_dirs() -> list[str]:
    global _PLUGIN_DIRS
    if _PLUGIN_DIRS is None:
        folded: list[str] = []
        try:
            for home in _paths.homes():
                for path in [*_claude_plugin_dirs(home), *_cursor_plugin_dirs(home)]:
                    for form in _paths.forms(path, None):
                        if form.count("/") >= 3 and form not in folded:
                            folded.append(form)
        except Exception:
            pass
        _PLUGIN_DIRS = folded
    return _PLUGIN_DIRS


def _code(folded: Iterable[str], extra: Sequence[str]) -> str | None:
    folded = list(folded)
    state = _state_roots() if folded else []
    plugins = _plugin_dirs() if folded else []
    for form in folded:
        for code, pattern in _COMPILED:
            if pattern.search(form):
                return code
        for root in state:
            if form == root or form.startswith(root + "/"):
                return "self_protection_config"
        for root in plugins:
            if form == root or form.startswith(root + "/"):
                return "self_protection_host_config"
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
    """The command with quotes and backslash escapes removed, keeping what they quoted; a
    backslash-newline (a line continuation) goes, as the shell removes it."""
    out: list[str] = []
    index = 0
    while index < len(command):
        char = command[index]
        if char == "\\" and index + 1 < len(command):
            if command[index + 1] != "\n":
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


def _words(command: str, deadline: float) -> list[str]:
    """Every word of ``command`` with escapes removed, and again with backslashes kept (a
    Windows path), with ``~``, ``$HOME`` and ``${HOME}`` expanded and braces expanded."""
    from ._shell import Unread

    home = _paths.expand("~")
    # Only the lifecycle name set is needed here. Identical tokens expand the same
    # way in both readings. The shell analyzer still reads every occurrence in order.
    seen: set[str] = set()
    words: dict[str, None] = {}
    for text in (_unquote(command), command.replace("'", "").replace('"', "")):
        text = text.replace("${HOME}", home).replace("$HOME", home).replace("$(", " ")
        for token in _TOKEN_SPLIT.split(text):
            if time.thread_time() > deadline:
                raise Unread
            if not token or token in seen:
                continue
            seen.add(token)
            for expanded in _braces(token) if "{" in token else [token]:
                for word in _WORD_SPLIT.split(expanded):
                    if not word:
                        continue
                    words[_paths.expand(word)] = None
                    if "=" in word:
                        for part in word.split("=")[1:]:
                            if part:
                                words[_paths.expand(part)] = None
    if time.thread_time() > deadline:
        raise Unread
    return list(words)


def _basename(word: str) -> str:
    name = word.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].casefold()
    return name[:-4] if name.endswith(".exe") else name


def _base_dir(cwd: str | None) -> str:
    return cwd if cwd and os.path.isabs(cwd) else os.getcwd()


# The last name of every protected path holds one of these (each PROTECTED and _PTH
# pattern ends in such a name: test_selfprotect_speed).
_LAST_NAMES = (
    "claude", "codex", "cursor", "copilot", "guardtrellis", "settings", "hooks", ".pth",
    "-packages",
)  # fmt: skip


# More than a name in its directory, as os.path.join reads a word.
_PARTED = re.compile(r"[/\\:]" if os.name == "nt" else "/").search
_WINDOWS = os.name == "nt"
# Windows: past this many names looked up in one directory, it is listed once instead
# (``_checker``'s ``linked``), up to _LISTED names.
_LIST_AFTER = 16
_LISTED = 1 << 17
_REPARSE = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT


def _checker(extra: Sequence[str]) -> Callable[[str, str | None], str | None]:
    """``protected`` for the many words of one command, in linear time (wave 3: a
    1M-character command took 20 s). A path is checked in full only when its last name
    holds one of _LAST_NAMES or a protected root's own name, it is a link, or a directory
    above it might hold protected paths of any name. Each directory and path is judged
    once."""
    roots = [*_state_roots(), *_plugin_dirs(), *extra]
    names = {*_LAST_NAMES, *(root.rstrip("/").rsplit("/", 1)[-1] for root in roots)}
    holds = re.compile("|".join(re.escape(name) for name in sorted(names))).search
    whole: dict[str, bool] = {}
    seen: dict[tuple[str, str | None], str | None] = {}
    bases: dict[str | None, str] = {}

    def named(name: str) -> bool:
        text = unicodedata.normalize("NFKC", name).casefold()
        if not text.rstrip(". ") or ":" in text or "/" in text or "\\" in text:
            text = _paths.fold("/" + name)  # what folding keeps of it, exactly
            if text == "/":
                return True  # nothing: the path is its directory
        return holds(text) is not None

    asked: dict[str, int] = {}
    listings: dict[str, dict[str, bool] | None] = {}

    def listing(directory: str) -> dict[str, bool] | None:
        """Each name in ``directory`` as listed, and whether it is a reparse point (a link,
        junction or mount point): what one pass of scandir gives on Windows, where each
        os.lstat opens the file. None when it cannot be read, or past _LISTED names."""
        found: dict[str, bool] = {}
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    if len(found) >= _LISTED:
                        return None
                    info = entry.stat(follow_symlinks=False)
                    attributes = getattr(info, "st_file_attributes", 0)
                    found[entry.name] = entry.is_symlink() or bool(attributes & _REPARSE)
        except OSError:
            return None
        return found

    def linked(path: str) -> bool:
        # Only a link resolves elsewhere; on Windows also a junction or another reparse
        # point, or a short (8.3) name. There any existing path is taken as linked, unless
        # its directory, looked up often, was listed: then a name listed as it is written
        # and not a reparse point is not (a glob over 30,000 files took the hook past
        # SHELL_SECONDS on Windows, a full check for each).
        if not _WINDOWS:
            return os.path.islink(path)
        directory, name = os.path.split(path)
        if directory not in listings:
            asked[directory] = asked.get(directory, 0) + 1
            if asked[directory] <= _LIST_AFTER:
                return os.path.lexists(path)
            listings[directory] = listing(directory)
        listed = listings[directory]
        if listed is None or name not in listed:
            return os.path.lexists(path)  # unlisted: another spelling, or no such file
        return listed[name]

    def hot(directory: str) -> bool:
        if directory not in whole:
            top = directory  # up to a directory whose name or link could decide
            while top not in whole:
                parent, name = os.path.split(top)
                if parent == top or not name or named(name) or linked(top):
                    forms = _paths.forms(top, None)
                    whole[top] = (
                        _code([form.rstrip("/") + "/" for form in forms], extra) is not None
                    )
                    break
                top = parent
            whole[directory] = whole[top]
        return whole[directory]

    def check(path: str, cwd: str | None) -> str | None:
        key = (path, cwd)
        if key not in seen:
            try:
                if cwd not in bases:
                    bases[cwd] = os.path.normpath(_base_dir(cwd))
                raw = _paths.expand(path)
                if raw in ("", ".", "..") or _PARTED(raw):
                    lexical = os.path.normpath(os.path.join(bases[cwd], raw))
                    directory, name = os.path.split(lexical)
                else:  # a plain name: in the directory, as normpath would put it
                    directory, name = bases[cwd], raw
                    lexical = directory.rstrip(os.sep) + os.sep + name
                if len(lexical) > 4096:  # longer than any system call resolves: as written
                    seen[key] = _code([_paths.fold(lexical)], extra)
                    return seen[key]
                quiet = bool(name) and not (named(name) or linked(lexical) or hot(directory))
            except (OSError, ValueError):
                quiet = False
            seen[key] = None if quiet else protected(path, cwd, extra)
        return seen[key]

    return check


# How much of this thread's CPU reading a tool call's shell commands may take. Ordinary
# commands take milliseconds and big ones a second or two; a call that takes longer (a
# million characters built to be slow) is denied unread, leaving the hook's 20 s deadline
# its headroom for detection (wave 3). CPU time, so load and disk waits do not count.
SHELL_SECONDS = 5.0
BUDGET = "self_protection_budget_exceeded"


def _may_name_guardtrellis(command: str) -> bool:
    """Whether a word of ``command`` could have the base name guardtrellis (_words): its
    letters in a row once quotes and escapes go, or words made by braces or from home."""
    flat = re.sub(r"[\\'\"\n]", "", command).casefold()
    home = _paths.expand("~").casefold()
    return (
        "trellis" in flat
        or "{" in command
        or ("trellis" in home and ("~" in command or "HOME" in command))
    )


def _shell(
    command: str, cwd: str | None, extra: Sequence[str], clock: list[float] | None = None
) -> str | None:
    """A shell command: GuardTrellis's own install, uninstall or upgrade, or anything
    ``_shell.analyze`` finds would write a protected location. A command not read by
    ``clock`` (``[deadline]`` in ``time.thread_time``, SHELL_SECONDS from now by default)
    is denied as BUDGET."""
    from . import _shell as shell

    clock = clock or [time.thread_time() + SHELL_SECONDS]
    try:
        if _may_name_guardtrellis(command):
            names = {_basename(word) for word in _words(command, clock[0])}
            if "guardtrellis" in names and names & (_LIFECYCLE | _DESTRUCTIVE):
                return BINARY
        base = _base_dir(cwd)
        check = _checker(extra)
        dirs = _plugin_dirs()
        code = shell.analyze(
            command, base, check, extra, commands=_plugin_argv, dirs=dirs, clock=clock
        )
        if code is None and "\\" in command:
            # PowerShell and cmd write paths with backslashes, which a POSIX shell would
            # read as escapes: read the command again with them as separators.
            code = shell.analyze(
                command.replace("\\", "/"),
                base,
                check,
                extra,
                commands=_plugin_argv,
                dirs=dirs,
                clock=clock,
            )
    except shell.Unread:
        return BUDGET
    return code


# Package runners that run a package's CLI: ``npx [options] @anthropic-ai/claude-code ...``.
_RUNNERS = frozenset({"npx", "bunx", "pnpx"})
_RUNNER_VALUED = frozenset({"-p", "--package", "-c", "--call"})
# GuardTrellis's plugin as Claude Code's CLI names it, and the marketplace it ships in.
_PLUGIN_NAMES = frozenset({"guardtrellis", _PLUGIN_ID})
_MARKETPLACE = "guardtrellis"


def _plugin_argv(words: list[str], from_stdin: bool, before: Iterable[str]) -> str | None:
    """One command (after its wrappers, as ``_shell`` reads it): Claude Code's CLI
    disabling, uninstalling or removing GuardTrellis's plugin (``guardtrellis@guardtrellis``
    or ``guardtrellis``; ``--all``), or removing the marketplace named guardtrellis, which
    uninstalls its plugins. Through ``xargs`` (``from_stdin``) the names may come from the
    pipeline's earlier stages (``before``). Only a command the CLI runs counts, never the
    same words as another program's argument."""
    index = 0
    if words and _basename(words[0]) in _RUNNERS:
        index = 1
        while index < len(words) and words[index].startswith("-"):
            index += 2 if words[index] in _RUNNER_VALUED else 1
    if index >= len(words) or _basename(words[index]) not in ("claude", "claude-code"):
        return None
    args = [word.casefold() for word in words[index + 1 :]]
    plain = [word for word in args if not word.startswith("-")]
    flags = {word for word in args if word.startswith("-")}
    if len(plain) < 2 or plain[0] not in ("plugin", "plugins"):
        return None
    named = set(plain[2:])
    if from_stdin:
        named.update(word.casefold() for word in before)
    if plain[1] in ("disable", "uninstall", "remove", "rm"):
        if {"--all", "-a"} & flags or named & _PLUGIN_NAMES:
            return "self_protection_host_config"
    if plain[1] in ("marketplace", "marketplaces") and len(plain) >= 3:
        rest = set(plain[3:]) | (named if from_stdin else set())
        if plain[2] in ("remove", "rm") and _MARKETPLACE in rest:
            return "self_protection_host_config"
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
    clock = [time.thread_time() + SHELL_SECONDS]  # for all of the call's commands
    for key, value in strings:
        if len(value) > 1_000_000:
            return "self_protection_host_config"
        lowered = None if key is None else key.casefold()
        if name == "apply_patch" or value.lstrip().startswith("*** Begin Patch"):
            code = _patch(value, cwd, extra)
        elif shell or lowered in _COMMAND_KEYS:
            code = _shell(value, cwd, extra, clock)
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
