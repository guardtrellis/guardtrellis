"""Where each host reads hook config, per scope, and the entries GuardTrellis owns there.

One route per host:

- **Claude Code**: ``settings.json`` (``~/.claude``, the project's ``.claude``, or the
  managed-settings file); one matcher group per event, each handler with ``timeout`` 30 and
  ``onFailure: "block"`` (Claude Code 2.1.295+) on the events that can block, ``"continue"``
  on ``PostToolUseFailure``, which can only warn.
- **Codex**: ``hooks.json`` (``~/.codex``, the project's ``.codex``, or ``/etc/codex``),
  every handler with ``onFailure: "block"`` (Codex 0.173+). The command never changes
  between upgrades of a binary at the same path, because Codex trusts hooks by their hash.
- **Copilot**: a file of its own, ``guardtrellis.json``, in ``~/.copilot/hooks`` or the
  project's ``.github/hooks``, with ``bash`` and ``powershell`` commands, ``--event`` and an
  explicit ``timeoutSec``, each under a guard that answers when the hook cannot
  (``_guard.py``). No managed location is documented, so ``managed`` is refused.
- **Cursor**: ``hooks.json`` (``~/.cursor``, the project's ``.cursor``, or the enterprise
  location), each entry with ``failClosed: true``; for a project, sensitive files are also
  listed in ``.cursorignore``, because Cursor's file-read deny is not reliably enforced.

An entry is GuardTrellis's when its command runs ``guardtrellis`` (by file name, or
``-m guardtrellis``) with ``hook <host>``. Nothing else is ever changed.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import _guard

HOSTS = ("claude-code", "codex", "copilot", "cursor")
SCOPES = ("user", "project", "managed")
TIMEOUT_SECONDS = 30  # Above the hook's own 20 s deadline (cli/hook.py).
# Claude Code and Codex: the versions that honour `onFailure: "block"`; before them a failed
# hook lets the action through (Codex 0.173: WS2 review 1, B1). Copilot: before 1.0.115 a
# message sent while the agent works skips the prompt hook (Copilot CLI changelog).
MIN_VERSIONS = {"claude-code": (2, 1, 295), "codex": (0, 173, 0), "copilot": (1, 0, 115)}
BEFORE_MINIMUM = {"copilot": "prompts sent while the agent works are not checked"}

EVENTS = {
    "claude-code": ("UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure"),
    "codex": ("UserPromptSubmit", "PreToolUse", "PostToolUse"),
    "copilot": ("userPromptTransformed", "preToolUse", "postToolUse"),
    "cursor": (
        "beforeSubmitPrompt",
        "preToolUse",
        "beforeReadFile",
        "beforeTabFileRead",
        "beforeShellExecution",
        "beforeMCPExecution",
        "postToolUse",
        "afterShellExecution",
    ),
}
# Claude Code events where a failed hook should block. PostToolUseFailure can only warn
# (decision table): there "block" does what exit 2 does, which only shows stderr to the model
# once the tool has failed, so its entry says "continue" rather than leaving it unset, which
# Claude Code does not promise is the same (Sagar M1).
_BLOCK_ON_FAILURE = ("UserPromptSubmit", "PreToolUse", "PostToolUse")
# Events that take no matcher.
_NO_MATCHER = ("UserPromptSubmit",)

# .cursorignore lines (gitignore syntax) for the files the sensitive-path rules name.
CURSOR_IGNORE = (
    ".env",
    ".env.*",
    "!.env.example",
    "!.env.sample",
    "!.env.template",
    "*.env",
    ".envrc",
    "*.p8",
    "credentials",
    ".pgpass",
    ".vault-token",
    ".config/gh/hosts.yml",
    ".config/gcloud/credentials.db",
    ".config/gcloud/access_tokens.db",
    ".config/gcloud/application_default_credentials.json",
    ".config/gcloud/legacy_credentials/",
    ".gem/credentials",
    ".cargo/credentials*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.ppk",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    ".ssh/",
    ".aws/credentials",
    ".azure/",
    ".kube/config",
    ".docker/config.json",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    "credentials.json",
    "*.tfvars",
    "terraform.tfstate*",
    ".gnupg/",
    "*.kdbx",
)
IGNORE_BEGIN = "# >>> guardtrellis: sensitive files (guardtrellis install cursor) >>>"
IGNORE_END = "# <<< guardtrellis <<<"


@dataclass(frozen=True)
class Locations:
    """Where to look: the user's home, the project, and (for tests) a directory standing in
    for the filesystem root of managed locations."""

    home: Path
    project: Path
    platform: str = sys.platform
    managed_root: Path | None = None
    # Who must own managed locations: root (tests use their own uid).
    admin_uid: int = 0

    @classmethod
    def default(cls, cwd: Path | None = None) -> Locations:
        here = Path(cwd or os.getcwd()).absolute()
        return cls(home=Path.home(), project=project_root(here))

    def system(self, path: str) -> Path:
        if self.managed_root is None:
            return Path(path)
        return self.managed_root / path.lstrip("/").replace(":", "")


def project_root(start: Path) -> Path:
    """The nearest directory holding ``.git``, or ``start`` itself."""
    for directory in (start, *start.parents):
        if (directory / ".git").exists():
            return directory
    return start


@dataclass(frozen=True)
class Target:
    """One config file GuardTrellis writes for a host and scope. ``root`` is the directory
    the file must stay inside (symlinks may not lead elsewhere); ``kind`` is ``merge`` (a
    shared JSON file), ``own`` (a file only GuardTrellis writes) or ``ignore`` (a block in
    ``.cursorignore``)."""

    host: str
    scope: str
    path: Path
    root: Path
    kind: str = "merge"


class Refused(Exception):
    """Install cannot proceed; the message says why and what to do."""


def _managed(host: str, loc: Locations) -> Path | None:
    windows = loc.platform.startswith(("win", "cygwin"))
    mac = loc.platform == "darwin"
    if host == "claude-code":
        if windows:
            return loc.system("C:/Program Files/ClaudeCode/managed-settings.json")
        if mac:
            return loc.system("/Library/Application Support/ClaudeCode/managed-settings.json")
        return loc.system("/etc/claude-code/managed-settings.json")
    if host == "codex" and not windows:
        return loc.system("/etc/codex/hooks.json")
    if host == "cursor":
        if windows:
            return loc.system("C:/ProgramData/Cursor/hooks.json")
        if mac:
            return loc.system("/Library/Application Support/Cursor/hooks.json")
        return loc.system("/etc/cursor/hooks.json")
    return None


def targets(host: str, scope: str, loc: Locations) -> list[Target]:
    """The files ``install host --scope scope`` writes. Refused for an unknown pair."""
    if host not in HOSTS:
        raise Refused(f"unknown host; hosts: {', '.join(HOSTS)}")
    if scope not in SCOPES:
        raise Refused(f"unknown scope; scopes: {', '.join(SCOPES)}")
    home, project = loc.home, loc.project
    if scope == "managed":
        path = _managed(host, loc)
        if path is None:
            raise Refused(
                f"{host} has no documented managed hook location on this platform; deploy "
                "the user or project config with your device management instead"
            )
        return [Target(host, scope, path, path.parent)]
    if host == "claude-code":
        base = home / ".claude" if scope == "user" else project / ".claude"
        return [Target(host, scope, base / "settings.json", home if scope == "user" else project)]
    if host == "codex":
        base = home / ".codex" if scope == "user" else project / ".codex"
        return [Target(host, scope, base / "hooks.json", home if scope == "user" else project)]
    if host == "copilot":
        if scope == "user":
            return [
                Target(host, scope, home / ".copilot" / "hooks" / "guardtrellis.json", home, "own")
            ]
        path = project / ".github" / "hooks" / "guardtrellis.json"
        return [Target(host, scope, path, project, "own")]
    base = home / ".cursor" if scope == "user" else project / ".cursor"
    found = [Target(host, scope, base / "hooks.json", home if scope == "user" else project)]
    if scope == "project":
        found.append(Target(host, scope, project / ".cursorignore", project, "ignore"))
    return found


# --- Commands -----------------------------------------------------------------------------


def binary_argv() -> list[str]:
    """How a hook should run this GuardTrellis: the frozen binary, the console script, or
    this interpreter with ``-m guardtrellis`` isolated (``_isolation``) so a project's own
    files, environment and user site-packages cannot shadow the package. Paths are
    absolute but not resolved, so a stable link (``<prefix>/bin/guardtrellis``) survives
    upgrades."""
    if getattr(sys, "frozen", False):
        executable = os.path.abspath(sys.executable)
        return [_stable_binary_path(executable) or executable]
    argv0 = sys.argv[0] if sys.argv else ""
    if sys.platform == "win32" and argv0 and not os.path.isfile(argv0):
        # The console-script launcher (guardtrellis.exe) drops ".exe" from argv[0].
        argv0 += ".exe"
    name = os.path.basename(argv0).casefold()
    if name in ("guardtrellis", "guardtrellis.exe") and os.path.isfile(argv0):
        return [os.path.abspath(argv0)]
    return [os.path.abspath(sys.executable), *_isolation(), "-m", "guardtrellis"]


def _stable_binary_path(executable: str) -> str | None:
    """Recover a stable link only when it still leads to this exact frozen executable.

    PyInstaller can report the versioned copy behind a link. The install scripts and
    self-install record the link in a receipt. Homebrew manages its own links instead.
    """
    real = os.path.normcase(os.path.realpath(executable))
    receipt = os.path.join(os.path.dirname(real), "install-receipt.json")
    try:
        with open(receipt, "rb") as handle:
            stable = json.loads(handle.read(64 * 1024)).get("stable_path")
    except FileNotFoundError:
        return _homebrew_link(real)
    except (OSError, ValueError, AttributeError):
        return None
    if not isinstance(stable, str) or not os.path.isabs(stable) or not os.path.isfile(stable):
        return None
    return stable if os.path.normcase(os.path.realpath(stable)) == real else None


def _homebrew_link(real: str) -> str | None:
    """Recognise the formula's Cellar layout without searching PATH or running brew."""
    binary = Path(real)
    keg = binary.parent.parent
    cellar = keg.parent.parent
    if (
        sys.platform not in ("darwin", "linux")
        or cellar.name != "Cellar"
        or keg.parent.name != "guardtrellis"
        or binary != keg / "libexec" / "guardtrellis"
    ):
        return None
    link = cellar.parent / "bin" / "guardtrellis"
    if os.path.islink(link) and os.path.isfile(link) and os.path.realpath(link) == real:
        return str(link)
    return None


def _isolation() -> list[str]:
    """``-I`` (no user site-packages, no PYTHON* variables, no current directory on the
    path), unless the package itself lives in user site-packages, where ``-I`` could not
    import it: then ``-P -E``."""
    import site

    package = os.path.dirname(os.path.abspath(__file__))
    try:
        user = os.path.abspath(site.getusersitepackages())
    except (AttributeError, OSError):
        user = ""
    if user and (package + os.sep).startswith(user + os.sep):
        return ["-P", "-E"]
    return ["-I"]


def _quote(argv: Sequence[str], windows: bool) -> str:
    return subprocess.list2cmdline(list(argv)) if windows else shlex.join(argv)


def split_command(text: str, windows: bool) -> list[str]:
    """The argv of a command ``_quote`` wrote: shell words, or on Windows the words the
    Microsoft C runtime reads (``list2cmdline``'s inverse), where a backslash is literal
    unless it comes before a double quote. ValueError for unbalanced shell quotes."""
    if not windows:
        return shlex.split(text)
    words: list[str] = []
    word: list[str] = []
    started = quoted = False
    backslashes = 0
    for char in text:
        if char == "\\":
            backslashes += 1
            started = True
            continue
        if char == '"':
            word.append("\\" * (backslashes // 2))
            if backslashes % 2:
                word.append('"')
            else:
                quoted = not quoted
            backslashes, started = 0, True
            continue
        word.append("\\" * backslashes)
        backslashes = 0
        if char in " \t" and not quoted:
            if started:
                words.append("".join(word))
            word, started = [], False
            continue
        word.append(char)
        started = True
    word.append("\\" * backslashes)
    if started:
        words.append("".join(word))
    return words


def _powershell(argv: Sequence[str]) -> str:
    quoted = ["'" + item.replace("'", "''") + "'" for item in argv]
    return "& " + " ".join(quoted)


# Delivery's stable path (install.sh, install.ps1, ``self-install``) as each shell expands
# it for whoever runs the hook. ``install copilot --scope project --portable`` writes these,
# so a committed project file names no user, home folder or machine-specific path; every
# collaborator, and the cloud agent, needs GuardTrellis installed at the default location.
# Each command first refuses (exit 2, which Copilot treats as a failed hook) when that
# location would not be absolute: a relative XDG_DATA_HOME or HOME, or an unset or relative
# LOCALAPPDATA, would otherwise run a binary inside the repository or at a drive root.
PORTABLE_BASH_BINARY = "$d/guardtrellis/bin/guardtrellis"
PORTABLE_BASH_PREFIX = (
    'case "${XDG_DATA_HOME-}" in /*) d=$XDG_DATA_HOME ;; "") case "${HOME-}" in '
    "/*) d=$HOME/.local/share ;; *) exit 2 ;; esac ;; *) exit 2 ;; esac; "
    f'exec "{PORTABLE_BASH_BINARY}" '
)
# The same under Copilot's guard (_guard.py), where a refusal is a hook that did not run:
# ``g`` without a command answers for it.
PORTABLE_BASH_GUARDED = PORTABLE_BASH_PREFIX.replace("exit 2", "g").replace("exec ", "g ")
PORTABLE_POWERSHELL_BINARY = "$env:LOCALAPPDATA\\Programs\\GuardTrellis\\current\\guardtrellis.exe"
PORTABLE_POWERSHELL_GUARD = (
    "if ($env:LOCALAPPDATA -notmatch '^([A-Za-z]:\\\\|\\\\\\\\[^\\\\])') { exit 2 }; "
)
PORTABLE_POWERSHELL_GUARDED = PORTABLE_POWERSHELL_GUARD.replace("exit 2", "g")


def delivery_prefix(environ: Any, home: Path, windows: bool) -> Path:
    """Where install.sh and install.ps1 install by default, for this user."""
    if windows:
        local = environ.get("LOCALAPPDATA") or str(home / "AppData" / "Local")
        return Path(local) / "Programs" / "GuardTrellis"
    data = environ.get("XDG_DATA_HOME", "")
    # Absolute as POSIX reads it (as portable_problem does), whatever this host's rules.
    base = Path(data) if data.startswith("/") else home / ".local" / "share"
    return base / "guardtrellis"


def portable_problem(environ: Any, home: Path, platform: str) -> str | None:
    """Why the portable command refuses to run for this user (exit 2), or None."""
    if platform.startswith(("win", "cygwin")):
        local = environ.get("LOCALAPPDATA") or ""
        if not re.match(r"^([A-Za-z]:\\|\\\\[^\\])", local):
            return (
                "LOCALAPPDATA is not set to an absolute path, so the portable hooks refuse to run"
            )
        return None
    data = environ.get("XDG_DATA_HOME", "")
    if data and not data.startswith("/"):
        return "XDG_DATA_HOME is not an absolute path, so the portable hooks refuse to run"
    if not data and not str(home).startswith("/"):
        return "HOME is not an absolute path, so the portable hooks refuse to run"
    return None


def portable_binary(environ: Any, home: Path, platform: str) -> Path:
    """What the portable command runs for this user: the stable path under the default
    install prefix (see portable_problem for when it runs nothing)."""
    windows = platform.startswith(("win", "cygwin"))
    prefix = delivery_prefix(environ, home, windows)
    return prefix / "current" / "guardtrellis.exe" if windows else prefix / "bin" / "guardtrellis"


def is_portable(handler: object) -> bool:
    """Whether a Copilot hook entry runs the portable command."""
    text = handler.get("bash") if isinstance(handler, dict) else None
    return isinstance(text, str) and _guard.unguarded(text).startswith(
        (PORTABLE_BASH_PREFIX, PORTABLE_BASH_GUARDED)
    )


def hook_argv(
    host: str, binary: Sequence[str], event: str | None, policy: str | None = None
) -> list[str]:
    argv = [*binary, "hook", host, "--protocol", "1"]
    if policy is not None:
        argv += ["--policy", policy]
    if event is not None:
        argv += ["--event", event]
    return argv


def command(
    host: str, binary: Sequence[str], event: str | None, windows: bool, policy: str | None = None
) -> str:
    return _quote(hook_argv(host, binary, event, policy), windows)


def entries(
    host: str,
    binary: Sequence[str],
    platform: str,
    policy: str | None = None,
    portable: bool = False,
) -> dict[str, Any]:
    """The event -> entry GuardTrellis adds for ``host`` (a matcher group for Claude Code and
    Codex, a hook object for Copilot and Cursor). Every command names its event with
    ``--event``, so the hook knows it even when the event on stdin cannot be read. With
    ``portable`` (Copilot only), commands run delivery's stable path, not ``binary``."""
    windows = platform.startswith(("win", "cygwin"))
    out: dict[str, Any] = {}
    for event in EVENTS[host]:
        if host in ("claude-code", "codex"):
            handler: dict[str, Any] = {
                "type": "command",
                "command": command(host, binary, event, windows, policy),
                "timeout": TIMEOUT_SECONDS,
            }
            blocks = host == "codex" or event in _BLOCK_ON_FAILURE
            handler["onFailure"] = "block" if blocks else "continue"
            group: dict[str, Any] = {} if event in _NO_MATCHER else {"matcher": "*"}
            group["hooks"] = [handler]
            out[event] = group
        elif host == "copilot":
            # Audit never blocks, so nothing answers for its hook.
            guarded = policy != "audit"
            bash, powershell = _copilot_commands(binary, event, policy, portable, guarded)
            out[event] = {
                "type": "command",
                "bash": bash,
                "powershell": powershell,
                "timeoutSec": TIMEOUT_SECONDS,
            }
        else:
            out[event] = {
                "command": command(host, binary, event, windows, policy),
                "failClosed": True,
            }
            if event == "preToolUse":
                out[event]["matcher"] = "Read"
    return out


def _copilot_commands(
    binary: Sequence[str], event: str, policy: str | None, portable: bool, guarded: bool
) -> tuple[str, str]:
    """The ``bash`` and ``powershell`` commands of one Copilot entry."""
    argv = hook_argv("copilot", [] if portable else binary, event, policy)
    bash, powershell = shlex.join(argv), _powershell(argv)[2:]
    call = "g " if guarded else "& "
    if portable:
        prefix = PORTABLE_BASH_GUARDED if guarded else PORTABLE_BASH_PREFIX
        check = PORTABLE_POWERSHELL_GUARDED if guarded else PORTABLE_POWERSHELL_GUARD
        bash = prefix + bash
        powershell = f'{check}{call}"{PORTABLE_POWERSHELL_BINARY}" {powershell}'
    else:
        bash = ("g " if guarded else "") + bash
        powershell = call + powershell
    if guarded:
        return _guard.sh(event) + bash, _guard.powershell(event) + powershell
    return bash, powershell


def copilot_document(
    binary: Sequence[str], platform: str, policy: str | None = None, portable: bool = False
) -> dict[str, Any]:
    found = entries("copilot", binary, platform, policy, portable)
    return {"version": 1, "hooks": {event: [entry] for event, entry in found.items()}}


def _command_policy(text: str) -> str | None:
    """The ``--policy`` in one command, in either form the hook accepts (``--policy NAME``
    or ``--policy=NAME``), quoted or not."""
    words = [word.strip("'\"") for word in _tokens(text.replace("\\", "/"))]
    for index, word in enumerate(words):
        name, separator, value = word.partition("=")
        if name != "--policy":
            continue
        if separator:
            return value
        if index + 1 < len(words):
            return words[index + 1]
    return None


def policies_of(handler: object) -> set[str | None]:
    """The ``--policy`` of each command of a hook entry (None for a command without one)."""
    return {_command_policy(text) for text in handler_commands(handler) if isinstance(text, str)}


def policy_of(handler: object) -> str | None:
    """The ``--policy`` a GuardTrellis hook entry was given, if any."""
    return next((item for item in policies_of(handler) if item is not None), None)


def _tokens(text: str) -> list[str]:
    try:
        return shlex.split(text, posix=True)
    except ValueError:
        return text.split()


def runs_guardtrellis(text: object, host: str | None = None) -> bool:
    """Whether a hook command runs GuardTrellis's hook (for ``host``, when given)."""
    if not isinstance(text, str):
        return False
    words = [word.strip("'\"&") for word in _tokens(text.replace("\\", "/"))]
    names = [os.path.basename(word).casefold() for word in words]
    ours = any(name in ("guardtrellis", "guardtrellis.exe") for name in names) or any(
        words[index] == "-m" and words[index + 1] == "guardtrellis"
        for index in range(len(words) - 1)
    )
    if not ours or "hook" not in words:
        return False
    at = words.index("hook")
    return host is None or (at + 1 < len(words) and words[at + 1] == host)


def handler_commands(handler: object) -> list[object]:
    """The command strings of one hook object (any host's shape)."""
    if not isinstance(handler, dict):
        return []
    return [handler.get(key) for key in ("command", "bash", "powershell") if key in handler]


def is_ours(handler: object, host: str) -> bool:
    commands = handler_commands(handler)
    return bool(commands) and all(runs_guardtrellis(item, host) for item in commands)


def mentions_guardtrellis(handler: object) -> bool:
    return any(
        isinstance(item, str) and "guardtrellis" in item.casefold()
        for item in handler_commands(handler)
    )
