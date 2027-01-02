"""``guardtrellis doctor [--host HOST] [--json] [--verify-attestation]``: read-only checks,
one line each with its fix (docs/spec/hook-cli.md).

Checks: the binary's path, SHA-256, version and attestation (WS1.5's ``delivery``); the
hook protocol; config (WS1.6) and the audit log (WS1.7) where present; and per host, the
host's version against the minimum GuardTrellis needs (Claude Code 2.1.295 and Codex 0.173 for
``onFailure``), whether its hooks are installed and not duplicated (GuardTrellis's plugin
for the host counts as installed only when it runs GuardTrellis's hooks, failing closed, and
Claude Code's settings let it run: ``cli/_plugins.py``; one that does not is a warning, and
one beside installed hooks is a duplicate: one install route per host), whether they were
edited after install, are an older form than this release writes (``guardtrellis upgrade``
rewrites them), or point at another binary, whether that binary exists, and the host
settings that would switch them off (Claude Code's ``disableAllHooks``), and whether
GuardTrellis's entries changed or vanished since install (compared with the digest the
install receipt holds: self-protection cannot see every edit, Cursor's own edit tool
included), and whether managed config is owned by root and writable by no one else. The
hooks line names the policy the entries run; a scope that runs ``audit`` (nothing is
blocked), one without an install receipt, and one whose entries and receipt name
different policies each warn. Every fix that reinstalls names the scope and the
``--policy`` install was given.
Nothing is written. Exit 0 when every check passes, 1 when any warns; ``info`` lines never fail.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Collection, Sequence
from pathlib import Path
from typing import Any

from . import _guard
from . import _hostconfig as hc
from ._delivery import Check
from ._hostconfig import Locations, Refused

Runner = Callable[[Sequence[str]], str | None]
_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_EXECUTABLES = {"claude-code": "claude", "codex": "codex", "copilot": "copilot", "cursor": "cursor"}
_USAGE = "usage: guardtrellis doctor [--host HOST] [--json] [--verify-attestation]\n"


def _absolute(path: str) -> bool:
    if sys.platform == "win32":
        # Not "\\foo" or "C:foo": those are relative to the current drive or directory.
        return bool(re.match(r"^([A-Za-z]:[\\/]|\\\\)", path))
    return path.startswith("/")


def _same_place(a: str, b: str) -> bool:
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def clean_path() -> list[str]:
    """PATH without empty, "." or other relative entries, or the current directory itself:
    a repository (the usual current directory) must not choose what doctor runs.

    An absolute entry below the repository is still searched (``<repo>/node_modules/.bin``,
    which ``npm run`` puts first), as WS1.5's delivery does: doctor run that way would run
    a ``claude`` the repository provides there. Run doctor from a shell, not from a package
    script, where that matters (int-fix 1 review, N7)."""
    separator = ";" if sys.platform == "win32" else os.pathsep
    here = os.getcwd()
    raw = os.environ.get("PATH", "")
    return [d for d in raw.split(separator) if d and _absolute(d) and not _same_place(d, here)]


def find_executable(name: str) -> str | None:
    """The absolute path of host CLI ``name`` on the cleaned PATH (as WS1.5's delivery
    finds its tools). ``shutil.which`` is not used: it searches relative entries, and on
    Windows the current directory first, so a repository holding claude.cmd would be run.
    On Windows ``name.exe``, then ``name.cmd`` (npm's shims), from absolute entries only."""
    names = [f"{name}.exe", f"{name}.cmd"] if sys.platform == "win32" else [name]
    for directory in clean_path():
        for filename in names:
            candidate = os.path.join(directory, filename)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
    return None


def run_version(argv: Sequence[str]) -> str | None:
    """The first line ``argv`` prints, or None when it cannot run. The program is looked up
    on the cleaned PATH only (``find_executable``)."""
    found = find_executable(argv[0])
    if found is None:
        return None
    try:
        # As UTF-8 whatever the locale: in cp1252 (Windows) or ASCII a byte the encoding does
        # not define raised UnicodeDecodeError out of doctor.
        proc = subprocess.run(
            [found, *argv[1:]],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    lines = (proc.stdout or proc.stderr).strip().splitlines()
    return lines[0] if proc.returncode == 0 and lines else None


def _version_check(host: str, runner: Runner) -> Check:
    name = f"{host} version"
    output = runner([_EXECUTABLES[host], "--version"])
    if output is None:
        return Check(name, True, f"`{_EXECUTABLES[host]}` not found on PATH", info=True)
    match = _VERSION.search(output)
    if match is None:
        return Check(name, True, "version unknown", info=True)
    found = tuple(int(part) for part in match.groups())
    minimum = hc.MIN_VERSIONS.get(host)
    text = ".".join(match.groups())
    if minimum is not None and found < minimum:
        needed = ".".join(map(str, minimum))
        return Check(
            name,
            False,
            f"{text} is older than {needed}: "
            f"{hc.BEFORE_MINIMUM.get(host, 'a failed hook lets the action through')}",
            f"update {host} to {needed} or later",
        )
    return Check(name, True, text)


def _load(path: Path) -> Any:
    try:
        if os.path.islink(path) or not path.is_file():
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _ours(data: Any, host: str) -> dict[str, list[Any]]:
    from .install import our_entries

    return our_entries(data, host)


def _binary_of(entry: Any, windows: bool = False) -> list[str] | None:
    """The argv before ``hook`` in an entry's command: the binary it runs. ``windows``: the
    entries were written for Windows, whose ``command`` follows its own quoting rules
    (Copilot's ``bash`` is a shell command everywhere)."""
    handlers = entry.get("hooks") if isinstance(entry, dict) and "hooks" in entry else [entry]
    for handler in handlers if isinstance(handlers, list) else []:
        if not isinstance(handler, dict):
            continue
        shell = "bash" in handler
        text = handler.get("bash", handler.get("command"))
        if isinstance(text, str):
            try:
                words = hc.split_command(_guard.unguarded(text), windows and not shell)
            except ValueError:
                continue
            if "hook" in words:
                return words[: words.index("hook")]
    return None


def _host_checks(
    host: str, loc: Locations, explicit: bool, runner: Runner, state: Path
) -> list[Check]:
    from .install import (
        entries_digest,
        entry_policies,
        managed_problems,
        policy_name,
        read_receipt,
        recorded_policy,
    )

    checks = [_version_check(host, runner)]
    installed: dict[str, Path] = {}
    # Per installed file: its scope and the --policy install recorded (fixes name both),
    # the policies its entries run, receipts missing or disagreeing, scopes running audit.
    fixes: dict[str, tuple[str, str | None]] = {}
    running: dict[str, str] = {}
    unreceipted: list[tuple[str, Path]] = []
    disagree: list[tuple[str, Path, str]] = []
    audit_runs: list[tuple[str, Path]] = []
    tampered: list[str] = []
    removed: list[str] = []
    unsafe: list[str] = []
    edited: list[str] = []
    older: list[str] = []
    moved: list[str] = []
    missing: list[str] = []
    duplicated: list[str] = []
    current = hc.binary_argv()
    # Files whose entries are (or, per the receipt, were) portable: their fix says --portable.
    portable_paths: set[str] = set()
    for scope in hc.SCOPES:
        try:
            selected = hc.targets(host, scope, loc)
        except Refused:
            continue
        for target in selected:
            if target.kind == "ignore":
                continue
            receipt = read_receipt(state, target)
            if receipt is not None and receipt.get("portable") is True:
                portable_paths.add(str(target.path))
            ours = _ours(_load(target.path), host)
            recorded = recorded_policy(receipt)
            # A fix names the receipt's policy only where the entries run it (review 2,
            # S1); a policy nothing confirms is the user's to choose (--policy NAME).
            runs = entry_policies(ours)
            agreed = (
                receipt is not None
                and runs == {recorded}
                and (receipt.get("policy") is None or recorded is not None)
            )
            if agreed or (not ours and recorded is None):
                fixes[str(target.path)] = (scope, recorded)
            else:
                fixes[str(target.path)] = (scope, _CHOOSE)
            unchanged = False
            if receipt is not None and receipt.get("entries_sha256"):
                try:
                    text = target.path.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    text = ""
                if not ours:
                    removed.append(str(target.path))
                elif entries_digest(text, host) != receipt["entries_sha256"]:
                    tampered.append(str(target.path))
                else:
                    unchanged = True
            if not ours:
                continue
            installed[scope] = target.path
            running[scope] = ", ".join(sorted(policy_name(item) for item in runs))
            if receipt is None:
                unreceipted.append((scope, target.path))
            elif runs != {recorded} or (receipt.get("policy") is not None and recorded is None):
                disagree.append((scope, target.path, f"install recorded {policy_name(recorded)}"))
            if "audit" in runs:
                audit_runs.append((scope, target.path))
            if scope == "managed":
                unsafe.extend(managed_problems(target.path, loc))
            if any(len(items) > 1 for items in ours.values()):
                duplicated.append(str(target.path))
            first = next(iter(ours.values()))[0]
            binary = _binary_of(first, loc.platform.startswith(("win", "cygwin"))) or []
            inner = first.get("hooks") if isinstance(first, dict) else None
            handlers: list[Any] = inner if isinstance(inner, list) else [first]
            # Entries whose digest matches the receipt are as installed: a disagreement
            # with the receipt's policy is the receipt check's. Otherwise they must be the
            # canonical entries for the policy they run themselves.
            policy = next((hc.policy_of(h) for h in handlers if hc.policy_of(h)), None)
            # A portable entry (install --portable) runs delivery's stable path as the shell
            # expands it for whoever runs the hook: check that path for this user instead.
            portable = any(hc.is_portable(h) for h in handlers)
            expected = hc.entries(host, binary, loc.platform, policy, portable)
            differs = set(ours) != set(expected) or any(
                items[0] != expected[event] for event, items in ours.items() if event in expected
            )
            if differs and unchanged:
                # As installed, but not the form this GuardTrellis writes (a Codex entry
                # without onFailure "block", say): upgrade rewrites it, even at the same
                # binary path (WS2 review 2, N2).
                older.append(str(target.path))
            elif differs:
                edited.append(str(target.path))
            if portable:
                portable_paths.add(str(target.path))
                refused = hc.portable_problem(os.environ, loc.home, loc.platform)
                stable = str(hc.portable_binary(os.environ, loc.home, loc.platform))
                if refused is not None:
                    missing.append(f"(the portable command: {refused})")
                elif not os.access(stable, os.X_OK):
                    missing.append(stable)
                continue
            if binary and binary != current:
                moved.append(str(target.path))
            if binary and not os.access(binary[0], os.X_OK):
                missing.append(binary[0])
    if removed or tampered:
        parts = []
        if removed:
            parts.append(f"GuardTrellis's entries were removed from {', '.join(removed)}")
        if tampered:
            parts.append(f"its entries changed since install in {', '.join(tampered)}")
        checks.append(
            Check(
                f"{host} entries",
                False,
                "; ".join(parts) + " (an agent or another program edited the hook config)",
                f"{_install_fix(host, fixes, [*tampered, *removed], portable_paths)} restores "
                "them; review "
                "who changed the file",
            )
        )
    if unsafe:
        checks.append(
            Check(
                f"{host} managed",
                False,
                "managed hook config can be changed by non-administrators: " + "; ".join(unsafe),
                "chown root and chmod go-w the file and the directories above it",
            )
        )
    name = f"{host} hooks"
    # One install route per host (WS2): GuardTrellis's plugin for the host is a route only
    # when it really runs GuardTrellis's hooks, failing closed (cli/_plugins.py); a plugin
    # that does not is reported, never counted.
    from . import _plugins

    plugins = _plugins.find(host, loc)
    plugin = next((item.path for item in plugins if item.protects), None)
    for item in plugins:
        if not item.protects:
            checks.append(
                Check(
                    f"{host} plugin",
                    False,
                    f"the GuardTrellis plugin in {item.path} is not a working route: "
                    f"{item.summary()}",
                    item.problems[0][1],
                )
            )
        for why, fix in item.warnings:
            checks.append(Check(f"{host} plugin", False, f"{item.path}: {why}", fix))
    if not installed:
        if plugin is not None:
            checks.append(Check(name, True, f"provided by the GuardTrellis plugin ({plugin})"))
            checks.extend(_host_settings(host, loc, installed))
        else:
            checks.append(
                Check(
                    name,
                    not explicit,
                    "not installed",
                    f"guardtrellis install {host}" if explicit else None,
                    info=not explicit,
                )
            )
        return checks
    where = ", ".join(
        f"{scope} ({path}; policy: {running.get(scope, 'unknown')})"
        for scope, path in installed.items()
    )
    if plugin is not None:
        checks.append(
            Check(
                name,
                False,
                f"two routes run GuardTrellis's hooks: the GuardTrellis plugin ({plugin}) and "
                f"guardtrellis install: {where}",
                f"keep one: disable the plugin, or guardtrellis uninstall {host} --scope "
                f"{next(iter(installed))}",
            )
        )
    elif len(installed) > 1 or duplicated:
        checks.append(
            Check(
                name,
                False,
                f"installed more than once: {where}",
                f"keep one: guardtrellis uninstall {host} --scope SCOPE",
            )
        )
    else:
        checks.append(Check(name, True, f"installed: {where}"))
    for scope, path in audit_runs:
        checks.append(
            Check(
                f"{host} policy",
                False,
                f"the hooks in {path} run the audit policy: nothing is blocked; findings are "
                "only warned about and logged",
                f"guardtrellis install {host} --scope {scope} for the default policy, or "
                "--policy NAME for another one",
            )
        )
    for scope, path in unreceipted:
        checks.append(
            Check(
                f"{host} receipt",
                False,
                f"no install receipt for {path}: which policy install was given, and whether "
                f"the entries changed since, cannot be told (they run {running[scope]}); "
                "upgrade refuses until it is settled",
                f"guardtrellis install {host} --scope {scope} --policy NAME, with the policy "
                "you want",
            )
        )
    for scope, path, recorded_text in disagree:
        checks.append(
            Check(
                f"{host} receipt",
                False,
                f"the entries in {path} run {running[scope]} but {recorded_text}: the hook "
                "config or the receipt was edited; upgrade refuses until it is settled",
                f"guardtrellis install {host} --scope {scope} --policy NAME, with the policy "
                "you want",
            )
        )
    edited = [path for path in edited if path not in tampered]
    if edited:
        fix = f"{_install_fix(host, fixes, edited, portable_paths)} restores them"
        if host == "codex":
            fix += "; Codex will then ask you to trust the hook again"
        checks.append(
            Check(f"{host} entries", False, f"edited after install: {', '.join(edited)}", fix)
        )
    if older:
        fix = f"guardtrellis upgrade {host}"
        if host == "codex":
            fix += " (Codex will ask you to trust the changed hook)"
        checks.append(
            Check(
                f"{host} entries",
                False,
                f"the entries in {', '.join(older)} are an older form than this GuardTrellis "
                "writes",
                fix,
            )
        )
    if moved:
        fix = f"guardtrellis upgrade {host}"
        if host == "codex":
            fix += " (Codex will ask you to trust the changed hook)"
        checks.append(
            Check(
                f"{host} binary path", False, f"hooks call another binary: {', '.join(moved)}", fix
            )
        )
    if missing:
        checks.append(
            Check(
                f"{host} binary",
                False,
                f"hooks call a binary that is missing: {', '.join(sorted(set(missing)))}",
                f"reinstall GuardTrellis, then guardtrellis upgrade {host}",
            )
        )
    checks.extend(_host_settings(host, loc, installed))
    return checks


# A fix's --policy when the receipt's is not confirmed by the entries: the user chooses.
_CHOOSE = "NAME"


def _install_fix(
    host: str,
    fixes: dict[str, tuple[str, str | None]],
    paths: list[str],
    portable: Collection[str] = (),
) -> str:
    """The install command that puts back the entries of the first of ``paths``: its
    scope, ``--portable`` for a portable file, and the --policy install recorded when the
    entries confirm it, else ``--policy NAME`` for the user to choose."""
    first = next((path for path in paths if path in fixes), None)
    scope, policy = fixes[first] if first is not None else (None, None)
    command = f"guardtrellis install {host}"
    if scope is not None:
        command += f" --scope {scope}"
    if first is not None and first in portable:
        command += " --portable"
    if policy == _CHOOSE:
        command += f" --policy {_CHOOSE} (choose the policy)"
    elif policy is not None:
        command += f" --policy {policy}"
    return command


# Variables that move where a host reads its user hooks; install writes the default place.
_HOST_HOMES = {"codex": ("CODEX_HOME", ".codex"), "copilot": ("COPILOT_HOME", ".copilot")}


def _host_settings(host: str, loc: Locations, installed: dict[str, Path]) -> list[Check]:
    checks: list[Check] = []
    if host in _HOST_HOMES and "user" in installed:
        variable, folder = _HOST_HOMES[host]
        moved = os.environ.get(variable, "")
        if moved and not _same_place(moved, str(loc.home / folder)):
            checks.append(
                Check(
                    f"{host} home",
                    False,
                    f"{variable} is set to {moved}: {host} reads user hooks from there, not from "
                    f"{installed['user']}, which install wrote, so they do not run",
                    f"guardtrellis uninstall {host} --scope user, then guardtrellis install "
                    f"{host} --scope project; or unset {variable}",
                )
            )
    if host == "claude-code":
        files = [
            loc.home / ".claude" / "settings.json",
            loc.home / ".claude" / "settings.local.json",
            loc.project / ".claude" / "settings.json",
            loc.project / ".claude" / "settings.local.json",
        ]
        try:
            files += [t.path for t in hc.targets(host, "managed", loc)]
        except Refused:
            pass
        for path in files:
            data = _load(path)
            if not isinstance(data, dict):
                continue
            if data.get("disableAllHooks") is True:
                checks.append(
                    Check(
                        "claude-code settings",
                        False,
                        f"disableAllHooks is on in {path}: no hook runs",
                        f"remove disableAllHooks from {path}",
                    )
                )
            if data.get("allowManagedHooksOnly") is True and "managed" not in installed:
                checks.append(
                    Check(
                        "claude-code settings",
                        False,
                        f"allowManagedHooksOnly is on in {path}: only managed hooks run",
                        "guardtrellis install claude-code --scope managed",
                    )
                )
    if host == "codex":
        checks.append(
            Check(
                "codex trust",
                True,
                "Codex runs a hook only once it is trusted; GuardTrellis cannot read that state",
                "open /hooks in Codex and trust GuardTrellis's hooks if it asks",
                info=True,
            )
        )
    if host == "cursor" and "project" in installed:
        ignore = loc.project / ".cursorignore"
        try:
            present = hc.IGNORE_BEGIN in ignore.read_text(encoding="utf-8")
        except OSError:
            present = False
        if not present:
            checks.append(
                Check(
                    "cursor .cursorignore",
                    False,
                    "the sensitive-file list is missing from .cursorignore",
                    "guardtrellis install cursor --scope project",
                )
            )
    return checks


def run(
    hosts: Sequence[str],
    *,
    loc: Locations,
    explicit: bool = False,
    runner: Runner = run_version,
    verify_attestation: bool = False,
    state: Path | None = None,
) -> tuple[list[Check], dict[str, Any] | None]:
    """Every check, and WS1.5's binary info (or None)."""
    from .. import __version__
    from . import _audit, _config, _delivery

    checks, binary = _delivery.binary_checks(verify_attestation=verify_attestation)
    checks.append(Check("version", True, f"guardtrellis {__version__}, hook protocol 1"))
    try:
        explained = _config.explain(str(loc.project))
    except _config.Unavailable as error:
        explained = None
        checks.append(
            Check(
                "config",
                False,
                f"the configuration subsystem is broken ({error}); every hook event is blocked",
                "reinstall GuardTrellis",
            )
        )
    except Exception:
        explained = {"failed_closed": True, "issues": ["config could not be read"]}
    if explained is not None and explained.get("failed_closed"):
        issues = "; ".join(str(item) for item in explained.get("issues", [])) or "unusable"
        checks.append(
            Check(
                "config",
                False,
                f"config fails closed (every action blocks): {issues}",
                "fix the named file",
            )
        )
    elif explained is not None:
        checks.append(Check("config", True, f"policy {explained.get('policy')}"))
    audit = _audit.summary()
    if audit is not None:
        counts = ", ".join(f"{k} {v}" for k, v in sorted(audit["counts"].items())) or "empty"
        checks.append(Check("audit", True, f"{audit['path']}: {counts}", info=True))
    from .install import state_dir

    receipts = state or state_dir()
    for host in hosts:
        checks.extend(_host_checks(host, loc, explicit, runner, receipts))
    return checks, binary


def render(checks: Sequence[Check]) -> str:
    lines = []
    for check in checks:
        status = "info" if check.info else ("ok" if check.ok else "warn")
        fix = f" -- fix: {check.fix}" if check.fix and not check.ok else ""
        lines.append(f"{status:<5} {check.name}: {check.message}{fix}")
    return "\n".join(lines) + "\n"


def main(args: Sequence[str]) -> int:
    host: str | None = None
    as_json = verify = False
    items = list(args)
    try:
        while items:
            item = items.pop(0)
            if item == "--json":
                as_json = True
            elif item == "--verify-attestation":
                verify = True
            elif item == "--host" and items:
                host = items.pop(0)
            elif item.startswith("--host="):
                host = item.partition("=")[2]
            else:
                raise ValueError(item)
        if host is not None and host not in hc.HOSTS:
            raise ValueError(host)
    except ValueError:
        sys.stderr.write(_USAGE)
        return 2
    checks, binary = run(
        [host] if host else list(hc.HOSTS),
        loc=Locations.default(),
        explicit=host is not None,
        verify_attestation=verify,
    )
    ok = all(check.ok or check.info for check in checks)
    if as_json:
        body = {
            "ok": ok,
            "checks": [
                {"name": c.name, "ok": c.ok, "info": c.info, "message": c.message, "fix": c.fix}
                for c in checks
            ],
            "binary": binary,
        }
        sys.stdout.write(json.dumps(body, indent=2) + "\n")
    else:
        sys.stdout.write(render(checks))
    return 0 if ok else 1
