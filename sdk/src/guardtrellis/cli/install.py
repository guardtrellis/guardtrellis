"""``guardtrellis install HOST [--scope user|project|managed] [--policy NAME] [--dry-run]``,
``guardtrellis uninstall HOST [--scope ...] [--dry-run]`` and
``guardtrellis upgrade [HOST] [--dry-run]`` (docs/spec/hook-cli.md).

Install adds GuardTrellis's own entries to the host's hook config, calling this binary by
its absolute path, and changes nothing else: other hooks stay, a file it cannot parse or a
key of the wrong type is refused, never overwritten. Every GuardTrellis entry is written in
its canonical form, from install's own arguments (the binary, the host, the event and
``--policy``) and nothing else: an entry someone edited is replaced, and its flags are
never copied to the others. Re-running it (or ``upgrade``, which keeps the policy the
entries run only when every entry is as install wrote it and agrees with install's
receipt, and otherwise refuses) replaces only GuardTrellis's entries, so
with the binary at the same path the file is byte-identical, which keeps Codex from asking
to trust the hook again. Uninstall removes exactly what install added, leaving the file
byte-identical to before, or removing it and the directories install created when there
was none.

``install copilot --scope project --portable`` writes commands that run delivery's stable
path (``${XDG_DATA_HOME:-$HOME/.local/share}/guardtrellis/bin/guardtrellis``, and
``$env:LOCALAPPDATA\\Programs\\GuardTrellis\\current\\guardtrellis.exe`` for PowerShell) as
each collaborator's shell expands it, so the shared file names no user or machine path.
Upgrade keeps such entries portable.

That works without copying the config anywhere (settings files can hold credentials):
edits are made in the file's own text (``_jsonedit``), and a small receipt in the user's
state directory records only whether the file existed and which containers and directories
install created.

Safety: config files are written by renaming a temporary file into place in the same
directory, and never through a link. A config path that is itself a symbolic link, that
passes through a link owned by another user, or that resolves outside the location the
host reads from, is refused. One route per host: when a GuardTrellis plugin or another
GuardTrellis hook is already active for the host, or GuardTrellis is installed in another
scope, install says so and stops.

Exit status: 0 done (or nothing to do), 1 refused, 2 usage error, 3 I/O error.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import _hostconfig as hc
from . import _jsonedit as je
from ._hostconfig import Locations, Refused, Target

RECEIPT_SCHEMA = 1
_USAGE = (
    "usage: guardtrellis install HOST [--scope user|project|managed] [--policy NAME] "
    "[--dry-run] [--portable]\n"
    "       guardtrellis uninstall HOST [--scope user|project|managed] [--dry-run]\n"
    "       guardtrellis upgrade [HOST] [--dry-run]\n"
)


def state_dir(environ: Any = None, home: Path | None = None, platform: str | None = None) -> Path:
    """Where install receipts live, beside the audit log's directory."""
    environ = os.environ if environ is None else environ
    home = home or Path.home()
    if (platform or sys.platform).startswith("win"):
        local = environ.get("LOCALAPPDATA")
        return Path(local or home / "AppData" / "Local") / "GuardTrellis" / "installs"
    state = environ.get("XDG_STATE_HOME", "")
    base = Path(state) if os.path.isabs(state) else home / ".local" / "state"
    return base / "guardtrellis" / "installs"


# --- Safe file operations -------------------------------------------------------------


def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def check_path(path: Path, root: Path) -> None:
    """Refuse a config path GuardTrellis must not write: a symbolic link, a path through a
    link owned by another user, or one that resolves outside ``root``."""
    if os.path.islink(path):
        raise Refused(
            f"{path} is a symbolic link; GuardTrellis writes only regular files it can "
            "replace in place. Replace the link with a regular file, or use another scope"
        )
    try:
        relative = path.relative_to(root)
    except ValueError:
        raise Refused(f"{path} is outside {root}") from None
    current = root
    for part in ("", *relative.parts[:-1]):
        current = current / part if part else current
        if os.path.islink(current) and hasattr(os, "getuid"):
            if os.lstat(current).st_uid != os.getuid():
                raise Refused(f"{current} is a link owned by another user; refusing to follow it")
    if not root.exists():
        return  # Created fresh, directory by directory, with nothing to follow.
    existing = path.parent
    while not existing.exists() and existing != root:
        existing = existing.parent
    if not _within(os.path.realpath(existing), os.path.realpath(root)):
        raise Refused(f"{path} resolves outside {root}; refusing to write there")


def _read(path: Path) -> bytes | None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise Refused(f"{path} is not a regular file")
    with open(path, "rb") as handle:
        return handle.read()


def _mkdirs(directory: Path, root: Path) -> list[str]:
    """Create the missing directories from ``root`` down to ``directory``; their paths."""
    created: list[str] = []
    missing: list[Path] = []
    current = directory
    while not current.exists():
        if os.path.islink(current):
            raise Refused(f"{current} is a dangling link; refusing to create through it")
        missing.append(current)
        if current == root or current == current.parent:
            break
        current = current.parent
    for item in reversed(missing):
        os.mkdir(item, 0o755)
        created.append(str(item))
    return created


def _write(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` by renaming a temporary file into place."""
    try:
        mode = stat.S_IMODE(os.lstat(path).st_mode)
    except FileNotFoundError:
        mode = 0o644
    descriptor, temporary = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".guardtrellis"
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        if os.path.islink(path):
            raise Refused(f"{path} became a symbolic link; refusing to replace it")
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _delete(path: Path) -> None:
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode):
        raise Refused(f"{path} is not a regular file; refusing to remove it")
    os.unlink(path)


def _remove_dirs(directories: Sequence[str]) -> None:
    for item in sorted(directories, key=len, reverse=True):
        path = Path(item)
        try:
            if not os.path.islink(path) and path.is_dir() and not any(path.iterdir()):
                os.rmdir(path)
        except OSError:
            pass


# --- Receipts --------------------------------------------------------------------------


def _receipt_path(state: Path, target: Target) -> Path:
    key = hashlib.sha256(str(target.path.absolute()).encode("utf-8")).hexdigest()[:32]
    return state / f"{key}.json"


def read_receipt(state: Path, target: Target) -> dict[str, Any] | None:
    path = _receipt_path(state, target)
    try:
        if os.path.islink(path):
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("schema") != RECEIPT_SCHEMA:
        return None
    if data.get("path") != str(target.path.absolute()):
        return None
    return data


def _save_receipt(state: Path, target: Target, receipt: dict[str, Any] | None) -> None:
    path = _receipt_path(state, target)
    if receipt is None:
        try:
            if not os.path.islink(path):
                os.unlink(path)
        except FileNotFoundError:
            pass
        return
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.path.islink(state) or os.path.islink(path):
        raise Refused(f"{state} holds a link; refusing to write the install receipt")
    data = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")
    descriptor, temporary = tempfile.mkstemp(dir=state, prefix=".receipt.")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


# --- Editing each kind of file ------------------------------------------------------------


def _json_root(text: str, path: Path) -> je.Node:
    try:
        root = je.parse(text)
    except ValueError:
        raise Refused(
            f"{path} is not valid JSON; GuardTrellis will not overwrite it. Fix or move it"
        ) from None
    if root.kind != "object":
        raise Refused(f"{path} does not hold a JSON object; GuardTrellis will not overwrite it")
    return root


def _value(text: str, node: je.Node) -> Any:
    return json.loads(text[node.start : node.end])


def ours_in(text: str, host: str) -> int:
    """How many of GuardTrellis's hook entries ``text`` (a host's JSON config) holds."""
    try:
        data = json.loads(text)
    except ValueError:
        return 0
    hooks = data.get("hooks") if isinstance(data, dict) else None
    if not isinstance(hooks, dict):
        return 0
    count = 0
    for items in hooks.values():
        for item in items if isinstance(items, list) else []:
            handlers = item.get("hooks") if isinstance(item, dict) and "hooks" in item else [item]
            for handler in handlers if isinstance(handlers, list) else []:
                count += hc.is_ours(handler, host)
    return count


def foreign_guardtrellis(text: str, host: str) -> bool:
    """Whether ``text`` holds a hook that mentions GuardTrellis but is not this install's
    entry (a plugin's script, an older integration)."""
    try:
        data = json.loads(text)
    except ValueError:
        return False
    hooks = data.get("hooks") if isinstance(data, dict) else None
    if not isinstance(hooks, dict):
        return False
    for items in hooks.values():
        for item in items if isinstance(items, list) else []:
            handlers = item.get("hooks") if isinstance(item, dict) and "hooks" in item else [item]
            for handler in handlers if isinstance(handlers, list) else []:
                if hc.mentions_guardtrellis(handler) and not hc.is_ours(handler, host):
                    return True
    return False


def _remove_ours(text: str, host: str, path: Path) -> str:
    """``text`` without GuardTrellis's entries: a whole group when every handler in it is
    ours, otherwise only our handlers."""
    while True:
        root = _json_root(text, path)
        hooks = je.find(root, ["hooks"])
        if hooks is None or hooks.kind != "object":
            return text
        changed = False
        for _, _, items in hooks.members:
            if items.kind != "array":
                continue
            for index, item in enumerate(items.items):
                value = _value(text, item)
                if isinstance(value, dict) and isinstance(value.get("hooks"), list):
                    handlers = value["hooks"]
                    mine = [hc.is_ours(handler, host) for handler in handlers]
                    if handlers and all(mine):
                        text = je.remove(text, items, index)
                        changed = True
                    elif any(mine):
                        inner = je.find(item, ["hooks"])
                        assert inner is not None
                        text = je.remove(text, inner, mine.index(True))
                        changed = True
                elif hc.is_ours(value, host):
                    text = je.remove(text, items, index)
                    changed = True
                if changed:
                    break
            if changed:
                break
        if not changed:
            return text


def _ensure(text: str, path: Path, keys: list[str], empty: Any) -> tuple[str, bool]:
    """``text`` with a container at ``keys`` (created as ``empty`` if absent)."""
    root = _json_root(text, path)
    parent = je.find(root, keys[:-1])
    if parent is None or parent.kind != "object":
        raise Refused(f"{path}: {'.'.join(keys[:-1])} is not an object; refusing to change it")
    node = je.find(root, keys)
    kind = "object" if isinstance(empty, dict) else "array"
    if node is None:
        return je.insert_member(text, parent, keys[-1], empty), True
    if node.kind != kind:
        raise Refused(f"{path}: {'.'.join(keys)} is not an {kind}; refusing to change it")
    return text, False


def _note_inner(text: str, path: Path, keys: list[str], inner: dict[str, str]) -> None:
    """Remember what an existing empty container held (whitespace only), so uninstall can
    put it back byte for byte after removing the only entry install added to it."""
    node = je.find(_json_root(text, path), keys)
    if node is not None and node.kind in ("object", "array") and not node.children():
        inner.setdefault("/".join(keys), text[node.start + 1 : node.end - 1])


def _merge_install(
    text: str, host: str, entries: dict[str, Any], path: Path, new_file: bool
) -> tuple[str, list[list[str]], dict[str, str]]:
    created: list[list[str]] = []
    inner: dict[str, str] = {}
    text = _remove_ours(text, host, path)
    if new_file and host == "cursor":
        text = je.insert_member(text, _json_root(text, path), "version", 1)
        created.append(["version"])
    if je.find(_json_root(text, path), ["hooks"]) is None:
        _note_inner(text, path, [], inner)
    text, made = _ensure(text, path, ["hooks"], {})
    if made:
        created.append(["hooks"])
    for event, entry in entries.items():
        if je.find(_json_root(text, path), ["hooks", event]) is None and ["hooks"] not in created:
            _note_inner(text, path, ["hooks"], inner)
        text, made = _ensure(text, path, ["hooks", event], [])
        if made:
            created.append(["hooks", event])
        else:
            _note_inner(text, path, ["hooks", event], inner)
        array = je.find(_json_root(text, path), ["hooks", event])
        assert array is not None
        text = je.append_item(text, array, entry)
    return text, created, inner


def _merge_uninstall(
    text: str, host: str, path: Path, created: list[list[str]], inner: dict[str, str]
) -> str:
    """``text`` without GuardTrellis's entries, then without the containers install created
    that are now empty, then without the values it created (Cursor's ``version``) when
    nothing else is left beside them; containers that were empty before install get back
    the whitespace they held."""
    text = _remove_ours(text, host, path)
    for scalars in (False, True):
        for keys in sorted(created, key=len, reverse=True):
            root = _json_root(text, path)
            node = je.find(root, keys)
            parent = je.find(root, keys[:-1])
            if node is None or parent is None or parent.kind != "object":
                continue
            if scalars:
                removable = node.kind == "scalar" and len(parent.members) == 1
            else:
                removable = node.kind in ("object", "array") and not node.children()
            if removable:
                index = max(i for i, (key, _, _) in enumerate(parent.members) if key == keys[-1])
                text = je.remove(text, parent, index)
    for joined, whitespace in sorted(inner.items(), key=lambda item: -len(item[0])):
        keys = joined.split("/") if joined else []
        node = je.find(_json_root(text, path), keys)
        if node is not None and node.kind in ("object", "array") and not node.children():
            if whitespace.strip() == "":
                text = text[: node.start + 1] + whitespace + text[node.end - 1 :]
    return text


def _ignore_block() -> str:
    return "\n".join([hc.IGNORE_BEGIN, *hc.CURSOR_IGNORE, hc.IGNORE_END]) + "\n"


def _ignore_remove(text: str, newline_added: bool) -> str:
    start = text.find(hc.IGNORE_BEGIN + "\n")
    if start == -1:
        return text
    end = text.find(hc.IGNORE_END + "\n", start)
    if end == -1:
        raise Refused("the GuardTrellis block in .cursorignore has no end marker; fix it by hand")
    end += len(hc.IGNORE_END) + 1
    if newline_added and start > 0 and text[start - 1] == "\n":
        start -= 1
    return text[:start] + text[end:]


# --- Plans -------------------------------------------------------------------------------


@dataclass
class Change:
    """What one command does to one file."""

    target: Target
    before: bytes | None
    after: bytes | None
    receipt: dict[str, Any] | None
    created_dirs: list[str] = field(default_factory=list)
    remove_dirs: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return self.before != self.after

    def describe(self, installing: bool) -> str:
        """What a dry run shows: GuardTrellis's own entries and the structure around them,
        every other value as an ellipsis. Never the rest of the file."""
        path = self.target.path
        if not self.changed:
            return f"{path}: no change"
        if self.after is None:
            return f"{path}: would be removed (GuardTrellis created it)"
        shown = self.after if installing else self.before
        verb = "would become" if installing else "would lose GuardTrellis's entries shown here"
        text = (shown or b"").decode("utf-8", "replace")
        if self.target.kind == "ignore":
            begin, end = text.find(hc.IGNORE_BEGIN), text.find(hc.IGNORE_END)
            block = text[begin : end + len(hc.IGNORE_END)] if begin != -1 and end != -1 else ""
            others = len(text.splitlines()) - len(block.splitlines())
            return f"{path} {verb}:\n{block}\n{_HIDDEN} ({others} other lines)\n"
        try:
            data = json.loads(text)
        except ValueError:
            return f"{path} {verb}: (not JSON)\n"
        view = data if self.target.kind == "own" else _masked(data, self.target.host)
        return f"{path} {verb}:\n{json.dumps(view, indent=2, ensure_ascii=False)}\n"


def _decode(data: bytes | None, path: Path) -> str | None:
    if data is None:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused(f"{path} is not UTF-8 text; GuardTrellis will not overwrite it") from None


def plan_install(
    target: Target,
    binary: Sequence[str],
    loc: Locations,
    state: Path,
    policy: str | None = None,
    portable: bool = False,
) -> Change:
    """Install's change to one file: GuardTrellis's entries in their canonical form for
    ``binary`` and ``policy``, whatever the file held before (int fix 3, A)."""
    check_path(target.path, target.root)
    before = _read(target.path)
    text = _decode(before, target.path)
    old = read_receipt(state, target)
    if target.kind == "own":
        if text is not None:
            if not _own_document(text, target.host):
                raise Refused(
                    f"{target.path} exists and is not GuardTrellis's; refusing to overwrite it"
                )
        document = hc.copilot_document(binary, loc.platform, policy, portable)
        new = json.dumps(document, indent=2) + "\n"
        existed = old["existed"] if old and text is not None else text is not None
        receipt: dict[str, Any] = {"existed": existed, "created": []}
    elif target.kind == "ignore":
        current = text or ""
        if old and hc.IGNORE_BEGIN in current:
            current = _ignore_remove(current, bool(old.get("newline_added")))
        elif hc.IGNORE_BEGIN in current:
            current = _ignore_remove(current, False)
        newline = bool(current) and not current.endswith("\n")
        new = current + ("\n" if newline else "") + _ignore_block()
        existed = old["existed"] if old and text is not None else text is not None
        receipt = {"existed": existed, "created": [], "newline_added": newline}
    else:
        upgrading = old is not None and text is not None and ours_in(text, target.host) > 0
        start = text if text is not None else "{}\n"
        entries = hc.entries(target.host, binary, loc.platform, policy)
        new, created, inner = _merge_install(start, target.host, entries, target.path, text is None)
        if upgrading:
            assert old is not None
            created = [*old.get("created", []), *(c for c in created if c not in old["created"])]
            inner = {**inner, **old.get("inner", {})}
            existed = bool(old.get("existed"))
        else:
            existed = text is not None
        receipt = {"existed": existed, "created": created, "inner": inner}
    old_dirs = list(old.get("created_dirs", [])) if old and text is not None else []
    receipt.update(
        schema=RECEIPT_SCHEMA,
        host=target.host,
        scope=target.scope,
        kind=target.kind,
        path=str(target.path.absolute()),
        command=hc.command(target.host, binary, None, loc.platform.startswith("win")),
        # Install's own --policy: what upgrade re-applies and doctor expects.
        policy=policy,
        created_dirs=old_dirs,
        entries_sha256=entries_digest(new, target.host) if target.kind != "ignore" else None,
    )
    if portable:
        receipt["portable"] = True
    return Change(target, before, new.encode("utf-8"), receipt)


def recorded_policy(receipt: dict[str, Any] | None) -> str | None:
    """The ``--policy`` install was given, from its receipt; None for the default, a
    receipt without one, or a name GuardTrellis does not know."""
    from .. import policies

    found = receipt.get("policy") if receipt else None
    return found if isinstance(found, str) and found in policies.policy_names() else None


def entry_policies(ours: dict[str, list[Any]]) -> set[str | None]:
    """The ``--policy`` of every GuardTrellis handler in ``ours`` (``our_entries``): None
    for a handler without one (the configured policy, agent-default by default)."""
    found: set[str | None] = set()
    for items in ours.values():
        for item in items:
            handlers = item.get("hooks") if isinstance(item, dict) and "hooks" in item else [item]
            for handler in handlers if isinstance(handlers, list) else []:
                found |= hc.policies_of(handler)
    return found


def policy_name(policy: str | None) -> str:
    return policy if policy is not None else "the default policy"


def receipt_problem(text: str, host: str, receipt: dict[str, Any] | None) -> str | None:
    """Why the GuardTrellis entries in ``text`` and install's receipt disagree, or None
    when every entry is as install wrote it (the receipt's digest: install writes only
    canonical entries) and runs the policy the receipt records."""
    if receipt is None:
        return "there is no install receipt, so which policy install was given is unknown"
    raw = receipt.get("policy")
    recorded = recorded_policy(receipt)
    if raw is not None and recorded is None:
        return "the install receipt names a policy GuardTrellis does not know"
    try:
        ours = our_entries(json.loads(text), host)
    except ValueError:
        return "the hook config is not valid JSON"
    running = entry_policies(ours)
    if running != {recorded}:
        shown = ", ".join(sorted(policy_name(item) for item in running)) or "nothing"
        return f"the entries run {shown} but install recorded {policy_name(recorded)}"
    digest = receipt.get("entries_sha256")
    if not digest or entries_digest(text, host) != digest:
        return "GuardTrellis's entries changed since install"
    return None


def kept_policy(host: str, scope: str, loc: Locations, state: Path) -> str | None:
    """The ``--policy`` upgrade writes for one installed scope: the one the entries run,
    and only when every entry is as install wrote it and agrees with the receipt (int fix
    3 review, S3). Upgrade never changes or guesses a policy, so anything else is Refused,
    naming the install command that settles it."""
    policy: str | None = None
    for target in hc.targets(host, scope, loc):
        if target.kind == "ignore":
            continue
        text = _decode(_read(target.path), target.path)
        if text is None or not ours_in(text, host):
            continue
        receipt = read_receipt(state, target)
        problem = receipt_problem(text, host, receipt)
        if problem is not None:
            raise Refused(
                f"{target.path}: {problem}; upgrade keeps a policy only when the entries "
                f"and the receipt agree. Choose it: guardtrellis install {host} --scope "
                f"{scope} --policy NAME"
            )
        policy = recorded_policy(receipt)
    return policy


def our_entries(data: Any, host: str) -> dict[str, list[Any]]:
    """Event -> GuardTrellis's entries in one parsed config (groups or hook objects)."""
    hooks = data.get("hooks") if isinstance(data, dict) else None
    found: dict[str, list[Any]] = {}
    if not isinstance(hooks, dict):
        return found
    for event, items in hooks.items():
        for item in items if isinstance(items, list) else []:
            handlers = item.get("hooks") if isinstance(item, dict) and "hooks" in item else [item]
            if isinstance(handlers, list) and any(hc.is_ours(h, host) for h in handlers):
                found.setdefault(str(event), []).append(item)
    return found


def entries_digest(text: str, host: str) -> str | None:
    """SHA-256 of GuardTrellis's entries in ``text``, recorded at install so doctor can
    tell when they were changed or removed afterwards."""
    try:
        data = json.loads(text)
    except ValueError:
        return None
    found = our_entries(data, host)
    canonical = json.dumps(found, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _own_document(text: str, host: str) -> bool:
    try:
        data = json.loads(text)
    except ValueError:
        return False
    hooks = data.get("hooks") if isinstance(data, dict) else None
    if not isinstance(hooks, dict) or not hooks:
        return False
    handlers = [item for items in hooks.values() if isinstance(items, list) for item in items]
    return bool(handlers) and all(hc.is_ours(item, host) for item in handlers)


def plan_uninstall(target: Target, state: Path) -> Change:
    check_path(target.path, target.root)
    before = _read(target.path)
    text = _decode(before, target.path)
    receipt = read_receipt(state, target)
    dirs = list(receipt.get("created_dirs", [])) if receipt else []
    existed = bool(receipt.get("existed", True)) if receipt else True
    if text is None:
        return Change(target, None, None, None, remove_dirs=dirs)
    if target.kind == "own":
        if not _own_document(text, target.host):
            raise Refused(f"{target.path} is not GuardTrellis's; leaving it alone")
        return Change(target, before, None, None, remove_dirs=dirs)
    if target.kind == "ignore":
        newline = bool(receipt.get("newline_added")) if receipt else False
        after = _ignore_remove(text, newline)
    else:
        created = list(receipt.get("created", [])) if receipt else []
        inner = dict(receipt.get("inner", {})) if receipt else {}
        after = _merge_uninstall(text, target.host, target.path, created, inner)
        if not existed and _empty_document(after):
            after = ""
    if not existed and after.strip() == "":
        return Change(target, before, None, None, remove_dirs=dirs)
    return Change(target, before, after.encode("utf-8"), None)


def _empty_document(text: str) -> bool:
    try:
        return bool(json.loads(text) == {})
    except ValueError:
        return False


def apply(change: Change) -> None:
    """Carry out one change; the receipt (or its removal) follows the file. Refused when
    the file changed since it was read (the host may have written it meanwhile)."""
    target, state = change.target, change.receipt
    if _read(target.path) != change.before:
        raise Refused(
            f"{target.path} changed while GuardTrellis was working on it; run the command again"
        )
    if change.after is not None:
        if change.changed or change.before is None:
            created = _mkdirs(target.path.parent, target.root)
            if state is not None:
                state["created_dirs"] = [*state.get("created_dirs", []), *created]
            _write(target.path, change.after)
    elif change.before is not None:
        _delete(target.path)
    if change.after is None:
        _remove_dirs(change.remove_dirs)


# --- Who may write where ------------------------------------------------------------------


def _euid() -> int:
    return os.geteuid() if hasattr(os, "geteuid") else -1


def _owner(path: Path) -> int:
    return os.stat(path).st_uid


def check_owner(target: Target, loc: Locations) -> None:
    """Refuse to write a user or project config as root when it belongs to someone else:
    the files would end up root-owned in their home (``sudo`` keeps HOME on macOS)."""
    if target.scope == "managed" or _euid() != 0:
        return
    root = loc.home if target.scope == "user" else loc.project
    try:
        owner = _owner(root)
    except OSError:
        return
    if owner != 0:
        raise Refused(f"{root} belongs to another user; run guardtrellis as that user, not as root")


def managed_problems(path: Path, loc: Locations) -> list[str]:
    """Why a managed location is not safe: every existing directory from the filesystem
    root down to ``path``, and the file, must be owned by root (``admin_uid``) and not
    writable by group or others, or a user could edit the policy. Not checked on Windows."""
    if loc.platform.startswith(("win", "cygwin")) or not hasattr(os, "getuid"):
        return []
    base = loc.managed_root or Path(path.anchor or "/")
    problems: list[str] = []
    try:
        relative = path.relative_to(base)
    except ValueError:
        return [f"{path} is outside {base}"]
    current = base
    for part in ("", *relative.parts):
        current = current / part if part else current
        try:
            info = os.stat(current)
        except FileNotFoundError:
            break
        except OSError as error:
            problems.append(f"{current} cannot be checked ({error.strerror})")
            break
        if info.st_uid != loc.admin_uid:
            problems.append(f"{current} is not owned by root")
        if info.st_mode & 0o022:
            problems.append(f"{current} is writable by others")
    return problems


def check_managed(target: Target, loc: Locations) -> None:
    if target.scope != "managed":
        return
    problems = managed_problems(target.path, loc)
    if problems:
        raise Refused(
            "managed config must be owned by root and writable by no one else: "
            + "; ".join(problems)
        )


_HIDDEN = "\u2026"


def _masked(data: Any, host: str) -> Any:
    """``data`` with only GuardTrellis's entries and the structure around them; every other
    value is shown as an ellipsis (settings files hold credentials)."""
    if not isinstance(data, dict):
        return _HIDDEN
    out: dict[str, Any] = {}
    for key, value in data.items():
        if key != "hooks" or not isinstance(value, dict):
            out[key] = _HIDDEN
            continue
        hooks: dict[str, Any] = {}
        for event, items in value.items():
            if not isinstance(items, list):
                hooks[event] = _HIDDEN
                continue
            shown: list[Any] = []
            for item in items:
                if hc.is_ours(item, host):
                    shown.append(item)
                elif isinstance(item, dict) and isinstance(item.get("hooks"), list):
                    handlers = item["hooks"]
                    if any(hc.is_ours(h, host) for h in handlers):
                        group = {
                            k: (v if k == "matcher" and v == "*" else _HIDDEN)
                            for k, v in item.items()
                        }
                        group["hooks"] = [h if hc.is_ours(h, host) else _HIDDEN for h in handlers]
                        shown.append(group)
                    else:
                        shown.append(_HIDDEN)
                else:
                    shown.append(_HIDDEN)
            hooks[event] = shown if any(s != _HIDDEN for s in shown) else _HIDDEN
        out[key] = hooks
    return out


# --- Preflight: one route per host --------------------------------------------------------


def _json_file(path: Path) -> Any:
    try:
        if os.path.islink(path) or not path.is_file():
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def plugin_active(host: str, loc: Locations) -> str | None:
    """Where a GuardTrellis plugin for ``host`` is enabled, if one is."""
    if host == "claude-code":
        for path in (
            loc.home / ".claude" / "settings.json",
            loc.project / ".claude" / "settings.json",
            loc.project / ".claude" / "settings.local.json",
        ):
            data = _json_file(path)
            plugins = data.get("enabledPlugins") if isinstance(data, dict) else None
            if isinstance(plugins, dict) and any(
                str(name).casefold().startswith("guardtrellis") and enabled is True
                for name, enabled in plugins.items()
            ):
                return str(path)
    if host in ("cursor", "codex"):
        folder = loc.home / (".cursor" if host == "cursor" else ".codex") / "plugins"
        return _plugin_folder(folder, depth=2)
    return None


def _plugin_folder(folder: Path, depth: int) -> str | None:
    """An entry named for GuardTrellis in ``folder`` or, up to ``depth`` levels, in the real
    directories below it (Cursor keeps local plugins in ``plugins/local/<name>``). Links
    count by their own name and are never followed."""
    try:
        items = sorted(folder.iterdir())
    except OSError:
        return None
    for item in items:
        if "guardtrellis" in item.name.casefold():
            return str(item)
    if depth > 1:
        for item in items:
            if not item.is_symlink() and item.is_dir():
                found = _plugin_folder(item, depth - 1)
                if found is not None:
                    return found
    return None


def _scope_files(host: str, loc: Locations) -> list[Target]:
    found: list[Target] = []
    for scope in hc.SCOPES:
        try:
            found.extend(t for t in hc.targets(host, scope, loc) if t.kind != "ignore")
        except Refused:
            continue
    return found


def installed_scopes(host: str, loc: Locations) -> dict[str, int]:
    """Scope -> number of GuardTrellis entries for ``host``."""
    counts: dict[str, int] = {}
    for target in _scope_files(host, loc):
        try:
            text = target.path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        count = ours_in(text, host)
        if count:
            counts[target.scope] = counts.get(target.scope, 0) + count
    return counts


def preflight(host: str, scope: str, loc: Locations) -> None:
    where = plugin_active(host, loc)
    if where is not None:
        raise Refused(
            f"a GuardTrellis plugin for {host} is already active ({where}); it runs these "
            "checks already. Disable the plugin first if you want the hooks instead"
        )
    for target in _scope_files(host, loc):
        try:
            text = target.path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if foreign_guardtrellis(text, host):
            raise Refused(
                f"{target.path} already has a GuardTrellis hook this install did not write "
                "(a plugin or an older integration); remove it first"
            )
    others = sorted(name for name in installed_scopes(host, loc) if name != scope)
    if others:
        raise Refused(
            f"GuardTrellis is already installed for {host} in the {others[0]} scope; run "
            f"`guardtrellis uninstall {host} --scope {others[0]}` first, or "
            f"`guardtrellis upgrade {host}`"
        )


# --- Commands ------------------------------------------------------------------------------


Out = Callable[[str], None]


def install(
    host: str,
    scope: str,
    *,
    loc: Locations,
    state: Path,
    binary: Sequence[str],
    dry_run: bool = False,
    out: Out = print,
    check_other_routes: bool = True,
    policy: str | None = None,
    portable: bool = False,
) -> list[Change]:
    """Install ``host``'s hooks in ``scope``, every entry in its canonical form for
    ``binary`` and ``policy`` (None: no ``--policy``, the default). Refused when it cannot
    do so safely. ``portable`` (Copilot, project scope only) writes commands that run
    delivery's stable path as each collaborator's shell expands it."""
    if portable and (host, scope) != ("copilot", "project"):
        raise Refused("--portable is for copilot --scope project, a file collaborators share")
    selected = hc.targets(host, scope, loc)
    if check_other_routes:
        preflight(host, scope, loc)
    for target in selected:
        check_owner(target, loc)
        check_managed(target, loc)
    changes = [plan_install(target, binary, loc, state, policy, portable) for target in selected]
    for change in changes:
        if dry_run:
            out(change.describe(installing=True))
            continue
        apply(change)
        _save_receipt(state, change.target, change.receipt)
        verb = "updated" if change.changed else "unchanged"
        out(f"{verb} {change.target.path} ({host}, {scope} scope)")
    return changes


def uninstall(
    host: str,
    scope: str,
    *,
    loc: Locations,
    state: Path,
    dry_run: bool = False,
    out: Out = print,
) -> list[Change]:
    """Remove exactly what install added for ``host`` in ``scope``."""
    selected = hc.targets(host, scope, loc)
    for target in selected:
        check_owner(target, loc)
        check_managed(target, loc)
    changes = [plan_uninstall(target, state) for target in selected]
    for change in changes:
        if dry_run:
            out(change.describe(installing=False))
            continue
        apply(change)
        _save_receipt(state, change.target, None)
        if change.before is None:
            out(f"nothing to remove in {change.target.path}")
        elif change.after is None:
            out(f"removed {change.target.path} (GuardTrellis created it)")
        else:
            out(f"restored {change.target.path}")
    return changes


def upgrade(
    hosts: Sequence[str],
    *,
    loc: Locations,
    state: Path,
    binary: Sequence[str],
    dry_run: bool = False,
    out: Out = print,
) -> int:
    """Re-install every scope where GuardTrellis is installed, pointing at ``binary``, with
    the policy its entries run (``kept_policy``). Refused, before anything is written,
    when any scope's entries and receipt disagree."""
    plans: list[tuple[str, str, str | None]] = []
    problems: list[str] = []
    for host in hosts:
        for scope in installed_scopes(host, loc):
            try:
                plans.append((host, scope, kept_policy(host, scope, loc, state)))
            except Refused as refused:
                problems.append(str(refused))
    if problems:
        raise Refused("; ".join(problems))
    done = 0
    for host, scope, policy in plans:
        out(f"upgrading {host} ({scope} scope), keeping {policy_name(policy)}")
        install(
            host,
            scope,
            loc=loc,
            state=state,
            binary=binary,
            dry_run=dry_run,
            out=out,
            check_other_routes=False,
            policy=policy,
            portable=_portable_installed(host, scope, loc),
        )
        done += 1
    if not done:
        out("GuardTrellis is not installed for " + ", ".join(hosts))
    return done


def _portable_installed(host: str, scope: str, loc: Locations) -> bool:
    """Whether GuardTrellis's entries in ``scope`` run the portable command, which upgrade
    keeps: a shared project file never gains this machine's path."""
    if (host, scope) != ("copilot", "project"):
        return False
    for target in hc.targets(host, scope, loc):
        try:
            data = json.loads(target.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        found = our_entries(data, host).values()
        if any(hc.is_portable(item) for items in found for item in items):
            return True
    return False


@dataclass(frozen=True)
class _Args:
    host: str | None
    scope: str
    dry_run: bool
    policy: str | None
    portable: bool = False


def _parse(args: Sequence[str], need_host: bool, takes_policy: bool) -> _Args:
    host: str | None = None
    scope = "user"
    dry_run = portable = False
    policy: str | None = None
    index = 0
    while index < len(args):
        item = args[index]
        name, separator, value = item.partition("=")
        if item == "--dry-run":
            dry_run = True
        elif item == "--portable":
            portable = True
        elif name in ("--scope", "--policy") and (separator or index + 1 < len(args)):
            if not separator:
                index += 1
                value = args[index]
            if name == "--scope":
                scope = value
            elif takes_policy and policy is None:
                policy = value
            else:
                raise ValueError(name)
        elif not item.startswith("-") and host is None:
            host = item
        else:
            raise ValueError(item)
        index += 1
    if need_host and host is None:
        raise ValueError("host")
    return _Args(host, scope, dry_run, policy, portable)


def _say(text: str) -> None:
    sys.stdout.write(text if text.endswith("\n") else text + "\n")


def main(command: str, args: Sequence[str]) -> int:
    if list(args) in (["--help"], ["-h"]):
        sys.stdout.write(_USAGE)
        return 0
    from .. import policies

    try:
        parsed = _parse(args, command != "upgrade", takes_policy=command == "install")
        if command == "upgrade" and "--scope" in " ".join(args):
            raise ValueError("--scope")
        if parsed.portable and command != "install":
            raise ValueError("--portable")
        if parsed.policy is not None and parsed.policy not in policies.policy_names():
            sys.stderr.write(
                f"guardtrellis {command}: unknown policy; policies: "
                + ", ".join(policies.policy_names())
                + "\n"
            )
            return 2
    except ValueError:
        sys.stderr.write(_USAGE)
        return 2
    host, scope, dry_run = parsed.host, parsed.scope, parsed.dry_run
    loc = Locations.default()
    state = state_dir()
    try:
        if command == "install":
            assert host is not None
            install(
                host,
                scope,
                loc=loc,
                state=state,
                binary=hc.binary_argv(),
                dry_run=dry_run,
                out=_say,
                policy=parsed.policy,
                portable=parsed.portable,
            )
        elif command == "uninstall":
            assert host is not None
            uninstall(host, scope, loc=loc, state=state, dry_run=dry_run, out=_say)
        else:
            hosts = [host] if host else list(hc.HOSTS)
            if host is not None and host not in hc.HOSTS:
                raise Refused(f"unknown host {host!r}; hosts: {', '.join(hc.HOSTS)}")
            upgrade(hosts, loc=loc, state=state, binary=hc.binary_argv(), dry_run=dry_run, out=_say)
    except Refused as refused:
        sys.stderr.write(f"guardtrellis {command}: {refused}\n")
        return 1
    except OSError as error:
        sys.stderr.write(f"guardtrellis {command}: {error.strerror or 'I/O error'}\n")
        return 3
    return 0
