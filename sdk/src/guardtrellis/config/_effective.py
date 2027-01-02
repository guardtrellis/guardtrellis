"""Reading config files and merging them into one effective config (see the package doc)."""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final

from .. import policies
from . import _inline, _locations, _paths
from .fingerprints import FingerprintError, digest, parse_fingerprint, read_salt

if TYPE_CHECKING:
    from ..models import Finding

SCHEMA_VERSION: Final = 1
MAX_FILE_BYTES: Final = 1 << 20
MAX_FINGERPRINTS: Final = 1000
MAX_PATTERNS: Final = 256
# Python 3.12's tomllib keeps every prefix of a dotted key, so its memory grows with the
# square of the key's parts (a 100 KB key of 50,000 parts needs about 10 GB). Longer keys
# are refused before tomllib sees the file; the deepest real key has four parts.
MAX_KEY_PARTS: Final = 64
# Many keys just under that cap still cost tomllib seconds and hundreds of megabytes (1 MiB
# of 64-part table headers: 4.5-6.7 s, 514 MB), so the dots outside strings and comments
# in a whole file (keys' dots, and those of float and time values) have a budget too. A
# real config has a few dozen.
MAX_KEY_DOTS: Final = 4096

# Classes a config may set actions for. over_cap and scan_error follow the named policy
# only, so no config can make GuardTrellis fail open on an error it cannot see past.
CONFIGURABLE_CLASSES: Final = (
    "secret",
    "secret_weak",
    "pii",
    "invisible",
    "sensitive_path",
    "coverage_partial",
)
# Classes with a matched value to fingerprint; the managed config may narrow them.
ALLOWLIST_CLASSES: Final = frozenset({"secret", "secret_weak", "pii"})
# Classes an inline marker may suppress. On hook events markers count only where the
# managed config allows it, only in file content, never for invisible characters, and
# for the credential classes only when the managed config also says so.
SUPPRESSIBLE_CLASSES: Final = frozenset({"secret", "secret_weak", "pii", "invisible"})
CREDENTIAL_CLASSES: Final = frozenset({"secret", "secret_weak"})
# Classes an excluded file read is not scanned for. Credentials are scanned on every read
# unless the managed config sets excludes_cover_secrets.
EXCLUDED_CLASSES: Final = frozenset({"pii", "invisible", "sensitive_path"})
LOCKABLE: Final = frozenset(
    {"policy", "audit", "allowlist", "excludes", "suppressions"}
    | {f"policy.{cls}" for cls in CONFIGURABLE_CLASSES}
)
ORIGINS: Final = ("hook", "editor", "cli")
STRICTEST: Final = "strictest"

_TOP_KEYS = ("schema_version", "policy", "audit", "allowlist", "excludes", "suppressions")
_MANAGED_KEYS = (
    "lock",
    "allowlist_classes",
    "never_exclude",
    "unprotect",
    "excludes_cover_secrets",
    "suppressions_on_hooks",
    "secret_suppressions_on_hooks",
)
# Statuses of a config file that make the effective config fail closed.
_FAILING = "invalid"
# Compiled on first use (re caches them): only a file with a problem needs them.
_SHOWABLE_KEY = r"[A-Za-z_][A-Za-z_-]*"
_SHOWN_KEY_CHARS = 40
_TOML_POSITION = r"\(at line (\d+), column (\d+)\)"


class ConfigError(ValueError):
    """A config file GuardTrellis cannot use. The message names the file and key; it never
    repeats a value from the file."""


def _rank(action: str) -> int:
    return policies.SEVERITY[action]


def _show(key: object) -> str:
    """A key name as it may appear in a message: config keys are words of letters, ``_``
    and ``-``, so anything else (which could be a pasted secret) is withheld, and a long
    one is cut to 40 characters. Doctor shows it as quoted data."""
    if not isinstance(key, str) or not re.fullmatch(_SHOWABLE_KEY, key):
        return "<withheld>"
    return key if len(key) <= _SHOWN_KEY_CHARS else key[:_SHOWN_KEY_CHARS] + "..."


def _printable(text: str) -> str:
    """``text`` with every character that is not printable (control, format and bidi
    characters, line and paragraph separators) escaped, so a directory name cannot move
    the cursor, recolour or reorder what doctor prints."""
    if text.isprintable():
        return text
    out = []
    for char in text:
        if char.isprintable():
            out.append(char)
        elif ord(char) < 0x100:
            out.append(f"\\x{ord(char):02x}")
        elif ord(char) < 0x10000:
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(f"\\U{ord(char):08x}")
    return "".join(out)


def _printable_config(config: EffectiveConfig) -> EffectiveConfig:
    """``config`` with every text doctor shows (issues, file paths, notes) printable."""
    from dataclasses import replace

    def text(value: str | None) -> str | None:
        return None if value is None else _printable(value)

    return replace(
        config,
        issues=tuple(_printable(issue) for issue in config.issues),
        sources=tuple(
            replace(source, path=_printable(source.path), problem=text(source.problem))
            for source in config.sources
        ),
        explanation=tuple(
            replace(
                item,
                path=text(item.path),
                notes=tuple(_printable(note) for note in item.notes),
            )
            for item in config.explanation
        ),
    )


# --- One file -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Layer:
    """What one config file sets. None and empty mean not set."""

    name: str
    path: Path
    policy_name: str | None = None
    classes: Mapping[str, str] = field(default_factory=dict)
    events: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    audit: bool | None = None
    fingerprints: tuple[bytes, ...] = ()
    excludes: tuple[str, ...] = ()
    inline: bool | None = None
    # Managed only.
    locks: frozenset[str] = frozenset()
    allowlist_classes: frozenset[str] | None = None
    never_exclude: tuple[str, ...] = ()
    unprotect: tuple[str, ...] = ()
    excludes_cover_secrets: bool | None = None
    on_hooks: bool | None = None
    secret_on_hooks: bool | None = None

    def tightening_only(self) -> Layer:
        """This managed layer without anything that could loosen protection: what is kept
        of a managed file that cannot be trusted. Its actions still count as floors."""
        return Layer(
            self.name,
            self.path,
            policy_name=self.policy_name,
            classes=self.classes,
            events=self.events,
            audit=True if self.audit else None,
            inline=False if self.inline is False else None,
            allowlist_classes=self.allowlist_classes,
            never_exclude=self.never_exclude,
        )

    def named(self, kind: str, cls: str) -> str | None:
        """The cell of this layer's named policy, if it names one."""
        if self.policy_name is None:
            return None
        return policies.policy(self.policy_name).rows[kind].get(cls)

    def explicit(self, kind: str, cls: str) -> str | None:
        """This layer's own action for the cell: per event kind, else per class."""
        return self.events.get(kind, {}).get(cls) or self.classes.get(cls)


class _Reader:
    def __init__(self, layer: str, path: Path):
        self.layer = layer
        self.where = str(path)

    def fail(self, key: str, problem: str) -> ConfigError:
        return ConfigError(f"{self.where}: {key}: {problem}" if key else f"{self.where}: {problem}")

    def table(self, value: object, key: str, allowed: tuple[str, ...]) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise self.fail(key, "must be a table")
        for name in value:
            if name not in allowed:
                dotted = f"{key}.{_show(name)}" if key else _show(name)
                known = ", ".join(allowed)
                raise self.fail("", f"unknown key '{dotted}' (known keys here: {known})")
        return value

    def boolean(self, value: object, key: str) -> bool:
        if not isinstance(value, bool):
            raise self.fail(key, "must be true or false")
        return value

    def strings(self, value: object, key: str, limit: int) -> list[str]:
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise self.fail(key, "must be a list of strings")
        if len(value) > limit:
            raise self.fail(key, f"has more than {limit} entries")
        return list(value)

    def action(self, value: object, key: str) -> str:
        if not isinstance(value, str) or value not in policies.ACTIONS:
            raise self.fail(key, "must be one of " + ", ".join(policies.ACTIONS))
        return value

    def actions(self, value: object, key: str, kinds: tuple[str, ...]) -> dict[str, str]:
        rows = policies.policy(policies.DEFAULT_POLICY).rows
        table = self.table(value, key, CONFIGURABLE_CLASSES)
        out: dict[str, str] = {}
        for cls, action in table.items():
            if not any(cls in rows[kind] for kind in kinds):
                raise self.fail(f"{key}.{cls}", "this class does not apply to this event kind")
            out[cls] = self.action(action, f"{key}.{cls}")
        return out

    def patterns(self, value: object, key: str) -> tuple[str, ...]:
        out = []
        for index, pattern in enumerate(self.strings(value, key, MAX_PATTERNS)):
            try:
                out.append(_paths.check_pattern(pattern))
            except _paths.PatternError as error:
                raise self.fail(f"{key}[{index}]", str(error)) from None
        return tuple(dict.fromkeys(out))


def _key_problem(text: str) -> str | None:
    """Why tomllib must not read ``text``, found without parsing: a dotted key of more than
    MAX_KEY_PARTS parts, or more than MAX_KEY_DOTS dots in the file's keys. Dots are counted
    outside strings and comments; a key's run of them ends at ``=``, ``,``, a bracket, a
    brace or a line end. A value has at most one such dot (a float or a time), and a key
    one fewer than its parts."""
    if text.count(".") < MAX_KEY_PARTS:
        return None
    dots = 0
    total = 0
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "#":
            end = text.find("\n", index)
            index = length if end < 0 else end
        elif char in "\"'":
            quote = char * 3 if text.startswith(char * 3, index) else char
            index += len(quote)
            while index < length:
                if char == '"' and text[index] == "\\":
                    index += 2
                elif text.startswith(quote, index):
                    index += len(quote)
                    if len(quote) == 3:  # up to two quotes may end the content
                        for _ in range(2):
                            if index < length and text[index] == char:
                                index += 1
                    break
                elif len(quote) == 1 and text[index] == "\n":
                    break  # unterminated: tomllib reports it
                else:
                    index += 1
        else:
            if char == ".":
                dots += 1
                total += 1
                if dots >= MAX_KEY_PARTS:
                    return f"has a dotted key of more than {MAX_KEY_PARTS} parts"
                if total > MAX_KEY_DOTS:
                    return f"has more than {MAX_KEY_DOTS} dots outside strings and comments"
            elif char in "=,[]{}\n":
                dots = 0
            index += 1
    return None


def parse(layer: str, path: Path, raw: bytes) -> Layer:
    """One config file's settings. ConfigError for anything it cannot use: bad TOML, a
    missing or unsupported schema_version, an unknown key, a wrong type or a key the
    file's layer may not set."""
    import tomllib

    reader = _Reader(layer, path)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise reader.fail("", "is not UTF-8 text") from None
    problem = _key_problem(text)
    if problem is not None:
        raise reader.fail("", problem)
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        # The decoder's message can quote the file; only its position is passed on.
        position = re.search(_TOML_POSITION, str(error))
        at = f" at line {position.group(1)}, column {position.group(2)}" if position else ""
        raise reader.fail("", f"is not valid TOML{at}") from None
    managed = layer == "managed"
    allowed = (*_TOP_KEYS, "managed") if managed else _TOP_KEYS
    if not managed and "managed" in data:
        raise reader.fail("managed", "the [managed] table is only valid in the managed config")
    reader.table(data, "", allowed)

    version = data.get("schema_version")
    if version is None:
        raise reader.fail(
            "schema_version", f"is required (this GuardTrellis reads {SCHEMA_VERSION})"
        )
    if type(version) is not int:
        raise reader.fail("schema_version", "must be an integer")
    if version != SCHEMA_VERSION:
        which = "newer" if version > SCHEMA_VERSION else "older"
        raise reader.fail(
            "schema_version",
            f"unsupported ({which} than this GuardTrellis, which reads {SCHEMA_VERSION})",
        )

    settings: dict[str, Any] = {}
    if "policy" in data:
        table = reader.table(data["policy"], "policy", ("name", "classes", "events"))
        if "name" in table:
            name = table["name"]
            if not isinstance(name, str) or name not in policies.policy_names():
                names = ", ".join(policies.policy_names())
                raise reader.fail("policy.name", f"must be one of {names}")
            settings["policy_name"] = name
        kinds = tuple(sorted(policies.EVENT_KINDS))
        if "classes" in table:
            settings["classes"] = reader.actions(table["classes"], "policy.classes", kinds)
        if "events" in table:
            events = reader.table(table["events"], "policy.events", kinds)
            settings["events"] = {
                kind: reader.actions(row, f"policy.events.{kind}", (kind,))
                for kind, row in events.items()
            }
    if "audit" in data:
        table = reader.table(data["audit"], "audit", ("enabled",))
        if "enabled" in table:
            settings["audit"] = reader.boolean(table["enabled"], "audit.enabled")
    if "allowlist" in data:
        table = reader.table(data["allowlist"], "allowlist", ("fingerprints",))
        if "fingerprints" in table:
            entries = reader.strings(
                table["fingerprints"], "allowlist.fingerprints", MAX_FINGERPRINTS
            )
            digests = []
            for index, entry in enumerate(entries):
                parsed = parse_fingerprint(entry)
                if parsed is None:
                    raise reader.fail(
                        f"allowlist.fingerprints[{index}]",
                        "is not a fingerprint (gt1: and 64 hex digits); store the output of "
                        "the fingerprint command, never the value itself",
                    )
                digests.append(parsed)
            settings["fingerprints"] = tuple(dict.fromkeys(digests))
    if "excludes" in data:
        table = reader.table(data["excludes"], "excludes", ("paths",))
        if "paths" in table:
            settings["excludes"] = reader.patterns(table["paths"], "excludes.paths")
    if "suppressions" in data:
        table = reader.table(data["suppressions"], "suppressions", ("inline",))
        if "inline" in table:
            settings["inline"] = reader.boolean(table["inline"], "suppressions.inline")
    if managed and "managed" in data:
        table = reader.table(data["managed"], "managed", _MANAGED_KEYS)
        if "lock" in table:
            locks = reader.strings(table["lock"], "managed.lock", len(LOCKABLE))
            for index, name in enumerate(locks):
                if name not in LOCKABLE:
                    raise reader.fail(
                        f"managed.lock[{index}]",
                        "must name one of " + ", ".join(sorted(LOCKABLE)),
                    )
            settings["locks"] = frozenset(locks)
        if "allowlist_classes" in table:
            classes = reader.strings(
                table["allowlist_classes"], "managed.allowlist_classes", len(ALLOWLIST_CLASSES)
            )
            if not set(classes) <= ALLOWLIST_CLASSES:
                raise reader.fail(
                    "managed.allowlist_classes",
                    "may list only " + ", ".join(sorted(ALLOWLIST_CLASSES)),
                )
            settings["allowlist_classes"] = frozenset(classes)
        if "never_exclude" in table:
            settings["never_exclude"] = reader.patterns(
                table["never_exclude"], "managed.never_exclude"
            )
        if "unprotect" in table:
            settings["unprotect"] = reader.patterns(table["unprotect"], "managed.unprotect")
        flags = (
            ("excludes_cover_secrets", "excludes_cover_secrets"),
            ("suppressions_on_hooks", "on_hooks"),
            ("secret_suppressions_on_hooks", "secret_on_hooks"),
        )
        for key, attribute in flags:
            if key in table:
                settings[attribute] = reader.boolean(table[key], f"managed.{key}")
        if settings.get("secret_on_hooks") and not settings.get("on_hooks"):
            raise reader.fail(
                "managed.secret_suppressions_on_hooks",
                "needs managed.suppressions_on_hooks = true",
            )
    return Layer(layer, path, **settings)


@dataclass(frozen=True)
class ConfigSource:
    """One config file GuardTrellis looked for, and what it found there."""

    layer: str
    path: str
    # "absent", "loaded", "invalid" (fails closed), "untrusted" (managed: may only tighten),
    # "ignored" (a project file another user owns, or a managed file that is unusable and
    # not provably an administrator's) or "unavailable" (no user directory).
    status: str
    problem: str | None = None


def _read(layer: str, path: Path) -> tuple[Layer | None, ConfigSource]:
    """The file's layer, or None when there is none, with what doctor should say. Never
    raises: anything unusable is an invalid source, which fails closed."""
    where = str(path)
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except (FileNotFoundError, NotADirectoryError):
        return None, ConfigSource(layer, where, "absent")
    except OSError as error:
        problem = f"{where}: cannot be read ({error.strerror})"
        return None, ConfigSource(layer, where, "invalid", problem)
    try:
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                problem = f"{where}: is not a regular file"
                return None, ConfigSource(layer, where, "invalid", problem)
            if layer == "project" and os.name == "posix" and info.st_uid not in (0, os.getuid()):  # type: ignore[attr-defined,unused-ignore]
                problem = f"{where}: is ignored: another user owns it"
                return None, ConfigSource(layer, where, "ignored", problem)
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError as error:
        problem = f"{where}: cannot be read ({error.strerror})"
        return None, ConfigSource(layer, where, "invalid", problem)
    if len(raw) > MAX_FILE_BYTES:
        problem = f"{where}: is larger than {MAX_FILE_BYTES} bytes"
        return None, ConfigSource(layer, where, "invalid", problem)
    try:
        parsed = parse(layer, path, raw)
    except ConfigError as error:
        return None, ConfigSource(layer, where, "invalid", str(error))
    except RecursionError:
        return None, ConfigSource(layer, where, "invalid", f"{where}: is nested too deeply")
    except Exception:
        # Whatever the parser raised, the file is unusable; its message is not passed on.
        problem = f"{where}: cannot be read as a config file"
        return None, ConfigSource(layer, where, "invalid", problem)
    return parsed, ConfigSource(layer, where, "loaded")


# --- The effective config -----------------------------------------------------------------


@dataclass(frozen=True)
class Explained:
    """Where one effective value came from, for ``guardtrellis doctor``.

    ``source`` is ``built-in``, ``managed``, ``user``, ``project``, ``--policy``,
    ``fail-closed`` or, for lists, how many entries each layer gave; ``notes`` say what a
    lower layer asked for and why it did not apply.
    """

    key: str
    value: str
    source: str
    path: str | None = None
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Exclusion:
    """An excluded file read: the layer whose pattern matched it and the finding classes
    it is not scanned for."""

    layer: str
    classes: frozenset[str]


@dataclass(frozen=True)
class EffectiveConfig:
    """Every config file merged: managed over user over project over the built-in policy.

    ``policy`` is the decision-table policy in force (its name is the named policy it
    started from, with ``+config`` when a config changed any action, or ``strictest`` when
    a config file could not be used). ``failed_closed`` says a file could not be used, so
    every action is block and nothing is excluded, allowlisted or suppressed; ``issues``
    says why, and what was ignored, naming files and keys but never values.
    """

    policy: policies.Policy
    audit_enabled: bool = True
    inline_suppressions: bool = False
    suppressions_on_hooks: bool = False
    secret_suppressions_on_hooks: bool = False
    excludes_cover_secrets: bool = False
    allowlist_classes: frozenset[str] = ALLOWLIST_CLASSES
    project_root: Path | None = None
    excludes: tuple[tuple[str, str], ...] = ()  # (pattern, layer)
    never_exclude: tuple[str, ...] = ()
    unprotect: tuple[str, ...] = ()
    failed_closed: bool = False
    issues: tuple[str, ...] = ()
    sources: tuple[ConfigSource, ...] = ()
    explanation: tuple[Explained, ...] = ()
    _allowlist: tuple[bytes, ...] = field(default=(), repr=False)
    _salt: bytes | None = field(default=None, repr=False)

    @property
    def allowlist_size(self) -> int:
        """How many fingerprints are in force (0 when the salt could not be read)."""
        return len(self._allowlist) if self._salt is not None else 0

    def exclusion(self, path: str | os.PathLike[str]) -> Exclusion | None:
        """How a file read of ``path`` (absolute) is excluded, or None when it is scanned in
        full. An excluded read is still scanned for secret and secret_weak unless the
        managed config sets excludes_cover_secrets. A relative, missing, linked, swapped or
        protected path, and any doubt, mean it is scanned."""
        if not self.excludes:
            return None
        index = _paths.excluded(
            path,
            self.project_root,
            [pattern for pattern, _ in self.excludes],
            never=self.never_exclude,
            unprotect=self.unprotect,
        )
        if index is None:
            return None
        classes = EXCLUDED_CLASSES | (CREDENTIAL_CLASSES if self.excludes_cover_secrets else set())
        return Exclusion(self.excludes[index][1], frozenset(classes))

    def is_excluded(self, path: str | os.PathLike[str]) -> bool:
        """Whether a file read of ``path`` is excluded (see ``exclusion``)."""
        return self.exclusion(path) is not None

    def is_allowlisted(self, value: str, finding_class: str) -> bool:
        """Whether ``value``, matched as ``finding_class``, is on the allowlist and the
        managed config lets that class be allowlisted. Compares in constant time."""
        import hmac

        if self._salt is None or not self._allowlist:
            return False
        if finding_class not in self.allowlist_classes:
            return False
        candidate = digest(self._salt, value)
        matched = False
        for entry in self._allowlist:
            matched |= hmac.compare_digest(entry, candidate)
        return matched

    def finding_filter(
        self, text: str, *, origin: str = "hook", file_content: bool = False
    ) -> Callable[[Finding, str], bool] | None:
        """A test for whether one finding of ``text`` is dropped (allowlisted or suppressed
        inline), or None when nothing could be (the usual case, at no cost).

        ``origin`` is ``hook`` for agent events, ``editor`` or ``cli`` for scans a person
        asked for. ``file_content`` says ``text`` is a file's content (a read with a path).
        Findings without a span, and classes other than secret, secret_weak, pii and
        invisible, are never dropped. On hook events inline markers count only when the
        managed config sets suppressions_on_hooks, only in file content, never for
        invisible characters, and for credentials only with secret_suppressions_on_hooks.
        """
        if origin not in ORIGINS:
            raise ValueError("origin must be hook, editor or cli")
        hook = origin == "hook"
        allowlist = bool(self._allowlist) and self._salt is not None
        honoured = self.inline_suppressions and (
            not hook or (self.suppressions_on_hooks and file_content)
        )
        marks = _inline.markers(text) if honoured else None
        if not allowlist and marks is None:
            return None

        def drops(finding: Finding, finding_class: str) -> bool:
            start, end = finding.start, finding.end
            if start is None or end is None or not 0 <= start < end <= len(text):
                return False
            if finding_class not in SUPPRESSIBLE_CLASSES:
                return False
            if allowlist and self.is_allowlisted(text[start:end], finding_class):
                return True
            if marks is None:
                return False
            if hook and finding_class == "invisible":
                return False
            if hook and finding_class in CREDENTIAL_CLASSES:
                if not self.secret_suppressions_on_hooks:
                    return False
            return marks.suppresses(finding.code, start, end)

        return drops

    def explain(self) -> dict[str, Any]:
        """Everything doctor shows, as JSON-ready data: files, problems and each value
        with where it came from. Fingerprints are counted, never listed."""
        return {
            "policy": self.policy.name,
            "failed_closed": self.failed_closed,
            "issues": list(self.issues),
            "sources": [
                {"layer": s.layer, "path": s.path, "status": s.status, "problem": s.problem}
                for s in self.sources
            ],
            "settings": [
                {
                    "key": item.key,
                    "value": item.value,
                    "source": item.source,
                    "path": item.path,
                    "notes": list(item.notes),
                }
                for item in self.explanation
            ],
        }


def _freeze_rows(rows: Mapping[str, Mapping[str, str]]) -> Mapping[str, Mapping[str, str]]:
    return MappingProxyType({kind: MappingProxyType(dict(row)) for kind, row in rows.items()})


def _strictest(
    project_root: Path | None, sources: tuple[ConfigSource, ...], issues: tuple[str, ...]
) -> EffectiveConfig:
    """Fail closed: every action block, audit on, nothing excluded, allowlisted or
    suppressed. Used when any config file is present but cannot be used."""
    rows = policies.policy(policies.DEFAULT_POLICY).rows
    strict = {kind: dict.fromkeys(row, "block") for kind, row in rows.items()}
    notes = tuple(issues)
    explanation = [Explained("policy.name", STRICTEST, "fail-closed", None, notes)]
    explanation += [
        Explained(f"policy.{kind}.{cls}", "block", "fail-closed")
        for kind, row in strict.items()
        for cls in row
    ]
    explanation += [
        Explained("audit.enabled", "true", "fail-closed"),
        Explained("suppressions.inline", "false", "fail-closed"),
        Explained("suppressions.on_hooks", "false", "fail-closed"),
        Explained("suppressions.secret_on_hooks", "false", "fail-closed"),
        Explained("excludes.paths", "0 patterns", "fail-closed"),
        Explained("excludes.cover_secrets", "false", "fail-closed"),
        Explained("allowlist.fingerprints", "0 fingerprints", "fail-closed"),
        Explained("allowlist.classes", "", "fail-closed"),
    ]
    return EffectiveConfig(
        policy=policies.Policy(STRICTEST, _freeze_rows(strict)),
        audit_enabled=True,
        inline_suppressions=False,
        secret_suppressions_on_hooks=False,
        allowlist_classes=frozenset(),
        project_root=project_root,
        failed_closed=True,
        issues=issues,
        sources=sources,
        explanation=tuple(explanation),
    )


def _where(layer: Layer | None) -> str | None:
    return str(layer.path) if layer is not None else None


class _Merge:
    def __init__(
        self,
        cli_policy: str | None,
        managed: Layer | None,
        user: Layer | None,
        project: Layer | None,
        *,
        managed_trusted: bool = True,
    ):
        self.cli_policy = cli_policy
        # A managed file that cannot be trusted keeps only what tightens, and its actions
        # are floors, never the starting point.
        self.managed = managed if managed is None or managed_trusted else managed.tightening_only()
        self.trusted = managed_trusted
        self.user = user
        self.project = project
        self.locks = self.managed.locks if self.managed else frozenset()
        self.explained: list[Explained] = []
        self.ignored: list[str] = []
        self.default = policies.policy(policies.DEFAULT_POLICY)
        managed = self.managed
        # The named policy a person chose; when none is, the managed or built-in one.
        if cli_policy is not None:
            self.base, self.base_source, self.base_path = cli_policy, "--policy", None
        elif user is not None and user.policy_name is not None:
            self.base, self.base_source, self.base_path = user.policy_name, "user", _where(user)
        elif managed is not None and managed.policy_name is not None and self.trusted:
            self.base, self.base_source = managed.policy_name, "managed"
            self.base_path = _where(managed)
        else:
            self.base, self.base_source, self.base_path = policies.DEFAULT_POLICY, "built-in", None
        self.person_named = self.base_source in ("--policy", "user")

    def note(self, key: str, value: str, source: str, path: str | None, notes: list[str]) -> None:
        self.explained.append(Explained(key, value, source, path, tuple(notes)))

    def policy(self) -> policies.Policy:
        notes = []
        if self.cli_policy is not None and self.user is not None and self.user.policy_name:
            notes.append("the user config's policy.name is replaced by --policy")
        if self.project is not None and self.project.policy_name is not None:
            notes.append(
                f"the project names {self.project.policy_name}: it only raises actions "
                "where that policy is stricter"
            )
        if "policy" in self.locks and self.person_named:
            notes.append("the managed config locks the policy: every action is the managed one")
        self.note("policy.name", self.base, self.base_source, self.base_path, notes)
        rows: dict[str, dict[str, str]] = {}
        for kind, row in self.default.rows.items():
            rows[kind] = {cls: self.cell(kind, cls) for cls in row}
        base_rows = policies.policy(self.base).rows
        same = all(rows[kind] == dict(base_rows[kind]) for kind in rows)
        name = self.base if same else f"{self.base}+config"
        return policies.Policy(name, _freeze_rows(rows))

    def cell(self, kind: str, cls: str) -> str:
        managed, user, project = self.managed, self.user, self.project
        notes: list[str] = []
        floor: str | None = None
        if managed is not None:
            floor = managed.explicit(kind, cls) or managed.named(kind, cls)
        default = self.default.rows[kind][cls]
        if self.person_named:
            value = policies.policy(self.base).rows[kind][cls]
            source, path = self.base_source, self.base_path
        elif floor is not None and self.trusted:
            value, source, path = floor, "managed", _where(managed)
        else:
            value, source, path = default, "built-in", None
        if project is not None:
            for proposal, explicit in (
                (project.named(kind, cls), False),
                (project.explicit(kind, cls), True),
            ):
                if proposal is None:
                    continue
                if _rank(proposal) > _rank(value):
                    value, source, path = proposal, "project", _where(project)
                elif explicit and _rank(proposal) < _rank(value):
                    notes.append(
                        f"the project asked for {proposal}; a project can only raise strictness"
                    )
        wanted = user.explicit(kind, cls) if user is not None else None
        if wanted is not None:
            if source == "project" and wanted != value:
                notes.append(f"the user config replaces the project's {value}")
            value, source, path = wanted, "user", _where(user)
        locked = "policy" in self.locks or f"policy.{cls}" in self.locks
        if locked:
            target = floor if floor is not None else default
            if value != target:
                notes.append(f"{source} asked for {value}; the managed config locks this action")
            value, source, path = target, "managed", _where(managed)
        elif floor is not None and _rank(value) < _rank(floor):
            notes.append(f"{source} asked for {value}; raised to the managed floor")
            value, source, path = floor, "managed", _where(managed)
        self.note(f"policy.{kind}.{cls}", value, source, path, notes)
        return value

    def flag(self, key: str, lock: str, strict: bool, default: bool, attribute: str) -> bool:
        """A true/false setting whose ``strict`` value is the stricter one: managed sets
        the default and a floor, a project can only make it stricter, the user can change
        it within the floor, and a lock fixes it."""
        managed, user, project = self.managed, self.user, self.project
        notes: list[str] = []
        floor: bool | None = getattr(managed, attribute) if managed is not None else None
        if floor is not None:
            value, source, path = floor, "managed", _where(managed)
        else:
            value, source, path = default, "built-in", None
        asked = getattr(project, attribute) if project is not None else None
        if asked is not None and asked != value:
            if asked == strict:
                value, source, path = asked, "project", _where(project)
            else:
                asked_for = str(asked).lower()
                notes.append(f"the project asked for {asked_for}; a project can only raise it")
        asked = getattr(user, attribute) if user is not None else None
        if asked is not None:
            value, source, path = asked, "user", _where(user)
        if lock in self.locks:
            target = floor if floor is not None else default
            if value != target:
                notes.append(
                    f"{source} asked for {str(value).lower()}; the managed config locks it"
                )
            value, source, path = target, "managed", _where(managed)
        elif floor is not None and floor == strict and value != strict:
            notes.append(f"{source} asked for {str(value).lower()}; the managed config forbids it")
            value, source, path = floor, "managed", _where(managed)
        self.note(key, str(value).lower(), source, path, notes)
        return value

    def managed_only(self, key: str, attribute: str) -> bool:
        """A managed-only true/false setting that loosens protection (default false)."""
        managed = self.managed
        value = getattr(managed, attribute) if managed is not None else None
        source = "managed" if value is not None else "built-in"
        self.note(key, str(bool(value)).lower(), source, _where(managed) if value else None, [])
        return bool(value)

    def listed(
        self,
        key: str,
        lock: str,
        attribute: str,
        unit: str,
        *,
        project: bool = True,
        notes: tuple[str, ...] = (),
    ) -> list[tuple[Any, str]]:
        """Entries every layer adds: managed always; user unless locked; project unless
        locked and only when ``project`` (a repository may not add excludes)."""
        out: list[tuple[Any, str]] = []
        said = list(notes)
        counts: dict[str, int] = {}
        for layer in (self.managed, self.user, self.project):
            if layer is None:
                continue
            entries = getattr(layer, attribute)
            if not entries:
                continue
            if layer.name == "project" and not project:
                message = (
                    f"the project config's {key} ({len(entries)} {unit}) is ignored: "
                    "a repository cannot exclude files from scanning"
                )
                said.append(message)
                self.ignored.append(f"{layer.path}: {message}")
                continue
            if layer.name != "managed" and lock in self.locks:
                said.append(
                    f"the {layer.name} config's {len(entries)} {unit} are ignored: "
                    "the managed config locks them"
                )
                continue
            counts[layer.name] = len(entries)
            out.extend((entry, layer.name) for entry in entries)
        sources = ", ".join(f"{count} from {layer}" for layer, count in counts.items())
        self.note(key, f"{len(out)} {unit}", sources or "built-in", None, said)
        return out


def _merge(
    root: Path | None,
    user_path: Path | None,
    cli_policy: str | None,
    managed: Layer | None,
    user: Layer | None,
    project: Layer | None,
    sources: tuple[ConfigSource, ...],
    managed_problem: str | None,
) -> EffectiveConfig:
    merge = _Merge(cli_policy, managed, user, project, managed_trusted=managed_problem is None)
    warnings = [s.problem for s in sources if s.problem]
    if managed is not None and managed_problem is not None:
        merge.note(
            "managed.trusted",
            "false",
            "managed",
            _where(managed),
            [
                managed_problem,
                "it can only tighten: its actions are floors, audit on and suppressions "
                "off still count, and its policy choice, locks, excludes, fingerprints, "
                "unprotect and suppression or exclude switches are ignored",
            ],
        )
    effective_policy = merge.policy()
    audit = merge.flag("audit.enabled", "audit", True, True, "audit")
    inline = merge.flag("suppressions.inline", "suppressions", False, False, "inline")
    on_hooks = merge.managed_only("suppressions.on_hooks", "on_hooks")
    secret_on_hooks = merge.managed_only("suppressions.secret_on_hooks", "secret_on_hooks")
    cover_secrets = merge.managed_only("excludes.cover_secrets", "excludes_cover_secrets")
    scanned = "secret and secret_weak" if not cover_secrets else "nothing"
    race = (
        (
            "excludes_cover_secrets: a link swapped for a plain file between the host's read "
            "and this check can pass a credential file's content unscanned",
        )
        if cover_secrets
        else ()
    )
    excludes = merge.listed(
        "excludes.paths",
        "excludes",
        "excludes",
        "patterns",
        project=False,
        notes=(
            f"excluded reads are still scanned for {scanned}",
            *race,
            "a file that is missing, linked (including hard links, as under pnpm's "
            "node_modules) or not a regular file is never excluded",
        ),
    )
    fingerprints = merge.listed(
        "allowlist.fingerprints", "allowlist", "fingerprints", "fingerprints"
    )
    m = merge.managed
    classes = (
        m.allowlist_classes
        if m is not None and m.allowlist_classes is not None
        else ALLOWLIST_CLASSES
    )
    merge.note(
        "allowlist.classes",
        ", ".join(sorted(classes)),
        "managed" if m is not None and m.allowlist_classes is not None else "built-in",
        _where(m) if m is not None and m.allowlist_classes is not None else None,
        [],
    )
    warnings += merge.ignored
    salt: bytes | None = None
    if fingerprints:
        try:
            salt = read_salt(user_path) if user_path is not None else None
        except FingerprintError as error:
            warnings.append(f"the allowlist is not applied: {error}")
        else:
            if salt is None:
                warnings.append(
                    "the allowlist is not applied: this install has no fingerprint salt yet, "
                    "so no fingerprint can match (make fingerprints with the fingerprint command)"
                )
    return EffectiveConfig(
        policy=effective_policy,
        audit_enabled=audit,
        inline_suppressions=inline,
        suppressions_on_hooks=on_hooks,
        secret_suppressions_on_hooks=secret_on_hooks,
        excludes_cover_secrets=cover_secrets,
        allowlist_classes=frozenset(classes),
        project_root=root,
        excludes=tuple((str(pattern), layer) for pattern, layer in excludes),
        never_exclude=m.never_exclude if m is not None else (),
        unprotect=m.unprotect if m is not None else (),
        failed_closed=False,
        issues=tuple(warnings),
        sources=sources,
        explanation=tuple(merge.explained),
        _allowlist=tuple(dict.fromkeys(entry for entry, _ in fingerprints)) if salt else (),
        _salt=salt,
    )


def load_effective(
    project_root: str | os.PathLike[str] | None,
    *,
    policy: str | None = None,
    managed_file: str | os.PathLike[str] | None = None,
    user_dir: str | os.PathLike[str] | None = None,
    managed_check: Callable[[Path], str | None] | None = None,
) -> EffectiveConfig:
    """The effective config for one project: managed, then user, then project config.

    ``project_root`` is the repository root (``.guardtrellis.toml`` lives there, and
    excludes are relative to it), or None for no project. ``policy`` is the hook's
    ``--policy``: it replaces the user config's policy name and is held to the same
    managed floors. ``managed_file``, ``user_dir`` and ``managed_check`` (which says why a
    managed file cannot be trusted, or None) replace the operating system's locations and
    ownership check, for tests only; nothing else (no environment variable) moves them.

    A file that is present but cannot be used (bad TOML, unknown key, wrong type, other
    schema, too deep, unreadable) makes the result fail closed (``failed_closed``, every
    action block) rather than fall back to something weaker; so does any error while
    merging. A managed file someone other than an administrator could have written only
    tightens, and is ignored (with an issue for doctor) when it cannot be used, since anyone
    could have planted it; an administrator's unusable managed file fails closed. Without
    an account entry no user config is read. Only an unknown ``policy`` raises
    (ValueError).
    """
    if policy is not None and policy not in policies.policy_names():
        raise ValueError("Unknown policy")
    root = Path(project_root) if project_root is not None else None
    sources: list[ConfigSource] = []
    try:
        managed_path = Path(managed_file) if managed_file is not None else None
        user_path = Path(user_dir) if user_dir is not None else _locations.user_config_dir()
        if managed_path is None:
            managed_path = _locations.managed_config_file()
        managed, managed_source = _read("managed", managed_path)
        managed_problem: str | None = None
        if managed_source.status != "absent":
            check = managed_check or _locations.managed_problem
            managed_problem = check(managed_path)
        if managed_problem is not None and managed is None:
            # Unusable and not provably an administrator's: anyone may have planted it, so it
            # must not force the strictest policy on every account. Ignore it.
            problem = (
                f"{managed_path}: is ignored: it cannot be used ({managed_source.problem}) and "
                f"is not provably an administrator's ({managed_problem})"
            )
            managed_source = ConfigSource("managed", str(managed_path), "ignored", problem)
            managed_problem = None
        elif managed_problem is not None:
            problem = f"{managed_path}: is not trusted to loosen protection ({managed_problem})"
            managed_source = ConfigSource("managed", str(managed_path), "untrusted", problem)
        sources.append(managed_source)
        user = None
        if user_path is None:
            problem = "the account has no home directory entry, so no user config is read"
            sources.append(ConfigSource("user", "", "unavailable", problem))
        else:
            user, user_source = _read("user", user_path / _locations.CONFIG_FILE)
            sources.append(user_source)
        project = None
        if root is not None:
            project, project_source = _read("project", root / _locations.PROJECT_FILE)
            sources.append(project_source)
        failures = tuple(s.problem for s in sources if s.status == _FAILING and s.problem)
        if failures:
            return _printable_config(_strictest(root, tuple(sources), failures))
        return _printable_config(
            _merge(root, user_path, policy, managed, user, project, tuple(sources), managed_problem)
        )
    except Exception:
        problem = "the config could not be merged (internal error), so it fails closed"
        return _printable_config(_strictest(root, tuple(sources), (problem,)))
