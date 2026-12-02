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
# Classes an inline marker may suppress; on hook events, never the credential classes
# unless the managed config says so.
SUPPRESSIBLE_CLASSES: Final = frozenset({"secret", "secret_weak", "pii", "invisible"})
CREDENTIAL_CLASSES: Final = frozenset({"secret", "secret_weak"})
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
    "secret_suppressions_on_hooks",
)
# Compiled on first use (re caches them): only a file with a problem needs them.
_SHOWABLE_KEY = r"[A-Za-z_][A-Za-z_-]{0,39}"
_TOML_POSITION = r"\(at line (\d+), column (\d+)\)"


class ConfigError(ValueError):
    """A config file GuardTrellis cannot use. The message names the file and key; it never
    repeats a value from the file."""


def _rank(action: str) -> int:
    return policies.SEVERITY[action]


def _show(key: object) -> str:
    """A key name as it may appear in a message: config keys are short words, so anything
    else (which could be a pasted secret) is withheld."""
    return key if isinstance(key, str) and re.fullmatch(_SHOWABLE_KEY, key) else "<withheld>"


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
    secret_on_hooks: bool | None = None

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
        newer = "newer than" if version > SCHEMA_VERSION else "not"
        raise reader.fail(
            "schema_version",
            f"{version} is {newer} supported by this GuardTrellis (it reads {SCHEMA_VERSION})",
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
        if "secret_suppressions_on_hooks" in table:
            settings["secret_on_hooks"] = reader.boolean(
                table["secret_suppressions_on_hooks"], "managed.secret_suppressions_on_hooks"
            )
    return Layer(layer, path, **settings)


@dataclass(frozen=True)
class ConfigSource:
    """One config file GuardTrellis looked for, and what it found there."""

    layer: str
    path: str
    status: str  # "absent", "loaded" or "invalid"
    problem: str | None = None


def _read(layer: str, path: Path) -> tuple[Layer | None, ConfigSource]:
    """The file's layer, or None when there is none, with what doctor should say."""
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
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                problem = f"{where}: is not a regular file"
                return None, ConfigSource(layer, where, "invalid", problem)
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
    return parsed, ConfigSource(layer, where, "loaded")


# --- The effective config -----------------------------------------------------------------


@dataclass(frozen=True)
class Explained:
    """Where one effective value came from, for ``guardtrellis doctor``.

    ``source`` is ``built-in``, ``managed``, ``user``, ``project``, ``--policy`` or
    ``fail-closed``; ``notes`` say what a lower layer asked for and why it did not apply.
    """

    key: str
    value: str
    source: str
    path: str | None = None
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class EffectiveConfig:
    """Every config file merged: managed over user over project over the built-in policy.

    ``policy`` is the decision-table policy in force (its name is the named policy it
    started from, with ``+config`` when a config changed any action, or ``strictest`` when
    a config file could not be used). ``failed_closed`` says a file could not be used, so
    every action is block and nothing is excluded, allowlisted or suppressed; ``issues``
    says why, naming files and keys but never values.
    """

    policy: policies.Policy
    audit_enabled: bool = True
    inline_suppressions: bool = False
    secret_suppressions_on_hooks: bool = False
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

    def is_excluded(self, path: str | os.PathLike[str]) -> bool:
        """Whether a file read of ``path`` (absolute, or relative to the project root) is
        excluded from scanning. Protected paths and any doubt mean it is scanned."""
        if not self.excludes:
            return False
        return _paths.excluded(
            path,
            self.project_root,
            [pattern for pattern, _ in self.excludes],
            never=self.never_exclude,
            unprotect=self.unprotect,
        )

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
        self, text: str, *, origin: str = "hook"
    ) -> Callable[[Finding, str], bool] | None:
        """A test for whether one finding of ``text`` is dropped (allowlisted or suppressed
        inline), or None when nothing could be (the usual case, at no cost).

        ``origin`` is ``hook`` for agent events, ``editor`` or ``cli`` for scans a person
        asked for. Findings without a span, and classes other than secret, secret_weak, pii
        and invisible, are never dropped.
        """
        if origin not in ORIGINS:
            raise ValueError("origin must be hook, editor or cli")
        allowlist = bool(self._allowlist) and self._salt is not None
        marks = _inline.markers(text) if self.inline_suppressions else None
        if not allowlist and marks is None:
            return None
        credentials_too = origin != "hook" or self.secret_suppressions_on_hooks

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
            if finding_class in CREDENTIAL_CLASSES and not credentials_too:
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
        Explained("suppressions.secret_on_hooks", "false", "fail-closed"),
        Explained("excludes.paths", "0 patterns", "fail-closed"),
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
    ):
        self.cli_policy = cli_policy
        self.managed = managed
        self.user = user
        self.project = project
        self.locks = managed.locks if managed else frozenset()
        self.explained: list[Explained] = []
        self.default = policies.policy(policies.DEFAULT_POLICY)
        # The named policy a person chose; when none is, the managed or built-in one.
        if cli_policy is not None:
            self.base, self.base_source, self.base_path = cli_policy, "--policy", None
        elif user is not None and user.policy_name is not None:
            self.base, self.base_source, self.base_path = user.policy_name, "user", _where(user)
        elif managed is not None and managed.policy_name is not None:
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
        elif floor is not None:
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

    def listed(self, key: str, lock: str, attribute: str, unit: str) -> list[tuple[Any, str]]:
        """Entries every layer adds (managed always; user and project unless locked)."""
        out: list[tuple[Any, str]] = []
        notes: list[str] = []
        counts: dict[str, int] = {}
        for layer in (self.managed, self.user, self.project):
            if layer is None:
                continue
            entries = getattr(layer, attribute)
            if not entries:
                continue
            if layer.name != "managed" and lock in self.locks:
                notes.append(
                    f"the {layer.name} config's {len(entries)} {unit} are ignored: "
                    "the managed config locks them"
                )
                continue
            counts[layer.name] = len(entries)
            out.extend((entry, layer.name) for entry in entries)
        sources = ", ".join(f"{count} from {layer}" for layer, count in counts.items())
        self.note(key, f"{len(out)} {unit}", sources or "built-in", None, notes)
        return out


def load_effective(
    project_root: str | os.PathLike[str] | None,
    *,
    policy: str | None = None,
    managed_file: str | os.PathLike[str] | None = None,
    user_dir: str | os.PathLike[str] | None = None,
) -> EffectiveConfig:
    """The effective config for one project: managed, then user, then project config.

    ``project_root`` is the repository root (``.guardtrellis.toml`` lives there, and
    excludes are relative to it), or None for no project. ``policy`` is the hook's
    ``--policy``: it replaces the user config's policy name and is held to the same
    managed floors. ``managed_file`` and ``user_dir`` replace the operating system's
    locations, for tests; nothing else (no environment variable) moves them.

    A file that is present but cannot be used (bad TOML, unknown key, wrong type, newer
    schema, unreadable) makes the result fail closed (``failed_closed``, every action
    block) rather than fall back to something weaker. Unknown ``policy`` raises ValueError.
    """
    if policy is not None and policy not in policies.policy_names():
        raise ValueError("Unknown policy")
    root = Path(project_root) if project_root is not None else None
    managed_path = Path(managed_file) if managed_file is not None else None
    user_path = Path(user_dir) if user_dir is not None else None
    if managed_path is None:
        managed_path = _locations.managed_config_file()
    if user_path is None:
        user_path = _locations.user_config_dir()
    managed, managed_source = _read("managed", managed_path)
    user, user_source = _read("user", user_path / _locations.CONFIG_FILE)
    sources = [managed_source, user_source]
    project = None
    if root is not None:
        project, project_source = _read("project", root / _locations.PROJECT_FILE)
        sources.append(project_source)
    issues = tuple(source.problem for source in sources if source.problem)
    if issues:
        return _strictest(root, tuple(sources), issues)

    merge = _Merge(policy, managed, user, project)
    effective_policy = merge.policy()
    audit = merge.flag("audit.enabled", "audit", True, True, "audit")
    inline = merge.flag("suppressions.inline", "suppressions", False, False, "inline")
    on_hooks = bool(managed.secret_on_hooks) if managed is not None else False
    merge.note(
        "suppressions.secret_on_hooks",
        str(on_hooks).lower(),
        "managed" if managed is not None and managed.secret_on_hooks is not None else "built-in",
        _where(managed) if managed is not None and managed.secret_on_hooks is not None else None,
        [],
    )
    excludes = merge.listed("excludes.paths", "excludes", "excludes", "patterns")
    fingerprints = merge.listed(
        "allowlist.fingerprints", "allowlist", "fingerprints", "fingerprints"
    )
    classes = (
        managed.allowlist_classes
        if managed is not None and managed.allowlist_classes is not None
        else ALLOWLIST_CLASSES
    )
    merge.note(
        "allowlist.classes",
        ", ".join(sorted(classes)),
        "managed" if managed is not None and managed.allowlist_classes is not None else "built-in",
        _where(managed) if managed is not None and managed.allowlist_classes is not None else None,
        [],
    )

    warnings: list[str] = []
    salt: bytes | None = None
    if fingerprints:
        try:
            salt = read_salt(user_path)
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
        secret_suppressions_on_hooks=on_hooks,
        allowlist_classes=frozenset(classes),
        project_root=root,
        excludes=tuple((str(pattern), layer) for pattern, layer in excludes),
        never_exclude=managed.never_exclude if managed is not None else (),
        unprotect=managed.unprotect if managed is not None else (),
        failed_closed=False,
        issues=tuple(warnings),
        sources=tuple(sources),
        explanation=tuple(merge.explained),
        _allowlist=tuple(dict.fromkeys(entry for entry, _ in fingerprints)) if salt else (),
        _salt=salt,
    )
