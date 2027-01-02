"""The local audit log (WS1.7): record contents, location and safety, rotation, failures."""

from __future__ import annotations

import dataclasses
import errno
import json
import os
import random
import re
import shutil
import stat
import string
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

import guardtrellis
from guardtrellis import audit
from guardtrellis.audit import _record as record_module
from guardtrellis.audit import _store
from guardtrellis.engine import decide
from guardtrellis.models import Decision, DecisionAction, Finding

POSIX = os.name == "posix"
ROOT = os.name == "posix" and os.geteuid() == 0
EXPECTED_KEYS = {
    "schema",
    "time",
    "sdk_version",
    "host",
    "event",
    "kind",
    "policy",
    "action",
    "codes",
    "duration_ms",
    "outcome",
}
TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")
# Built at run time, so no credential-shaped literal is stored in the repository.
_RNG = random.Random(20261202)
TOKEN = "ghp_" + "".join(_RNG.choice(string.ascii_letters + string.digits) for _ in range(36))
SECRET_TEXT = f"export GITHUB_TOKEN={TOKEN}\n"
# Lowercase hex starting with a letter: shaped like a finding code, so only a vocabulary stops it.
HEX_SECRET = _RNG.choice("abcdef") + "".join(_RNG.choice("0123456789abcdef") for _ in range(31))


@pytest.fixture(autouse=True)
def _fresh_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_store, "_warned", False)


@pytest.fixture
def log(tmp_path: Path) -> Path:
    return tmp_path / "state" / "guardtrellis" / "audit.jsonl"


def _decision(text: str = SECRET_TEXT, event: str = "PreToolUse") -> Decision:
    return decide(text, host="claude-code", event=event, policy="agent-default")


def _record(log: Path, decision: Decision | None = None, **overrides: object) -> bool:
    arguments: dict[str, object] = {
        "host": "claude-code",
        "event": "PreToolUse",
        "policy": "agent-default",
        "duration_ms": 12.34,
        "path": log,
    }
    arguments.update(overrides)
    return audit.record(_decision() if decision is None else decision, **arguments)


def _lines(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_bytes().splitlines() if line]


def _all_log_bytes(log: Path) -> bytes:
    return b"".join(item.read_bytes() for item in sorted(log.parent.glob(log.name + "*")))


def _symlink(link: Path, target: Path, target_is_directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=target_is_directory)
    except (OSError, NotImplementedError):
        pytest.skip("this platform or account cannot create symlinks")


# --- Record contents ---------------------------------------------------------------------


def test_a_record_has_exactly_the_allowlisted_keys(log: Path) -> None:
    assert _record(log)
    (line,) = _lines(log)
    assert set(line) == EXPECTED_KEYS


def test_the_record_type_is_the_allowlist() -> None:
    # A field added to the record type must be added to FIELDS and to this test on purpose.
    names = tuple(item.name for item in dataclasses.fields(audit.AuditRecord))
    assert names == audit.FIELDS
    assert set(audit.FIELDS) == EXPECTED_KEYS


def test_serialisation_reads_only_the_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    record = _record_object()
    assert set(record.to_dict()) == EXPECTED_KEYS
    # Planted violation: a field the allowlist does not name never reaches the line.
    object.__setattr__(record, "text", SECRET_TEXT)
    assert TOKEN.encode() not in _record_encode(record)
    # And the allowlist is what serialisation reads, so changing it changes the line.
    monkeypatch.setattr(record_module, "FIELDS", (*audit.FIELDS, "text"))
    assert TOKEN.encode() in _record_encode(record)


def _record_object() -> audit.AuditRecord:
    record, _ = record_module.build(
        _decision(),
        host="claude-code",
        event="PreToolUse",
        policy="agent-default",
        duration_ms=1.0,
        outcome="ok",
        action=None,
    )
    return record


def _record_encode(record: audit.AuditRecord) -> bytes:
    return record_module.encode(record)


def test_record_values(log: Path) -> None:
    decision = _decision()
    assert decision.action == DecisionAction.BLOCK
    assert _record(log, decision, duration_ms=12.34)
    (line,) = _lines(log)
    assert line["schema"] == audit.SCHEMA_VERSION == 1
    assert TIME.fullmatch(str(line["time"]))
    assert line["sdk_version"] == guardtrellis.__version__
    assert line["host"] == "claude-code"
    assert line["event"] == "PreToolUse"
    assert line["kind"] == "tool_args"
    assert line["policy"] == "agent-default"
    assert line["action"] == "block"
    assert line["codes"] == decision.counts() and line["codes"]
    assert line["duration_ms"] == 12.3
    assert line["outcome"] == "ok"


def test_no_matched_text_or_positions(log: Path) -> None:
    decision = _decision()
    assert decision.findings[0].start is not None
    assert _record(log, decision)
    raw = log.read_bytes()
    assert TOKEN.encode() not in raw
    line = _lines(log)[0]
    # The only numbers are the schema, the counts and the duration.
    assert all(isinstance(count, int) and count > 0 for count in line["codes"].values())
    numbers = {key for key, value in line.items() if isinstance(value, int | float)}
    assert numbers == {"schema", "duration_ms"}


def test_timestamp_is_utc(log: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import datetime, timedelta, timezone

    india = timezone(timedelta(hours=5, minutes=30))
    monkeypatch.setattr(
        record_module, "_now", lambda: datetime(2026, 12, 2, 20, 0, 0, 123456, india)
    )
    assert _record(log)
    assert _lines(log)[0]["time"] == "2026-12-02T14:30:00.123Z"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("host", "my-laptop"),
        ("host", TOKEN),
        ("event", "SomethingElse"),
        ("event", HEX_SECRET),
        ("policy", "custom"),
        ("policy", HEX_SECRET),
        ("outcome", "anything"),
        ("outcome", HEX_SECRET),
        ("action", "permit"),
        ("action", HEX_SECRET),
    ],
)
def test_caller_values_outside_the_vocabulary_are_recorded_as_unknown(
    log: Path, field: str, value: str
) -> None:
    assert _record(log, **{field: value})
    (line,) = _lines(log)
    assert line[field] == "unknown"
    assert value.encode() not in log.read_bytes()


def test_an_event_of_another_host_is_unknown(log: Path) -> None:
    assert _record(log, event="beforeSubmitPrompt")
    assert _lines(log)[0]["event"] == "unknown"


def test_codes_outside_the_catalogue_are_counted_but_never_written(log: Path) -> None:
    forged = Decision(
        action=DecisionAction.BLOCK,
        wanted=DecisionAction.BLOCK,
        policy="agent-default",
        kind="tool_args",
        findings=(Finding(HEX_SECRET), Finding(TOKEN), Finding("pii_email")),
    )
    assert _record(log, forged)
    (line,) = _lines(log)
    assert line["codes"] == {"pii_email": 1, "unknown_code": 2}
    raw = log.read_bytes()
    assert HEX_SECRET.encode() not in raw and TOKEN.encode() not in raw


class _Liar(str):
    """A code that claims to equal every catalogue code."""

    def __eq__(self, other: object) -> bool:
        return True

    def __hash__(self) -> int:
        return hash("pii_email")


def test_a_code_that_lies_about_equality_is_never_written(log: Path) -> None:
    forged = Decision(
        action=DecisionAction.BLOCK,
        wanted=DecisionAction.BLOCK,
        policy="agent-default",
        kind="tool_args",
        findings=(Finding(_Liar(HEX_SECRET)), Finding("pii_email")),
    )
    assert _record(log, forged)
    assert HEX_SECRET.encode() not in log.read_bytes()
    assert set(_lines(log)[0]["codes"]) <= {"pii_email", "unknown_code"}


def test_a_forged_kind_is_unknown(log: Path) -> None:
    forged = Decision(
        action=DecisionAction.ALLOW,
        wanted=DecisionAction.ALLOW,
        policy="agent-default",
        kind=HEX_SECRET,
    )
    assert _record(log, forged)
    assert _lines(log)[0]["kind"] == "unknown"


def test_outcomes_are_a_fixed_vocabulary(log: Path) -> None:
    for outcome in sorted(audit.OUTCOMES):
        assert _record(log, outcome=outcome)
    assert [line["outcome"] for line in _lines(log)] == sorted(audit.OUTCOMES)
    assert {"ok", "scan_error", "timeout", "error"} <= audit.OUTCOMES
    for outcome in audit.OUTCOMES:
        assert re.fullmatch(r"[a-z][a-z_]{1,31}", outcome)


def test_a_decision_that_could_not_check_records_a_scan_error(log: Path) -> None:
    forged = Decision(
        action=DecisionAction.BLOCK,
        wanted=DecisionAction.BLOCK,
        policy="agent-default",
        kind="tool_args",
        findings=(Finding("scanner_error"),),
        classes=(("scan_error", 1),),
    )
    assert _record(log, forged)
    line = _lines(log)[0]
    assert line["outcome"] == "scan_error"
    assert line["codes"] == {"scanner_error": 1}


def test_no_decision_records_what_the_caller_did(log: Path) -> None:
    assert audit.record(
        None,
        host="claude-code",
        event="PreToolUse:Read",
        policy="agent-default",
        duration_ms=3,
        outcome="timeout",
        action="block",
        path=log,
    )
    line = _lines(log)[0]
    assert (line["kind"], line["action"], line["outcome"], line["codes"]) == (
        "file_read_pre",
        "block",
        "timeout",
        {},
    )


def test_the_enforced_action_overrides_the_decision(log: Path) -> None:
    decision = _decision("nothing here")
    assert decision.action == DecisionAction.ALLOW
    assert _record(log, decision, action=DecisionAction.BLOCK, outcome="error")
    assert _lines(log)[0]["action"] == "block"


@pytest.mark.parametrize(
    ("value", "expected"),
    [(0, 0.0), (1.26, 1.3), (-1, -1.0), (float("nan"), -1.0), (float("inf"), -1.0), (True, -1.0)],
)
def test_duration(log: Path, value: object, expected: float) -> None:
    assert _record(log, duration_ms=value)
    assert _lines(log)[0]["duration_ms"] == expected


def test_lines_stay_under_4kb_and_truncate_codes_with_a_marker(
    log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    codes = [f"secret_code_{index:03d}_" + "x" * 48 for index in range(200)]
    monkeypatch.setattr(record_module, "_known_code", lambda code: True)
    forged = Decision(
        action=DecisionAction.BLOCK,
        wanted=DecisionAction.BLOCK,
        policy="agent-default",
        kind="tool_args",
        findings=tuple(Finding(code) for code in codes for _ in range(2)),
    )
    assert _record(log, forged)
    raw = log.read_bytes()
    assert len(raw) < audit.MAX_LINE_BYTES and raw.endswith(b"\n") and raw.count(b"\n") == 1
    line = _lines(log)[0]
    written = line["codes"]
    assert isinstance(written, dict)
    marker = written.pop("audit_truncated")
    assert 0 < len(written) < len(codes)
    # The marker counts the findings left out, so the total is kept.
    assert marker + sum(written.values()) == 2 * len(codes)
    assert set(written) <= set(codes)


def test_a_record_line_is_json_ascii(log: Path) -> None:
    assert _record(log, _decision("café ☕ " + SECRET_TEXT))
    assert log.read_bytes().isascii()


# --- Opt out and enforcement -------------------------------------------------------------


def test_disabled_writes_nothing(log: Path) -> None:
    assert _record(log, enabled=False)
    assert not log.parent.exists()


def test_record_never_changes_the_decision(log: Path) -> None:
    decision = _decision()
    before = (decision.action, decision.text, decision.masked, decision.findings)
    log.parent.mkdir(parents=True)
    _symlink(log, log.parent / "elsewhere")
    assert not _record(log, decision)
    assert (decision.action, decision.text, decision.masked, decision.findings) == before


class _Broken:
    """A decision-like object whose every attribute raises."""

    def __getattr__(self, name: str) -> object:
        raise RuntimeError(TOKEN)


def test_record_never_raises(
    log: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert not audit.record(_Broken(), host="x", event="y", policy="z", duration_ms=1, path=log)
    assert not audit.record(
        _decision(),
        host=1,
        event=None,
        policy=[],
        duration_ms="x",
        path=object(),
    )
    monkeypatch.setattr(_store, "default_path", _raise_runtime)
    assert not audit.record(
        _decision(), host="claude-code", event="PreToolUse", policy="agent-default", duration_ms=1
    )
    assert TOKEN not in capsys.readouterr().err


def _raise_runtime() -> Path:
    raise RuntimeError("Could not determine home directory")


def test_a_relative_path_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert not _record(Path("relative") / "audit.jsonl")
    assert not (tmp_path / "relative").exists()


@pytest.mark.parametrize(
    ("value", "expected"),
    [(0, 4096), (-5, 4096), ("x", 5 * 2**20), (None, 5 * 2**20), (2**62, 2**30)],
)
def test_max_bytes_is_clamped(value: object, expected: int) -> None:
    assert _store.clamp_max_bytes(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"), [(0, 1), (-1, 1), (3, 3), (10**6, 100), (2.5, 5), (True, 5)]
)
def test_backups_is_clamped(value: object, expected: int) -> None:
    assert _store.clamp_backups(value) == expected


# --- Location and safety -----------------------------------------------------------------


def test_default_locations() -> None:
    home = Path("/home/u")

    def path(platform: str, environ: dict[str, str]) -> Path:
        return _store._default_path(platform, environ, lambda: home)

    assert path("linux", {}) == home / ".local/state/guardtrellis/audit.jsonl"
    assert path("linux", {"XDG_STATE_HOME": "/x/state"}) == Path(
        "/x/state/guardtrellis/audit.jsonl"
    )
    # The XDG spec says a relative value is invalid and must be ignored.
    assert (
        path("linux", {"XDG_STATE_HOME": "rel"}) == home / ".local/state/guardtrellis/audit.jsonl"
    )
    assert path("freebsd14", {}) == home / ".local/state/guardtrellis/audit.jsonl"
    assert (
        path("darwin", {"XDG_STATE_HOME": "/x"}) == home / "Library/Logs/GuardTrellis/audit.jsonl"
    )
    local = r"C:\Users\u\AppData\Local"
    windows = path("win32", {"LOCALAPPDATA": local})
    assert windows == Path(local) / "GuardTrellis" / "logs" / "audit.jsonl"
    assert path("win32", {}) == home / "AppData" / "Local" / "GuardTrellis" / "logs" / "audit.jsonl"


def test_xdg_state_home_is_judged_by_the_posix_rule_on_any_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # What os.path.isabs answers on Windows from Python 3.13: no drive, so not absolute.
    monkeypatch.setattr(os.path, "isabs", lambda path: False)
    home = Path("/home/u")
    found = _store._default_path("linux", {"XDG_STATE_HOME": "/x/state"}, lambda: home)
    monkeypatch.undo()
    assert found == Path("/x/state/guardtrellis/audit.jsonl")


def test_default_path_follows_this_platform(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    expected = _store._default_path(sys.platform, os.environ, Path.home)
    assert audit.default_path() == expected
    assert audit.record(
        _decision(), host="claude-code", event="PreToolUse", policy="agent-default", duration_ms=1
    )
    assert len(_lines(expected)) == 1


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
def test_directory_0700_and_file_0600(log: Path) -> None:
    old = os.umask(0)
    try:
        assert _record(log)
    finally:
        os.umask(old)
    assert stat.S_IMODE(log.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(log.stat().st_mode) == 0o600


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
def test_the_dedicated_default_directory_is_tightened(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    log = audit.default_path()
    log.parent.mkdir(parents=True)
    log.parent.chmod(0o755)
    log.write_bytes(b"")
    log.chmod(0o644)
    assert audit.record(
        _decision(), host="claude-code", event="PreToolUse", policy="agent-default", duration_ms=1
    )
    assert stat.S_IMODE(log.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(log.stat().st_mode) == 0o600


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
@pytest.mark.parametrize("mode", [0o755, 0o750, 0o711, 0o700, 0o1755])
def test_an_existing_directory_it_did_not_create_keeps_its_mode(log: Path, mode: int) -> None:
    # Such as path= under a home folder: never re-permissioned.
    log.parent.mkdir(parents=True)
    log.parent.chmod(mode)
    try:
        assert _record(log)
        assert stat.S_IMODE(log.parent.stat().st_mode) == mode
        assert stat.S_IMODE(log.stat().st_mode) == 0o600
        assert audit.location_problem(path=log) is None
    finally:
        log.parent.chmod(0o700)


SHARED_MODES = [0o777, 0o775, 0o757, 0o720, 0o702, 0o770, 0o1777, 0o1770, 0o1757]


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
@pytest.mark.parametrize("mode", SHARED_MODES)
def test_a_folder_others_can_write_is_refused_sticky_or_not(
    log: Path, mode: int, capsys: pytest.CaptureFixture[str]
) -> None:
    # /tmp included: with the sticky bit others still create our names first.
    log.parent.mkdir(parents=True)
    log.parent.chmod(mode)
    try:
        assert audit.location_problem(path=log) == "loose_directory"
        assert not _record(log)
        assert stat.S_IMODE(log.parent.stat().st_mode) == mode
        assert list(log.parent.iterdir()) == []
    finally:
        log.parent.chmod(0o700)
    assert "loose_directory" in capsys.readouterr().err


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
@pytest.mark.parametrize("mode", SHARED_MODES)
def test_readers_refuse_a_folder_others_can_write(log: Path, mode: int) -> None:
    assert _record(log)
    log.parent.chmod(mode)
    try:
        with pytest.raises(OSError, match="loose_directory"):
            audit.last_records(5, path=log)
        with pytest.raises(OSError, match="loose_directory"):
            audit.counts_by_action(path=log)
    finally:
        log.parent.chmod(0o700)


def test_location_problem_names_why_without_writing(tmp_path: Path) -> None:
    missing = tmp_path / "new" / "audit.jsonl"
    assert audit.location_problem(path=missing) is None  # it will be created
    assert not missing.parent.exists()
    assert audit.location_problem(path=Path("relative.jsonl")) == "relative_path"
    log = tmp_path / "logs" / "audit.jsonl"
    assert _record(log)
    assert audit.location_problem(path=log) is None
    real = log.with_name("real.jsonl")
    log.rename(real)
    _symlink(log, real)
    assert audit.location_problem(path=log) == "symlink"


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
def test_location_problem_accepts_a_loose_default_folder_it_will_tighten(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    folder = audit.default_path().parent
    folder.mkdir(parents=True)
    folder.chmod(0o775)
    assert audit.location_problem() is None
    assert stat.S_IMODE(folder.stat().st_mode) == 0o775  # looking changes nothing


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
def test_an_explicit_path_equal_to_the_default_gets_the_default_rules(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    log = audit.default_path()
    log.parent.mkdir(parents=True)
    log.parent.chmod(0o775)
    assert _record(Path(str(log)))
    assert stat.S_IMODE(log.parent.stat().st_mode) == 0o700


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
def test_a_directory_it_creates_is_0700_even_under_a_permissive_umask(tmp_path: Path) -> None:
    log = tmp_path / "new" / "audit.jsonl"
    old = os.umask(0o277)  # would leave the new folder unwritable
    try:
        assert _record(log)
    finally:
        os.umask(old)
    assert stat.S_IMODE(log.parent.stat().st_mode) == 0o700


def test_a_symlinked_log_file_is_refused(log: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log.parent.mkdir(parents=True)
    target = log.parent / "target.txt"
    target.write_bytes(b"precious\n")
    _symlink(log, target)
    assert not _record(log)
    assert target.read_bytes() == b"precious\n"
    assert log.is_symlink()
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "symlink" in err
    assert str(log.parent) not in err


def test_a_dangling_symlink_is_refused(log: Path) -> None:
    log.parent.mkdir(parents=True)
    _symlink(log, log.parent / "created-through-the-link")
    assert not _record(log)
    assert not (log.parent / "created-through-the-link").exists()


def test_a_symlinked_log_directory_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    _symlink(link, real, target_is_directory=True)
    assert not _record(link / "audit.jsonl")
    assert list(real.iterdir()) == []


def test_a_symlinked_backup_is_never_written_through(log: Path) -> None:
    log.parent.mkdir(parents=True, mode=0o700)
    target = log.parent / "target.txt"
    target.write_bytes(b"precious\n")
    _symlink(log.parent / "audit.jsonl.1", target)
    for _ in range(40):
        assert _record(log, max_bytes=4096)
    assert target.read_bytes() == b"precious\n"


@pytest.mark.skipif(not POSIX, reason="FIFOs and hard links")
def test_a_fifo_or_hard_link_is_refused(log: Path) -> None:
    log.parent.mkdir(parents=True, mode=0o700)
    os.mkfifo(log)
    assert not _record(log)  # returns at once: never blocks on the FIFO
    log.unlink()
    other = log.parent / "other"
    other.write_bytes(b"")
    os.link(other, log)
    assert not _record(log)
    assert other.read_bytes() == b""


@pytest.mark.skipif(not ROOT, reason="needs another user's file")
def test_readers_refuse_another_users_file_in_the_folder(log: Path) -> None:
    for _ in range(30):
        assert _record(log, max_bytes=4096)
    planted = log.parent / "audit.jsonl.3"
    planted.write_bytes(log.read_bytes().replace(b'"block"', b'"allow"'))
    os.chown(planted, 65534, 65534)
    with pytest.raises(OSError, match="not_owner"):
        audit.counts_by_action(path=log)
    assert audit.location_problem(path=log) == "not_owner"


@pytest.mark.skipif(not ROOT, reason="needs another user's directory")
@pytest.mark.parametrize("mode", [0o700, 0o1777])
def test_a_directory_owned_by_someone_else_is_refused(log: Path, mode: int) -> None:
    log.parent.mkdir(parents=True)
    log.parent.chmod(mode)
    os.chown(log.parent, 65534, 65534)
    assert not _record(log)
    assert list(log.parent.iterdir()) == []
    assert stat.S_IMODE(log.parent.stat().st_mode) == mode


# --- Rotation ----------------------------------------------------------------------------


def test_rotation_by_size_keeps_every_record_within_the_backups(log: Path) -> None:
    for index in range(200):
        assert _record(log, duration_ms=index, max_bytes=4096, backups=100)
    files = sorted(log.parent.glob("audit.jsonl*"))
    assert len(files) > 3
    for item in files:
        if item.name.endswith(".lock"):
            continue
        assert item.stat().st_size <= 4096
        if POSIX:
            assert stat.S_IMODE(item.stat().st_mode) == 0o600
    durations = [line["duration_ms"] for line in _read_all(log)]
    assert sorted(durations) == [float(index) for index in range(200)]


def _read_all(log: Path) -> list[dict[str, object]]:
    lines: list[dict[str, object]] = []
    for item in log.parent.glob("audit.jsonl*"):
        if not item.name.endswith(".lock"):
            lines.extend(_lines(item))
    return lines


def test_rotation_drops_the_oldest_file_only(log: Path) -> None:
    for index in range(300):
        assert _record(log, duration_ms=index, max_bytes=4096, backups=2)
    names = sorted(item.name for item in log.parent.iterdir())
    assert names == ["audit.jsonl", "audit.jsonl.1", "audit.jsonl.2", "audit.jsonl.lock"]
    durations = sorted(float(line["duration_ms"]) for line in _read_all(log))
    # The newest records are all there, in one unbroken run up to the last.
    assert durations == [float(index) for index in range(300 - len(durations), 300)]


def test_defaults_are_5mb_by_5_files() -> None:
    assert audit.DEFAULT_MAX_BYTES == 5 * 1024 * 1024
    assert audit.DEFAULT_BACKUPS == 5


def test_a_failed_rotation_still_writes_the_current_record(
    log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for _ in range(20):
        assert _record(log, max_bytes=4096)
    before = len(_read_all(log))

    def refuse(*args: object, **kwargs: object) -> None:
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(_store, "_rename", refuse)
    for index in range(30):
        assert _record(log, max_bytes=4096, duration_ms=1000 + index)
    lines = _read_all(log)
    assert len(lines) == before + 30
    assert log.stat().st_size > 4096  # appended past the limit rather than lose a record


def test_rotation_never_loses_the_record_being_written(log: Path) -> None:
    for index in range(500):
        assert _record(log, max_bytes=4096, backups=100, duration_ms=index)
        if index % 50 == 0:
            assert any(line["duration_ms"] == float(index) for line in _lines(log))
    assert len(_read_all(log)) == 500


@pytest.mark.parametrize(
    ("missing_opens", "relative_results", "path_results"),
    [(1, [True, True], [False, True]), (2, [False, True], [False, False])],
)
def test_missing_log_is_retried_only_inside_an_opened_directory(
    log: Path,
    missing_opens: int,
    relative_results: list[bool],
    path_results: list[bool],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_open = _store._Directory.open
    attempts = 0

    def open_during_rotation(directory: _store._Directory, name: str, flags: int) -> int:
        nonlocal attempts
        if name == log.name and flags & os.O_CREAT:
            attempts += 1
            if attempts <= missing_opens:
                raise FileNotFoundError(errno.ENOENT, "log name temporarily unavailable")
        return original_open(directory, name, flags)

    monkeypatch.setattr(_store._Directory, "open", open_during_rotation)
    expected = relative_results if _store._DIR_FD else path_results
    assert _record(log, duration_ms=5) is expected[0]
    assert attempts == (2 if _store._DIR_FD else 1)
    assert _record(log, duration_ms=6) is expected[1]
    durations = [record.duration_ms for record in audit.last_records(5, path=log)]
    assert durations == [
        duration for duration, written in zip((5, 6), expected, strict=True) if written
    ]


def test_a_torn_tail_does_not_swallow_the_next_record(log: Path) -> None:
    assert _record(log)
    with log.open("ab") as handle:
        handle.write(b'{"schema":1,"time":"20')  # a short write from a full disk
    assert _record(log, duration_ms=77)
    if hasattr(os, "pread"):  # where the tail can be read in place, it is closed off
        lines = log.read_bytes().split(b"\n")
        assert json.loads(lines[-2])["duration_ms"] == 77.0
    assert [record.duration_ms for record in audit.last_records(5, path=log)] == [12.3, 77.0]


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="Windows never appends without the lock (its O_APPEND is a seek then a write): "
    "test_where_appends_need_the_lock_a_timeout_skips_the_record",
)
def test_without_the_lock_a_record_glued_to_a_torn_line_is_still_read(
    log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _record(log)
    with log.open("ab") as handle:
        handle.write(b'{"schema":1,"time":"20')
    # A lock that cannot be had: the record is appended as is, never dropped.
    monkeypatch.setattr(_store, "_acquire", lambda fd, exclusive, deadline=None: False)
    assert _record(log, duration_ms=77)
    assert log.read_bytes().count(b"\n") == 2
    assert [record.duration_ms for record in audit.last_records(5, path=log)] == [12.3, 77.0]


# --- Failures ----------------------------------------------------------------------------


def test_where_appends_need_the_lock_a_timeout_skips_the_record(
    log: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Windows: the C runtime's O_APPEND is a seek then a write, so an unlocked append
    # could overwrite another process's line. Losing one record beats corrupting two.
    assert _record(log)
    before = log.read_bytes()
    monkeypatch.setattr(_store, "_APPEND_NEEDS_LOCK", True)
    monkeypatch.setattr(_store, "_acquire", lambda fd, exclusive, deadline=None: False)
    assert not _record(log)
    assert log.read_bytes() == before
    assert "lock_timeout" in capsys.readouterr().err


@pytest.mark.skipif(not POSIX, reason="flock")
def test_a_stalled_lock_holder_costs_at_most_two_lock_waits(log: Path) -> None:
    import fcntl

    assert _record(log)
    assert _store.LOCK_WAIT_S <= 0.1  # a hook's whole p95 budget is 150 ms
    holder = os.open(log.parent / "audit.jsonl.lock", os.O_RDWR)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        started = time.monotonic()
        assert _record(log)  # POSIX O_APPEND is atomic: append without the lock
        assert time.monotonic() - started < 2 * _store.LOCK_WAIT_S + 0.5
    finally:
        os.close(holder)
    assert len(_lines(log)) == 2


def test_a_full_disk_returns_false_and_warns_once(
    log: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def full(fd: int, data: bytes) -> int:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(_store, "_os_write", full)
    assert not _record(log)
    assert not _record(log)
    err = capsys.readouterr().err
    assert err.count("\n") == 1
    assert "ENOSPC" in err and str(log.parent) not in err and TOKEN not in err


def test_a_short_write_returns_false(log: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def short(fd: int, data: bytes) -> int:
        return os.write(fd, data[:10])

    monkeypatch.setattr(_store, "_os_write", short)
    assert not _record(log)
    monkeypatch.undo()
    # The torn line is closed off, so the next record stands on its own line.
    assert _record(log, duration_ms=5)
    assert [record.duration_ms for record in audit.last_records(5, path=log)] == [5.0]


def _script(body: str) -> str:
    return textwrap.dedent(body)


def _run(script: str, *prefix: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*prefix, sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


_CHILD = """
    import sys
    from pathlib import Path
    from guardtrellis import audit
    from guardtrellis.engine import decide

    log = Path(sys.argv[1]) if len(sys.argv) > 1 else Path({log!r})
    decision = decide({text!r}, host="claude-code", event="PreToolUse", policy="agent-default")
    results = [
        audit.record(decision, host="claude-code", event="PreToolUse", policy="agent-default",
                     duration_ms=1, path=log)
        for _ in range(3)
    ]
    print(results)
"""


@pytest.mark.skipif(not POSIX, reason="RLIMIT_FSIZE")
def test_a_file_size_limit_fails_closed_without_killing_the_process(log: Path) -> None:
    pytest.importorskip("resource")
    assert _record(log)
    size = log.stat().st_size
    script = _script(
        f"""
        import resource, signal
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, ({size}, {size}))
        """
    ) + _script(_CHILD.format(log=str(log), text=SECRET_TEXT))
    result = _run(script)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "[False, False, False]"
    assert result.stderr.count("\n") == 1 and "EFBIG" in result.stderr
    assert TOKEN not in result.stderr + result.stdout and str(log.parent) not in result.stderr
    assert log.stat().st_size == size


def _without_privilege() -> tuple[str, ...]:
    """Run a child that cannot bypass file permissions, even when tests run as root."""
    if not ROOT:
        return ()
    setpriv = shutil.which("setpriv")
    if setpriv is None:
        pytest.skip("running as root without setpriv")
    return (setpriv, "--bounding-set=-dac_override,-dac_read_search,-fowner", "--")


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
def test_a_read_only_directory_fails_closed_with_one_stderr_line(log: Path) -> None:
    log.parent.mkdir(parents=True)
    log.parent.chmod(0o500)
    try:
        result = _run(_script(_CHILD.format(log=str(log), text=SECRET_TEXT)), *_without_privilege())
    finally:
        log.parent.chmod(0o700)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "[False, False, False]"
    assert result.stderr.count("\n") == 1 and "EACCES" in result.stderr
    assert TOKEN not in result.stderr and str(log.parent) not in result.stderr
    assert list(log.parent.iterdir()) == []


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
def test_a_read_only_directory_still_takes_appends_but_does_not_rotate(log: Path) -> None:
    assert _record(log, max_bytes=4096)
    line = log.stat().st_size
    while log.stat().st_size + 2 * line <= 4096:
        assert _record(log, max_bytes=4096)
    assert not (log.parent / "audit.jsonl.1").exists()
    before = len(_lines(log))
    log.parent.chmod(0o500)
    script = _script(_CHILD.format(log=str(log), text=SECRET_TEXT)).replace(
        "duration_ms=1, path=log)", "duration_ms=1, path=log, max_bytes=4096)"
    )
    try:
        result = _run(script, *_without_privilege())
    finally:
        log.parent.chmod(0o700)
    assert result.stdout.strip() == "[True, True, True]", result.stderr
    assert len(_lines(log)) == before + 3
    assert sorted(item.name for item in log.parent.iterdir()) == ["audit.jsonl", "audit.jsonl.lock"]


def test_a_symlinked_log_in_a_fresh_process_warns_once(log: Path) -> None:
    log.parent.mkdir(parents=True)
    (log.parent / "target").write_bytes(b"")
    _symlink(log, log.parent / "target")
    result = _run(_script(_CHILD.format(log=str(log), text=SECRET_TEXT)))
    assert result.stdout.strip() == "[False, False, False]"
    assert result.stderr.count("\n") == 1 and "symlink" in result.stderr
    assert (log.parent / "target").read_bytes() == b""


# --- Reader ------------------------------------------------------------------------------


def test_last_records_reads_across_rotated_files_oldest_first(log: Path) -> None:
    for index in range(120):
        assert _record(log, duration_ms=index, max_bytes=4096, backups=100)
    assert (log.parent / "audit.jsonl.2").exists()
    recent = audit.last_records(30, path=log)
    assert [record.duration_ms for record in recent] == [float(i) for i in range(90, 120)]
    assert all(isinstance(record, audit.AuditRecord) for record in recent)
    assert len(audit.last_records(1000, path=log)) == 120
    assert audit.last_records(0, path=log) == []


def test_counts_by_action_over_every_file(log: Path) -> None:
    for index in range(60):
        decision = _decision() if index % 3 == 0 else _decision("plain text")
        assert _record(log, decision, max_bytes=4096, backups=100)
    assert (log.parent / "audit.jsonl.1").exists()
    assert audit.counts_by_action(path=log) == {"block": 20, "allow": 40}


@pytest.mark.parametrize("appends_need_lock", [False, True], ids=["posix", "windows-path"])
def test_writers_are_not_blocked_while_a_reader_parses(
    log: Path, monkeypatch: pytest.MonkeyPatch, appends_need_lock: bool
) -> None:
    assert _record(log, max_bytes=4096, backups=100)
    line = log.stat().st_size
    for index in range(100):  # several full files, and the current one nearly full
        assert _record(log, max_bytes=4096, backups=100, duration_ms=index)
    while log.stat().st_size + line <= 4096:
        assert _record(log, max_bytes=4096, backups=100)
    rotated = len(list(log.parent.glob("audit.jsonl.*")))
    monkeypatch.setattr(_store, "_APPEND_NEEDS_LOCK", appends_need_lock)
    monkeypatch.setattr(_store, "LOCK_WAIT_S", 0.2)
    timings: list[float] = []
    real_parse = audit._parse

    def slow_parse(data: bytes) -> list[audit.AuditRecord]:
        # However long parsing takes, a hook recording meanwhile neither waits nor fails,
        # and still rotates the full log.
        if not timings:
            started = time.monotonic()
            assert _record(log, max_bytes=4096, backups=100, duration_ms=7777)
            timings.append(time.monotonic() - started)
        return real_parse(data)

    monkeypatch.setattr(audit, "_parse", slow_parse)
    counts = audit.counts_by_action(path=log)
    assert timings and timings[0] < 0.1
    # Windows cannot rename a file a reader has open: there the record goes to the full
    # file, and a later one rotates it.
    if not appends_need_lock and sys.platform != "win32":
        assert len(list(log.parent.glob("audit.jsonl.*"))) == rotated + 1
    assert sum(counts.values()) >= 100


def test_the_readers_never_count_a_file_twice_across_a_rotation(
    log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for index in range(40):
        assert _record(log, duration_ms=index, max_bytes=4096, backups=100)
    assert (log.parent / "audit.jsonl.1").exists()
    monkeypatch.setattr(_store, "LOCK_WAIT_S", 0.01)
    real_read = _store._read_tail
    extra = iter(range(1000, 2000))
    state = {"done": False}

    def read_then_rotate(fd: int) -> bytes:
        data = real_read(fd)
        if not state["done"]:
            # Between the reader's files, another hook fills the log and tries to rotate.
            state["done"] = True
            for _ in range(20):
                assert _record(log, duration_ms=next(extra), max_bytes=4096, backups=100)
        return data

    monkeypatch.setattr(_store, "_read_tail", read_then_rotate)
    counted = sum(audit.counts_by_action(path=log).values())
    state["done"] = False
    durations = [record.duration_ms for record in audit.last_records(10_000, path=log)]
    monkeypatch.undo()
    on_disk = len(_read_all(log))
    assert len(durations) == len(set(durations))  # no record read twice
    assert {float(index) for index in range(40)} <= set(durations)
    assert 40 <= counted <= on_disk


def test_the_reader_skips_malformed_and_foreign_lines(log: Path) -> None:
    assert _record(log)
    good = log.read_bytes()
    forged = json.loads(good)
    forged["text"] = TOKEN
    with log.open("ab") as handle:
        handle.write(b"not json\n\n[1,2]\n")
        handle.write(json.dumps(forged).encode() + b"\n")
        handle.write(json.dumps({**json.loads(good), "schema": 2}).encode() + b"\n")
        handle.write(json.dumps({**json.loads(good), "host": TOKEN + " x"}).encode() + b"\n")
    log.write_bytes(log.read_bytes() + good)
    records = audit.last_records(10, path=log)
    assert len(records) == 2
    assert audit.counts_by_action(path=log) == {"block": 2}


def test_the_reader_of_a_missing_log_is_empty(tmp_path: Path) -> None:
    missing = tmp_path / "nothing" / "audit.jsonl"
    assert audit.last_records(5, path=missing) == []
    assert audit.counts_by_action(path=missing) == {}
    assert not missing.parent.exists()


def test_the_reader_refuses_a_symlinked_log(log: Path) -> None:
    assert _record(log)
    real = log.with_name("real.jsonl")
    log.rename(real)
    _symlink(log, real)
    with pytest.raises(OSError):
        audit.last_records(5, path=log)
    with pytest.raises(OSError):
        audit.counts_by_action(path=log)


def test_public_api() -> None:
    assert set(audit.__all__) == {
        "DEFAULT_BACKUPS",
        "DEFAULT_MAX_BYTES",
        "FIELDS",
        "MAX_LINE_BYTES",
        "OUTCOMES",
        "SCHEMA_VERSION",
        "AuditRecord",
        "counts_by_action",
        "default_path",
        "last_records",
        "location_problem",
        "record",
    }
    for name in audit.__all__:
        assert hasattr(audit, name)
