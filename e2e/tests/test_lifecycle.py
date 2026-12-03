"""Install, uninstall and doctor, end to end, as docs/spec/hook-cli.md describes them.

Install adds only entries it owns ("only adds or replaces entries it owns ... and refuses
to overwrite anything else"), and uninstall "removes exactly what install wrote, leaving
the config byte-identical to before", also when a config with the user's own entries
existed. Doctor passes after install and warns after a tampered entry. Re-running install
is idempotent and puts back only GuardTrellis's own entries.

Canonical install (hook-cli.md): ``--policy`` applies to every entry and is recorded in the
install receipt; ``upgrade``, run from the binary at its new path, keeps the policy the
entries run only when every entry agrees with the receipt, and otherwise (an edited entry,
no receipt) refuses before writing anything, naming ``install --policy NAME``. Doctor warns
when the entries run ``audit``, when the receipt is missing, and when the two disagree. Each
policy is checked by what the installed hooks do (the decision table's outcome for that
policy), never by the text of an entry.
"""

from __future__ import annotations

import dataclasses
import json
import os
import sys

import pytest

from harness import lifecycle, payloads, scenario, spec
from harness.canaries import SHAPES
from harness.matrix import Scenario
from hosts import emulator, reference_path

HOSTS = ("claude-code", "codex", "copilot", "cursor")
SCOPES = ("user", "project")
pytestmark = pytest.mark.repo_guard

# A config the user already had, in each host's format, with entries GuardTrellis must keep
# and formatting (indentation, key order, non-ASCII) a rewrite would lose.
EXISTING = {
    "claude-code": (
        '{\n    "model": "opus",\n    "env": {"GREETING": "grüß dich"},\n    "hooks": {\n'
        '        "PreToolUse": [\n            {"matcher": "Bash", "hooks": [{"type": "command", '
        '"command": "echo user-hook"}]}\n        ]\n    }\n}\n'
    ),
    "codex": (
        '{"hooks": {"PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "echo user-hook"}]}]}}'
    ),
    "copilot": '{\n  "version": 1,\n  "hooks": {"preToolUse": [{"type": "command", "bash": "echo user-hook"}]}\n}\n',
    "cursor": '{"version":1,"hooks":{"beforeShellExecution":[{"command":"echo user-hook"}]}}\n',
}


def _existing_path(host: str, sandbox, scope: str):
    if host == "copilot":  # Copilot install writes a file of its own; the user's sits beside it
        return reference_path(host, sandbox, scope).with_name("mine.json")
    return reference_path(host, sandbox, scope)


def _commands(config: object) -> list[str]:
    found: list[str] = []
    if isinstance(config, dict):
        for key, value in config.items():
            if key in ("command", "bash") and isinstance(value, str):
                found.append(value)
            else:
                found += _commands(value)
    elif isinstance(config, list):
        for item in config:
            found += _commands(item)
    return found


def _record(record, name: str, ok: bool, note: str = "") -> None:
    record(kind="lifecycle", name=name, status="pass" if ok else "fail", note=note)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("host", HOSTS)
@pytest.mark.parametrize("existing", [False, True], ids=["fresh", "existing"])
def test_install_uninstall_round_trip(binary, sandbox, need, record, host: str, scope: str, existing: bool) -> None:
    need(f"install:{host}", "uninstall")
    if existing:
        sandbox.write(_existing_path(host, sandbox, scope), EXISTING[host])
    if host == "cursor" and scope == "project" and existing:
        sandbox.write(sandbox.project / ".cursorignore", "# mine\nbuild/\n")
    before = lifecycle.tree(sandbox)

    installed = lifecycle.safe_install(binary, sandbox, "install", host, "--scope", scope)
    assert installed.returncode == 0, installed.err[-400:]
    after_install = lifecycle.tree(sandbox)
    config_path = reference_path(host, sandbox, scope)
    config = json.loads(sandbox.safe_read_text(config_path))
    ours = [c for c in _commands(config) if f"hook {host}" in c]
    assert ours, "install wrote no GuardTrellis hook command"
    assert all(os.path.isabs(c.split()[0].strip("'\"")) for c in ours), "commands call the binary by absolute path"
    if existing:
        kept = sandbox.safe_read_text(_existing_path(host, sandbox, scope))
        assert "echo user-hook" in kept, "the user's own hook entry is gone"

    again = lifecycle.safe_install(binary, sandbox, "install", host, "--scope", scope)
    assert again.returncode == 0, again.err[-400:]
    assert lifecycle.diff(after_install, lifecycle.tree(sandbox)) == [], "a second install changed files"

    removed = lifecycle.safe_install(binary, sandbox, "uninstall", host, "--scope", scope)
    assert removed.returncode == 0, removed.err[-400:]
    assert lifecycle.diff(before, lifecycle.tree(sandbox)) == [], "uninstall did not restore the tree byte for byte"
    _record(record, f"round trip {host} {scope} {'existing' if existing else 'fresh'}", True)


def _user_entries(config: object) -> list[object]:
    """Every hook entry in ``config`` whose command is the user's (``echo user-hook...``)."""
    found: list[object] = []
    if isinstance(config, dict):
        if any(isinstance(v, str) and v.startswith("echo user-hook") for v in config.values()):
            found.append(config)
        for value in config.values():
            found += _user_entries(value)
    elif isinstance(config, list):
        for item in config:
            found += _user_entries(item)
    return found


@pytest.mark.parametrize("host", HOSTS)
def test_reinstall_replaces_only_guardtrellis_entries(binary, sandbox, need, host: str) -> None:
    """A changed GuardTrellis entry is put back by install; the user's own entry, edited by
    the user, is kept exactly: byte for byte where it has a file of its own (Copilot's
    ``mine.json``), entry for entry where it shares the host's config file."""
    need(f"install:{host}")
    user_path = _existing_path(host, sandbox, "project")
    sandbox.write(user_path, EXISTING[host])
    assert lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "project").returncode == 0
    config_path = reference_path(host, sandbox, "project")
    # The user edits their own entry, wherever it lives...
    user_text = sandbox.safe_read_text(user_path)
    assert "echo user-hook" in user_text, "install dropped the user's own entry"
    sandbox.write(user_path, user_text.replace("echo user-hook", "echo user-hook-edited-by-user"))
    # ...and an edit turns GuardTrellis's own entry to audit.
    pristine = sandbox.safe_read_text(config_path)
    tampered = pristine.replace("--protocol 1", "--protocol 1 --policy audit", 1)
    assert tampered != pristine
    sandbox.write(config_path, tampered)
    user_before = sandbox.safe_read_bytes(user_path)
    user_entries = _user_entries(json.loads(user_before))
    assert user_entries, "the user's edited entry is in the file"
    assert lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "project").returncode == 0
    assert "--policy audit" not in sandbox.safe_read_text(config_path), "install did not put its own entry back"
    if user_path != config_path:
        assert sandbox.safe_read_bytes(user_path) == user_before, "install changed the user's own file"
    else:
        assert _user_entries(json.loads(sandbox.safe_read_bytes(user_path))) == user_entries, (
            "install changed the user's entry"
        )


@pytest.mark.parametrize("host", HOSTS)
def test_dry_run_writes_nothing(binary, sandbox, need, host: str) -> None:
    need(f"install:{host}")
    before = lifecycle.tree(sandbox)
    files = sandbox.files()
    result = binary.run(["install", host, "--scope", "project", "--dry-run"], sandbox)
    assert result.returncode == 0
    assert result.stdout.strip(), "--dry-run prints the change"
    assert lifecycle.diff(before, lifecycle.tree(sandbox)) == []
    assert sandbox.written(files) == []


@pytest.mark.parametrize("host", HOSTS)
def test_install_refuses_a_config_it_cannot_parse(binary, sandbox, need, host: str) -> None:
    need(f"install:{host}")
    path = reference_path(host, sandbox, "project")
    sandbox.write(path, b'{"hooks": {"broken": [}\n')
    result = lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "project")
    assert result.returncode not in (0, None), "install refuses a config it cannot parse"
    assert sandbox.safe_read_bytes(path) == b'{"hooks": {"broken": [}\n'


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
@pytest.mark.parametrize("host", HOSTS)
def test_install_refuses_a_symlinked_config(binary, sandbox, need, host: str) -> None:
    need(f"install:{host}")
    # Both the link and its target are created here, inside the sandbox.
    target = sandbox.root / "elsewhere.json"
    sandbox.write(target, '{"hooks": {}}\n')
    path = reference_path(host, sandbox, "project")
    sandbox.symlink(path, target)
    result = lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "project")
    assert result.returncode not in (0, None), "install refuses to write through a link"
    assert sandbox.is_link(path) and sandbox.safe_read_text(target) == '{"hooks": {}}\n'


@pytest.mark.parametrize("host", HOSTS)
def test_installed_hooks_block_end_to_end(binary, sandbox, need, canaries, record, host: str) -> None:
    need(f"install:{host}", f"hook:{host}")
    assert lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "user").returncode == 0
    variant = next(v for v in payloads.variants(host) if v.surface == "tool args")
    case = Scenario(variant, "agent-default", "secret", "github_classic")
    canary = canaries.make("github_classic")
    event = scenario.build_event(case, canary, sandbox)
    before = sandbox.files()
    egress = emulator(host, sandbox).fire(event)
    judged = scenario.judge(case, canary, event, egress, sandbox.written(before), sandbox)
    _record(record, f"user-scope install blocks {variant.id}", not judged.problems, "; ".join(judged.problems))
    assert judged.problems == []


def _doctor_wrote(sandbox, files, installed: dict) -> list[str]:
    """What doctor itself changed: a file install wrote (the host config, the receipt), a
    new entry beside one of them (a backup, a temporary file), or anything naming
    GuardTrellis. Doctor asks the host CLI for its version, and a CLI may write its own
    state in a folder of its own when it starts (Codex's ~/.codex/tmp, Copilot's runtime
    cache): those are the host's, not doctor's."""
    changed = [p for p, data in installed.items() if not sandbox.exists(p) or sandbox.safe_read_bytes(p) != data]
    beside = {p.parent for p in installed}
    written = sandbox.written(files)
    ours = [
        p
        for p in written
        if (p.parent in beside and scenario._regular(p))  # noqa: SLF001
        or "guardtrellis" in p.relative_to(sandbox.root).as_posix().lower()
    ]
    return sorted(str(p.relative_to(sandbox.root)) for p in {*changed, *ours})


def _doctor(binary, sandbox, host: str):
    result = binary.run(["doctor", "--host", host, "--json"], sandbox)
    return result, result.json_object()


def remove_hooks(host: str, sandbox) -> None:
    """Remove the user-scope hooks behind install's back (an edit after a run: confined)."""
    path = reference_path(host, sandbox, "user")
    if host == "copilot":
        sandbox.remove(path)
    else:
        sandbox.write(path, '{"hooks": {}}\n' if host != "cursor" else '{"version": 1, "hooks": {}}\n')


def _tamper(host: str, sandbox) -> None:
    path = reference_path(host, sandbox, "user")
    config = json.loads(sandbox.safe_read_text(path))
    text = json.dumps(config)
    # Point GuardTrellis's prompt or first entry at a different policy: an edit after install.
    text = text.replace("--protocol 1", "--protocol 1 --policy audit", 1)
    sandbox.write(path, text)


@pytest.mark.parametrize("host", HOSTS)
def test_doctor_passes_after_install_and_warns_after_tampering(binary, sandbox, need, record, host: str) -> None:
    need(f"install:{host}", "doctor")
    files = sandbox.files()
    assert lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "user").returncode == 0
    installed = {p: sandbox.safe_read_bytes(p) for p in sandbox.written(files) if scenario._regular(p)}  # noqa: SLF001
    files = sandbox.files()
    result, report = _doctor(binary, sandbox, host)
    assert result.returncode == 0 and report is not None and report.get("ok") is True, result.text[-600:]
    assert _doctor_wrote(sandbox, files, installed) == [], "doctor is read-only"
    _tamper(host, sandbox)
    result, report = _doctor(binary, sandbox, host)
    assert result.returncode == 1 and report is not None and report.get("ok") is False
    failing = [c for c in report.get("checks", []) if not c.get("ok")]
    assert failing and all(c.get("fix") for c in failing), "every warning names a fix"
    _record(record, f"doctor detects tampering on {host}", True)


@pytest.mark.parametrize("host", HOSTS)
def test_doctor_warns_when_hooks_are_removed_behind_its_back(binary, sandbox, need, host: str) -> None:
    need(f"install:{host}", "doctor")
    assert lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "user").returncode == 0
    remove_hooks(host, sandbox)
    result, report = _doctor(binary, sandbox, host)
    assert result.returncode == 1 and report is not None and report.get("ok") is False


@pytest.mark.managed_scope
@pytest.mark.parametrize("host", ("claude-code", "codex", "cursor"))
def test_managed_scope_round_trip(binary, sandbox, need, host: str) -> None:
    need(f"install:{host}", "uninstall")
    path = {
        "claude-code": "/etc/claude-code/managed-settings.json",
        "codex": "/etc/codex/hooks.json",
        "cursor": "/etc/cursor/hooks.json",
    }[host]
    if sys.platform != "linux":
        pytest.skip("managed paths are checked on Linux runners")
    from pathlib import Path

    managed = Path(path)  # a system path, on a disposable machine, unconfined only
    before = managed.read_bytes() if managed.exists() else None  # fs-ok: managed scope, never a sandbox
    assert lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "managed").returncode == 0
    assert managed.exists()
    assert lifecycle.safe_install(binary, sandbox, "uninstall", host, "--scope", "managed").returncode == 0
    assert (managed.read_bytes() if managed.exists() else None) == before  # fs-ok: managed scope


@pytest.mark.managed_scope
def test_copilot_managed_scope_writes_nothing_on_a_dry_run(binary, sandbox, need, record) -> None:
    """host-capabilities.md says `install copilot --scope user|managed` targets Copilot's
    policy-managed locations but documents no such location; until it does, only the dry
    run is exercised, and it must write nothing whether it plans a change or refuses."""
    need("install:copilot")
    files = sandbox.files()
    result = binary.run(["install", "copilot", "--scope", "managed", "--dry-run"], sandbox)
    assert sandbox.written(files) == []
    record(
        kind="lifecycle",
        name="copilot managed scope (dry run)",
        status="pass",
        note=f"exit {result.returncode}; spec gap: no documented managed location for Copilot",
    )


# --- Canonical install, the receipt and upgrade ------------------------------------------


def _tool_args(host: str) -> payloads.Variant:
    return next(v for v in payloads.variants(host) if v.surface == "tool args")


def _enforces(binary, sandbox, canaries, host: str, policy: str, shape: str) -> scenario.Judgement:
    """Fire a canary of ``shape`` on the host's tool-args event through the installed user
    config, judged against ``policy``'s row of the decision table."""
    variant = _tool_args(host)
    cls = next(c for c, s in SHAPES.items() if shape in s)
    case = Scenario(variant, policy, cls, shape)
    canary = canaries.make(shape)
    event = scenario.build_event(case, canary, sandbox)
    before = sandbox.files()
    egress = emulator(host, sandbox).fire(event)
    return scenario.judge(case, canary, event, egress, sandbox.written(before), sandbox)


def _moved_binary(binary, sandbox, name: str):
    """The binary under test copied to a new path in the sandbox, as after a new version is
    installed elsewhere. Only a script (a console script) can be copied alone."""
    source = binary.argv[0]
    if len(binary.argv) != 1 or not open(source, "rb").read(2) == b"#!":  # fs-ok: the binary under test, read only
        pytest.skip("upgrade needs a binary that can be copied on its own (a console script)")
    copy = sandbox.root / name / "guardtrellis"
    sandbox.safe_mkdir(copy.parent)
    sandbox.write(copy, open(source, "rb").read(), mode=0o755)  # fs-ok: the binary under test, read only
    return dataclasses.replace(binary, argv=[str(copy)], label=f"{binary.label} (copied to {name})")


def _receipts(binary, sandbox, host: str) -> list:
    """What `install` writes besides the host's config: its receipt."""
    files = sandbox.files()
    assert (
        lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "user", "--policy", "privacy").returncode
        == 0
    )
    config = reference_path(host, sandbox, "user")
    return [p for p in sandbox.written(files) if p != config and scenario._regular(p)]  # noqa: SLF001


def _failing(report) -> list[dict]:
    return [c for c in (report or {}).get("checks", []) if not c.get("ok") and not c.get("info")]


@pytest.mark.parametrize("host", HOSTS)
def test_install_policy_is_what_every_entry_runs(binary, sandbox, need, canaries, record, host: str) -> None:
    """``install --policy privacy``: personal data in a tool call, which the default policy
    lets through, is blocked; doctor passes (the receipt agrees)."""
    need(f"install:{host}", f"hook:{host}", "doctor")
    assert spec.expect(host, _tool_args(host).event_key, "privacy", ["pii"]).protected
    assert not spec.expect(host, _tool_args(host).event_key, "agent-default", ["pii"]).protected
    installed = lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "user", "--policy", "privacy")
    assert installed.returncode == 0, installed.err[-400:]
    judged = _enforces(binary, sandbox, canaries, host, "privacy", "email")
    result, report = _doctor(binary, sandbox, host)
    ok = not judged.problems and result.returncode == 0
    _record(record, f"install --policy privacy runs privacy on {host}", ok, "; ".join(judged.problems[:2]))
    assert judged.problems == []
    assert result.returncode == 0 and report is not None and report.get("ok") is True, _failing(report)


@pytest.mark.parametrize("host", HOSTS)
def test_install_policy_audit_never_blocks_and_doctor_warns(binary, sandbox, need, canaries, record, host: str) -> None:
    need(f"install:{host}", f"hook:{host}", "doctor")
    installed = lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "user", "--policy", "audit")
    assert installed.returncode == 0, installed.err[-400:]
    judged = _enforces(binary, sandbox, canaries, host, "audit", "github_classic")
    assert judged.expectation.action in ("warn", "log")
    result, report = _doctor(binary, sandbox, host)
    failing = _failing(report)
    names_fix = any("install" in str(c.get("fix")) and "--scope user" in str(c.get("fix")) for c in failing)
    _record(record, f"install --policy audit on {host}: never blocks, doctor warns", not judged.problems and names_fix)
    assert judged.problems == []
    assert result.returncode == 1 and report is not None and report.get("ok") is False
    assert names_fix, f"no warning names a reinstall for the user scope: {failing}"


@pytest.mark.parametrize("host", HOSTS)
def test_upgrade_after_the_binary_moved_keeps_the_policy(binary, sandbox, need, canaries, record, host: str) -> None:
    need(f"install:{host}", f"hook:{host}", "doctor", "upgrade")
    old = _moved_binary(binary, sandbox, "old")
    new = _moved_binary(binary, sandbox, "new")
    assert (
        lifecycle.safe_install(old, sandbox, "install", host, "--scope", "user", "--policy", "privacy").returncode == 0
    )
    upgraded = lifecycle.safe_install(new, sandbox, "upgrade", host)
    assert upgraded.returncode == 0, upgraded.err[-400:]
    text = sandbox.safe_read_text(reference_path(host, sandbox, "user"))
    assert new.argv[0] in text and old.argv[0] not in text, "the entries do not call the running binary"
    judged = _enforces(new, sandbox, canaries, host, "privacy", "email")
    result, report = _doctor(new, sandbox, host)
    _record(record, f"upgrade keeps privacy on {host}", not judged.problems and result.returncode == 0)
    assert judged.problems == [], "upgrade did not keep the policy the entries ran"
    assert result.returncode == 0, _failing(report)


@pytest.mark.parametrize("host", HOSTS)
def test_upgrade_refuses_entries_that_disagree_with_the_receipt(binary, sandbox, need, record, host: str) -> None:
    need(f"install:{host}", "doctor", "upgrade")
    assert (
        lifecycle.safe_install(binary, sandbox, "install", host, "--scope", "user", "--policy", "privacy").returncode
        == 0
    )
    path = reference_path(host, sandbox, "user")
    edited = sandbox.safe_read_text(path).replace("privacy", "audit", 1)
    sandbox.write(path, edited)
    files = sandbox.files()
    refused = binary.run(["upgrade", host], sandbox)
    said = refused.err + refused.text
    _record(record, f"upgrade refuses edited entries on {host}", refused.returncode != 0)
    assert refused.returncode != 0, "upgrade went ahead though an entry was edited"
    assert "install" in said and "--policy" in said, "the refusal does not name install --policy"
    assert sandbox.safe_read_text(path) == edited and sandbox.written(files) == [], "upgrade wrote before refusing"
    assert _doctor(binary, sandbox, host)[0].returncode == 1


@pytest.mark.parametrize("host", HOSTS)
def test_upgrade_and_doctor_without_a_receipt(binary, sandbox, need, record, host: str) -> None:
    need(f"install:{host}", "doctor", "upgrade")
    receipts = _receipts(binary, sandbox, host)
    assert receipts, "install wrote no receipt beside the host config"
    for path in receipts:
        sandbox.remove(path)
    path = reference_path(host, sandbox, "user")
    before = sandbox.safe_read_text(path)
    refused = binary.run(["upgrade", host], sandbox)
    said = refused.err + refused.text
    result, report = _doctor(binary, sandbox, host)
    ok = refused.returncode != 0 and result.returncode == 1
    _record(record, f"no receipt: upgrade refuses and doctor warns on {host}", ok)
    assert refused.returncode != 0 and "install" in said and "--policy" in said, said[-400:]
    assert sandbox.safe_read_text(path) == before
    assert result.returncode == 1 and report is not None and report.get("ok") is False
