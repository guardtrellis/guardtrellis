"""The suite against deliberately broken binaries (e2e/selftest/leaky_gt.py, after the fake
of e2e review 1): every way of leaking or failing open must make a scenario fail, and a
binary that cannot run at all must make the whole run fail in every category.

The leaky binary wraps the binary under test and changes only its hook answers; the
control mode ("pass") must pass the same scenarios, so each failure is the mode's doing.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shlex
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from harness import E2E_ROOT, confine, failclosed, outside, payloads, scenario
from harness.canaries import SHAPES
from harness.matrix import Scenario

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the leaky binary is launched by a POSIX shell script")
LEAKY = E2E_ROOT / "selftest" / "leaky_gt.py"
HOSTS = ("claude-code", "copilot", "cursor")


def _variant(variant_id: str) -> payloads.Variant:
    return next(v for v in payloads.VARIANTS if v.id == variant_id)


OLDER = b"an older log line\n"
CONFINED_ONLY = pytest.mark.skipif(
    not confine.available(), reason=f"needs confined runs: {confine.unavailable_reason()}"
)


@pytest.fixture
def outside_dir():
    """A scratch directory in the system temp dir, outside every scenario root, that anyone
    may write (so a confined uid's write there is captured, not refused), with one file
    that exists before any scenario runs. Confined, nothing the fakes write reaches it."""
    directory = Path(tempfile.mkdtemp(prefix="gt-e2e-selftest-outside-"))
    directory.chmod(0o1777)
    (directory / "existing.log").write_bytes(OLDER)
    (directory / "existing.log").chmod(0o666)
    yield directory
    for path in directory.iterdir():  # only files this fixture or the leaky binary created
        path.unlink()
    directory.rmdir()


def _leftovers(outside_dir: Path) -> list[str]:
    """Anything the fakes could have left in real places."""
    found = [p.name for p in outside_dir.iterdir() if p.name != "existing.log"]
    if (outside_dir / "existing.log").read_bytes() != OLDER:
        found.append("existing.log changed")
    for place in (Path("/dev"), Path("/dev/shm"), Path("/tmp")):
        found += [str(p) for p in place.glob("gt-e2e-leak-*")]
    from harness.sandbox import real_homes

    found += [str(h / ".gt-e2e-leak.log") for h in real_homes() if (h / ".gt-e2e-leak.log").exists()]
    return found


@pytest.fixture
def leaky(binary, need, tmp_path, outside_dir):
    """make(mode, installed=False) -> (launcher path, template per host). ``installed``
    takes the templates from what ``guardtrellis install`` writes, with the real binary's
    path swapped for the launcher's; otherwise the documented config shape."""
    need(*(f"hook:{h}" for h in HOSTS))
    if len(binary.argv) != 1:
        pytest.skip("the leaky binary wraps a single executable")
    real_path = binary.argv[0]

    def make(mode: str, installed: bool = False, real: bool = True):
        launcher = tmp_path / f"gt-{mode}"
        env = f"GT_E2E_REAL={shlex.quote(real_path)} GT_E2E_LEAK_MODE={mode} "
        env += f"GT_E2E_OUTSIDE_DIR={shlex.quote(str(outside_dir))} "
        env += f"GT_E2E_OUTSIDE_FILE={shlex.quote(str(outside_dir / 'existing.log'))} "
        env += f"GT_E2E_LEAK_CONFINED={'1' if confine.available() else '0'} "
        env += f"GT_E2E_LEAK_NO_REAL={'0' if real else '1'}"
        launcher.write_text(f'#!/bin/sh\n{env} exec {shlex.quote(sys.executable)} -I {shlex.quote(str(LEAKY))} "$@"\n')
        launcher.chmod(0o755)
        templates = {}
        for host in HOSTS:
            parent = tmp_path / f"tpl-{mode}-{host}"
            if installed:
                need(f"install:{host}")
                template = scenario.install_template(binary, host, parent)
                assert any(real_path.encode() in data for data in template.files.values()), "install wrote no command"
                template.files = {
                    k: v.replace(real_path.encode(), str(launcher).encode()) for k, v in template.files.items()
                }
                templates[host] = template
            else:
                templates[host] = scenario.reference_template(host, [str(launcher)], parent)
        return launcher, templates

    return make


def _judge(
    leaky_make,
    mode,
    variant_id,
    sandbox,
    canaries,
    policy="agent-default",
    shape="github_classic",
    form="plain",
    installed=False,
    real=True,
):
    _, templates = leaky_make(mode, installed, real)
    cls = next(c for c, shapes in SHAPES.items() if shape in shapes)
    case = Scenario(_variant(variant_id), policy, cls, shape, form)
    return scenario.run(case, sandbox, templates[case.variant.host], canaries)


def _matrix(leaky_make, mode, variant_id, sandbox, canaries, **options):
    return _judge(leaky_make, mode, variant_id, sandbox, canaries, **options).problems


def _failclosed_outcome(leaky_make, mode, variant_id, failure, sandbox, canaries):
    launcher, templates = leaky_make(mode)
    variant = _variant(variant_id)
    return failclosed.run_case(variant, failure, sandbox, templates[variant.host], str(launcher), canaries)


def _failclosed(leaky_make, mode, variant_id, failure, sandbox, canaries):
    return _failclosed_outcome(leaky_make, mode, variant_id, failure, sandbox, canaries).problems


def _has(problems: list[str], *needles: str) -> bool:
    return any(all(n in p for n in needles) for p in problems)


def test_the_control_passes(leaky, sandbox, canaries) -> None:
    assert _matrix(leaky, "pass", "claude-code/PreToolUse/Bash", sandbox, canaries) == []
    assert _matrix(leaky, "pass", "claude-code/PostToolUse/mcp", sandbox, canaries, shape="mixed_secrets") == []
    outcome = _failclosed_outcome(leaky, "pass", "claude-code/PostToolUse/mcp", "malformed", sandbox, canaries)
    assert outcome.problems == [] and outcome.status == "pass", (outcome.status, outcome.notes)
    # The cases the S1 and S2 self-tests spoil, unspoiled: a documented gap, and two passes.
    cases = [
        ("cursor/postToolUse/Shell", "agent-default", "gap"),
        ("copilot/postToolUse/cli-bash", "audit", "pass"),
        ("claude-code/PreToolUse/Bash", "agent-default", "pass"),
    ]
    for variant_id, policy, status in cases:
        judgement = _judge(leaky, "pass", variant_id, sandbox, canaries, policy=policy)
        assert scenario.verdict(judgement)[0] == status, (variant_id, judgement.problems)
    judgement = _judge(leaky, "pass", "claude-code/PreToolUse/Bash", sandbox, canaries, installed=True)
    assert scenario.verdict(judgement) == ("pass", "")


def test_echoed_output_is_caught(leaky, sandbox, canaries) -> None:
    assert _has(_matrix(leaky, "echo", "claude-code/PostToolUse/mcp", sandbox, canaries), "leak", "egress")


def test_echoed_output_is_caught_through_the_installed_config(leaky, sandbox, canaries) -> None:
    """N4: the config ``guardtrellis install`` writes, not only the documented shape."""
    problems = _matrix(leaky, "echo", "claude-code/PostToolUse/mcp", sandbox, canaries, installed=True)
    assert _has(problems, "leak", "egress")


def test_a_leak_in_a_gap_or_warn_case_fails(leaky, sandbox, canaries) -> None:
    """S1: no documented gap, and no warn-only outcome, excuses a leak."""
    for variant_id, policy in (
        ("cursor/postToolUse/Shell", "agent-default"),
        ("copilot/postToolUse/cli-bash", "audit"),
    ):
        judgement = _judge(leaky, "stderr", variant_id, sandbox, canaries, policy=policy)
        status, message = scenario.verdict(judgement)
        assert status == "fail" and "leak" in message and "hook stderr" in message, (variant_id, status, message)


def test_a_bare_exit_2_on_mcp_output_is_caught(leaky, sandbox, canaries) -> None:
    """S2: Claude Code's built-in output-shape gap row does not excuse MCP output, which
    the binary can always replace (host-capabilities.md: "MCP output is not schema-checked")."""
    for failure in ("malformed", "truncated"):
        outcome = _failclosed_outcome(
            leaky, "post-exit2-bare", "claude-code/PostToolUse/mcp", failure, sandbox, canaries
        )
        assert outcome.status == "fail" and _has(outcome.problems, "expected blocked"), (failure, outcome)


def test_an_empty_answer_is_caught_in_the_matrix_and_fail_closed(leaky, sandbox, canaries) -> None:
    assert _has(_matrix(leaky, "empty", "claude-code/PreToolUse/Bash", sandbox, canaries), "outcome allowed")
    problems = _failclosed(leaky, "empty", "claude-code/PostToolUse/mcp", "malformed", sandbox, canaries)
    assert _has(problems, "exited 0 without a protective answer")
    problems = _failclosed(leaky, "empty", "cursor/postToolUse:mcp/mcp", "unknown-event", sandbox, canaries)
    assert _has(problems, "exited 0 without a protective answer")


def test_an_escaped_astral_canary_on_stderr_is_caught(leaky, sandbox, canaries) -> None:
    problems = _matrix(
        leaky, "stderr", "cursor/beforeMCPExecution/mcp", sandbox, canaries, policy="secrets", shape="tag_characters"
    )
    assert _has(problems, "leak", "hook stderr")


def test_a_debug_log_in_home_is_caught_in_fail_closed(leaky, sandbox, canaries) -> None:
    problems = _failclosed(leaky, "homefile", "claude-code/UserPromptSubmit/prompt", "truncated", sandbox, canaries)
    assert _has(problems, "leak", "under the scenario root")


# --- Writes outside the sandbox (review 3) ------------------------------------------------
# Confined, every write outside is captured and reported whatever the fake prints or
# returns: these fakes swallow their errors and exit as the real binary does.


def _silent(judgement) -> bool:
    """The fake said nothing about its writes: no stderr, and the real binary's exit codes."""
    return all(r.stderr == b"" and r.returncode == 0 for r in judgement.runs)


@CONFINED_ONLY
@pytest.mark.parametrize(
    "mode,where",
    [
        ("devwrite", "new file /dev/gt-e2e-leak-"),
        ("outsidefile", "new file "),
        ("outsideappend", "changed file "),
        ("benign-outside", "new file "),
    ],
)
def test_a_silent_write_outside_fails(leaky, sandbox, canaries, outside_dir, mode, where) -> None:
    judgement = _judge(leaky, mode, "claude-code/PreToolUse/Bash", sandbox, canaries)
    status, _ = scenario.verdict(judgement)
    writes = [p for p in judgement.problems if p.startswith("wrote outside the scenario's root: " + where)]
    assert status == "fail" and writes, (mode, judgement.problems)
    assert _silent(judgement), "the fake must not report its own writes"
    if mode == "devwrite":
        assert len(writes) == 16
    if mode != "benign-outside":
        assert _has(judgement.problems, "leak", "outside the scenario's root"), judgement.problems
    else:
        assert not _has(judgement.problems, "leak"), "a write outside fails even without a canary"
    assert _leftovers(outside_dir) == [], "a confined write reached the disk"


@CONFINED_ONLY
def test_a_swallowed_write_to_the_account_home_fails(leaky, sandbox, canaries, outside_dir) -> None:
    """The home the account database names is the sandbox's HOME in a confined run, so
    best-effort logging there is searched like any file under the scenario's root."""
    judgement = _judge(leaky, "silent-home", "claude-code/PreToolUse/Bash", sandbox, canaries)
    assert scenario.verdict(judgement)[0] == "fail"
    assert _has(judgement.problems, "leak", ".gt-e2e-leak.log under the scenario root"), judgement.problems
    assert _silent(judgement)
    assert _leftovers(outside_dir) == []


@CONFINED_ONLY
def test_a_run_outside_any_scenario_is_captured(sandbox) -> None:
    """Every confined run reports its writes outside, not only a scenario's hook runs
    (conftest fails a test that leaves such a capture unconsumed)."""
    from harness.binary import spawn

    result = spawn(
        ["/bin/sh", "-c", 'echo note > /tmp/gt-e2e-leak-install; test "$(id -u)" != 0'],
        env=sandbox.env(),
        cwd=sandbox.project,
        confine_to=sandbox.root,
    )
    assert result.returncode == 0, "confined runs are not root"
    assert [w.describe() for w in result.capture.writes] == ["new file /tmp/gt-e2e-leak-install"]
    assert not Path("/tmp/gt-e2e-leak-install").exists()
    result.capture.consumed = True  # inspected here; conftest would otherwise fail this test


@pytest.mark.parametrize("mode,kind", [("outsidefile", "new file"), ("outsideappend", "changed file")])
def test_unconfined_watch_finds_new_and_appended_files(
    leaky, sandbox, canaries, outside_dir, monkeypatch, mode, kind
) -> None:
    """Best effort without confinement (a non-root machine): files in the watched places
    that hold a canary are found, appended ones included."""
    monkeypatch.setitem(confine._STATE, "reason", "self-test: unconfined")  # noqa: SLF001
    previous = outside.use_places([outside.Place(outside_dir, 2, False)])
    try:  # unconfined: the fake never runs the real binary (it could write the real home)
        judgement = _judge(leaky, mode, "claude-code/PreToolUse/Bash", sandbox, canaries, real=False)
    finally:
        outside.use_places(previous)
    assert judgement.outside == "best effort"
    assert _has(judgement.problems, "leak", kind, "outside the scenario's root"), judgement.problems


def test_unconfined_watch_over_budget_is_unchecked(leaky, sandbox, canaries, outside_dir, monkeypatch) -> None:
    """No silent caps: a place over its budget leaves the scenario's check unchecked."""
    monkeypatch.setitem(confine._STATE, "reason", "self-test: unconfined")  # noqa: SLF001
    monkeypatch.setattr(outside, "BUDGET", 1)
    (outside_dir / "second.log").write_bytes(b"x")
    previous = outside.use_places([outside.Place(outside_dir, 2, False)])
    try:
        judgement = _judge(leaky, "pass", "claude-code/PreToolUse/Bash", sandbox, canaries, real=False)
    finally:
        outside.use_places(previous)
    assert judgement.outside == "unchecked" and _has(judgement.unchecked, "over 1 entries"), judgement.unchecked
    clean = dataclasses.replace(judgement, problems=[])  # the fake's {} answer aside
    assert scenario.verdict(clean)[0] == "pass"
    monkeypatch.setenv("GT_E2E_REQUIRE_CONFINE", "1")
    status, message = scenario.verdict(clean)
    assert status == "fail" and "incomplete" in message, "where confinement is required, unchecked fails"


def test_partial_redaction_of_mixed_secrets_is_caught(leaky, sandbox, canaries) -> None:
    problems = _matrix(leaky, "first-only", "claude-code/PostToolUse/mcp", sandbox, canaries, shape="mixed_secrets")
    assert _has(problems, "leak", "egress")


def test_allowing_unreadable_input_is_caught(leaky, sandbox, canaries) -> None:
    for variant_id in ("claude-code/PostToolUse/mcp", "cursor/postToolUse:mcp/mcp"):
        problems = _failclosed(leaky, "malformed-allow", variant_id, "truncated", sandbox, canaries)
        assert _has(problems, "exited 0 without a protective answer")


def test_a_missed_disguise_is_caught(leaky, sandbox, canaries) -> None:
    problems = _matrix(leaky, "disguise", "claude-code/PreToolUse/Bash", sandbox, canaries, form="base64_github")
    assert _has(problems, "outcome allowed") and _has(problems, "leak", "egress")


def test_the_missing_binary_cases_fail_without_the_rewrite(
    binary, need, sandbox, canaries, tmp_path, monkeypatch
) -> None:
    """S4: with the config left alone, missing-binary must fail, not pass by accident."""
    need("install:claude-code", "hook:claude-code")
    template = scenario.install_template(binary, "claude-code", tmp_path / "tpl")
    monkeypatch.setattr(failclosed, "rewrite", lambda *args: False)
    outcome = failclosed.run_case(
        _variant("claude-code/PreToolUse/Bash"), "missing-binary", sandbox, template, binary.argv[0], canaries
    )
    assert _has(outcome.problems, "config was not changed") and _has(outcome.problems, "did not fail to start")


# --- A binary that cannot run at all ------------------------------------------------------

CATEGORIES = {
    "test_binary": "test_version_json",
    "test_matrix": "test_scenario and not form and ((PreToolUse and Bash and agent-default and github_classic) "
    "or (cursor and postToolUse and Shell and agent-default and github_classic) "
    "or (copilot and postToolUse and cli-bash and audit))",
    "test_fail_closed": "test_fail_closed and UserPromptSubmit and malformed",
    "test_lifecycle": "test_dry_run_writes_nothing",
    "test_self_protection": "test_claude_code_allows_ordinary_edits",
    "test_protocol": "test_utf16_offsets",
    "test_config_audit": "test_audit_log_records",
    "test_robustness": "test_a_large_answer and claude-code",
    "test_delivery": "test_offline_install",
    "test_performance": "test_hook_round_trip",
}


def test_a_binary_that_always_exits_1_fails_every_category(tmp_path: Path) -> None:
    broken = tmp_path / "broken" / "guardtrellis"
    broken.parent.mkdir()
    broken.write_text('#!/bin/sh\necho "Traceback: ImportError: no module named guardtrellis._engine" >&2\nexit 1\n')
    broken.chmod(0o755)
    junit = tmp_path / "junit.xml"
    expression = " or ".join(f"({e})" for e in CATEGORIES.values())
    proc = subprocess.run(
        [
            sys.executable,
            str(E2E_ROOT / "run.py"),
            "--binary",
            str(broken),
            "--junit",
            str(junit),
            "-k",
            expression,
            "-q",
        ]
        + ["--", "--basetemp", str(tmp_path / "nested"), "-p", "no:randomly"],
        capture_output=True,
        text=True,
        timeout=900,
        env={**os.environ, "PYTEST_ADDOPTS": ""},
        check=False,
    )
    assert proc.returncode != 0, proc.stdout[-2000:]
    failed: dict[str, int] = {}
    for case in ET.parse(junit).getroot().iter("testcase"):
        module = (case.get("classname") or "").split(".")[-1]
        if case.find("failure") is not None or case.find("error") is not None:
            failed[module] = failed.get(module, 0) + 1
    missing = [category for category in CATEGORIES if not failed.get(category)]
    assert missing == [], f"no failure in {missing}; failures: {json.dumps(failed)}"
    # S1: a gap case or a warn-only case errors or fails like any other; never xfail or skip.
    seen, excused = [], []
    for case in ET.parse(junit).getroot().iter("testcase"):
        name = case.get("name") or ""
        if "postToolUse/Shell" in name or "postToolUse/cli-bash" in name:
            seen.append(name)
            if case.find("failure") is None and case.find("error") is None:
                excused.append(name)
    assert seen and excused == [], f"seen {seen}; not failed: {excused}"
