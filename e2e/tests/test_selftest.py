"""The suite against deliberately broken binaries (e2e/selftest/leaky_gt.py, after the fake
of e2e review 1): every way of leaking or failing open must make a scenario fail, and a
binary that cannot run at all must make the whole run fail in every category.

The leaky binary wraps the binary under test and changes only its hook answers; the
control mode ("pass") must pass the same scenarios, so each failure is the mode's doing.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from harness import E2E_ROOT, failclosed, outside, payloads, scenario
from harness import binary as binary_module
from harness.canaries import SHAPES
from harness.matrix import Scenario

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the leaky binary is launched by a POSIX shell script")
LEAKY = E2E_ROOT / "selftest" / "leaky_gt.py"
HOSTS = ("claude-code", "copilot", "cursor")


def _variant(variant_id: str) -> payloads.Variant:
    return next(v for v in payloads.VARIANTS if v.id == variant_id)


@pytest.fixture
def outside_dir():
    """A directory in the system temp dir, outside every scenario root, with one file that
    exists before any scenario runs."""
    directory = Path(tempfile.mkdtemp(prefix="gt-e2e-selftest-outside-"))
    (directory / "existing.log").write_bytes(b"an older log line\n")
    yield directory
    for path in directory.iterdir():  # only files this fixture or the leaky binary created
        path.unlink()
    directory.rmdir()


@pytest.fixture
def leaky(binary, need, tmp_path, outside_dir):
    """make(mode, installed=False) -> (launcher path, template per host). ``installed``
    takes the templates from what ``guardtrellis install`` writes, with the real binary's
    path swapped for the launcher's; otherwise the documented config shape."""
    need(*(f"hook:{h}" for h in HOSTS))
    if len(binary.argv) != 1:
        pytest.skip("the leaky binary wraps a single executable")
    real = binary.argv[0]

    def make(mode: str, installed: bool = False):
        launcher = tmp_path / f"gt-{mode}"
        env = f"GT_E2E_REAL={shlex.quote(real)} GT_E2E_LEAK_MODE={mode} "
        env += f"GT_E2E_OUTSIDE_DIR={shlex.quote(str(outside_dir))} "
        env += f"GT_E2E_OUTSIDE_FILE={shlex.quote(str(outside_dir / 'existing.log'))}"
        launcher.write_text(f'#!/bin/sh\n{env} exec {shlex.quote(sys.executable)} -I {shlex.quote(str(LEAKY))} "$@"\n')
        launcher.chmod(0o755)
        templates = {}
        for host in HOSTS:
            parent = tmp_path / f"tpl-{mode}-{host}"
            if installed:
                need(f"install:{host}")
                template = scenario.install_template(binary, host, parent)
                assert any(real.encode() in data for data in template.files.values()), "install wrote no command"
                template.files = {
                    k: v.replace(real.encode(), str(launcher).encode()) for k, v in template.files.items()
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
):
    _, templates = leaky_make(mode, installed)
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


def test_a_file_in_the_system_temp_dir_is_caught(leaky, sandbox, canaries) -> None:
    """Confined (Linux, as root) the write itself fails the scenario; unconfined the file is
    searched."""
    problems = _matrix(leaky, "outsidefile", "claude-code/PreToolUse/Bash", sandbox, canaries)
    if binary_module.confinement_available():
        assert _has(problems, "tried to write outside the scenario's root"), problems
    else:
        assert _has(problems, "leak", "outside the scenario root"), problems


@pytest.mark.parametrize("mode", ["outsidefile", "outsideappend"])
def test_writes_outside_are_found_by_the_snapshot(leaky, sandbox, canaries, outside_dir, monkeypatch, mode) -> None:
    """S4: unconfined (a CI runner's user), a new file and a file appended in place are both
    found, whatever happens to the directory's mtime."""
    monkeypatch.setattr(binary_module, "_CONFINE", False)
    previous = outside.use(outside.TempWatch(roots=[(outside_dir, 2)], snapshot=True))
    try:
        problems = _matrix(leaky, mode, "claude-code/PreToolUse/Bash", sandbox, canaries)
    finally:
        outside.use(previous)
    assert _has(problems, "leak", "outside the scenario root"), problems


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
