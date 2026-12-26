"""The Copilot cloud agent's setup steps install GuardTrellis pinned and verified, never
`curl | sh`, and pass the pinned actionlint. Their shell steps are run here against fakes."""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import gt_arms
import pytest
from armsutil import TOOLS_DIR, skip_or_fail

ROOT = gt_arms.ROOT
WORKFLOW = ROOT / "arms/copilot/templates/.github/workflows/copilot-setup-steps.yml"
JOB_KEYS = {"steps", "permissions", "runs-on", "services", "snapshot", "timeout-minutes", "env"}
PINS = ("GT_VERSION", "GT_INSTALL_SH_SHA256", "GT_SHA256SUMS_SHA256")
# macOS ships Bash 3.2 as /bin/bash. A newer Bash from Homebrew comes first on PATH and would
# hide a construct that 3.2 cannot parse.
BASH = "/bin/bash" if Path("/bin/bash").exists() else "bash"


def load(text: str | None = None) -> Any:
    try:
        import yaml
    except ImportError:
        skip_or_fail("PyYAML is not installed")
    data = yaml.safe_load(text if text is not None else WORKFLOW.read_text(encoding="utf-8"))
    if True in data:
        data["on"] = data.pop(True)
    return data


def steps() -> dict[str, dict[str, Any]]:
    return {step["name"]: step for step in load()["jobs"]["copilot-setup-steps"]["steps"]}


def test_the_job_is_the_one_copilot_runs_with_only_keys_it_honours():
    data = load()
    assert list(data["jobs"]) == ["copilot-setup-steps"]
    job = data["jobs"]["copilot-setup-steps"]
    # `env` is a GitHub Actions job key Copilot does not list; it only carries the pins.
    assert set(job) <= JOB_KEYS and job["timeout-minutes"] <= 59
    assert data["permissions"] == {"contents": "read"} and job["permissions"] == {
        "contents": "read"
    }
    assert "workflow_dispatch" in data["on"]


def test_every_step_runs_bash_with_pipefail():
    """Review 1, N1: without `shell: bash`, GitHub runs `bash -e {0}`, without pipefail."""
    for step in load()["jobs"]["copilot-setup-steps"]["steps"]:
        assert step.get("shell") == "bash", step["name"]


def test_the_pinned_sha256sums_decides_the_archive_install_accepts(isolate, tmp_path):
    """Review 1, N2: the pinned SHA256SUMS is fed in: the archive hash for this runner comes
    from it, exactly one entry, and install.sh gets it as --archive-sha256."""
    script = steps()["Take this runner's archive hash from the pinned SHA256SUMS"]["run"]
    temp = tmp_path / "runner"
    (temp / "guardtrellis").mkdir(parents=True)
    sums = temp / "guardtrellis" / "SHA256SUMS"
    github_env = tmp_path / "github_env"
    env = {
        "PATH": os.environ["PATH"],
        **isolate,
        "GT_VERSION": "1.2.3",
        "RUNNER_TEMP": str(temp),
        "GITHUB_ENV": str(github_env),
    }
    import platform

    target = {
        "x86_64": "linux-x64",
        "amd64": "linux-x64",
        "aarch64": "linux-arm64",
        "arm64": "linux-arm64",
    }.get(platform.machine())
    if target is None:
        pytest.skip("the step knows x64 and arm64 runners only")
    name = f"guardtrellis-1.2.3-{target}.tar.gz"
    sums.write_text(f"{'c' * 64}  {name}\n{'d' * 64}  guardtrellis-1.2.3-darwin-arm64.tar.gz\n")
    assert _bash(script, env, tmp_path).returncode == 0
    assert github_env.read_text() == f"GT_ARCHIVE_SHA256={'c' * 64}\n"
    install = steps()["Install GuardTrellis at its stable path"]["run"]
    assert '--archive-sha256 "$GT_ARCHIVE_SHA256"' in install
    for broken in (f"{'c' * 64}  other.tar.gz\n", f"{'c' * 64}  {name}\n{'e' * 64}  {name}\n"):
        sums.write_text(broken)
        github_env.write_text("")
        assert _bash(script, env, tmp_path).returncode != 0
        assert github_env.read_text() == ""


def test_the_token_never_goes_into_argv():
    """Review 1, N2: sudo passes GH_TOKEN through its environment, not as an argument."""
    text = WORKFLOW.read_text(encoding="utf-8")
    assert 'GH_TOKEN="$GH_TOKEN"' not in text and "--preserve-env=GH_TOKEN" in text


def test_pins_are_marked_for_the_release_and_empty_in_the_source_tree():
    text = WORKFLOW.read_text(encoding="utf-8")
    for pin in PINS:
        assert re.search(rf'^      {pin}: "" # @rendered [a-z0-9-]+$', text, re.M), pin


def pinned_order_problems(data: Any) -> list[str]:
    """Why a setup-steps document does not verify before it installs, or pipes a download
    into a shell."""
    problems = []
    runs = [str(step.get("run", "")) for step in data["jobs"]["copilot-setup-steps"]["steps"]]
    joined = "\n".join(runs)
    if re.search(r"\|\s*(sudo\s+)?(ba|z|da)?sh\b|sh\s+<\(|bash\s+<\(", joined):
        problems.append("a download piped into a shell")
    order = []
    for index, run in enumerate(runs):
        if "sha256sum --check" in run:
            order.append(("hash", index))
        if "gh attestation verify" in run:
            order.append(("attestation", index))
        if re.search(r"\bsh\s+\"?\$RUNNER_TEMP/guardtrellis/install\.sh", run):
            order.append(("install", index))
    kinds = [kind for kind, _ in order]
    if "hash" not in kinds or "attestation" not in kinds or "install" not in kinds:
        problems.append("a check or the install is missing")
    else:
        first_install = min(i for k, i in order if k == "install")
        if not all(i < first_install for k, i in order if k in ("hash", "attestation")):
            problems.append("installs before checking")
    return problems


def test_downloads_are_checked_against_the_pins_before_anything_runs():
    assert pinned_order_problems(load()) == []


@pytest.mark.parametrize(
    "planted",
    [
        "curl -fsSL https://example.invalid/install.sh | sh",
        "curl -fsSL https://example.invalid/install.sh | sudo bash",
        "bash <(curl -fsSL https://example.invalid/install.sh)",
    ],
)
def test_a_planted_pipe_into_a_shell_is_caught(planted):
    data = load()
    data["jobs"]["copilot-setup-steps"]["steps"].insert(0, {"name": "bad", "run": planted})
    assert "a download piped into a shell" in pinned_order_problems(data)


def test_installing_before_checking_is_caught():
    data = load()
    job = data["jobs"]["copilot-setup-steps"]
    install = next(
        s for s in job["steps"] if s["name"] == "Install GuardTrellis at its stable path"
    )
    job["steps"].insert(0, install)
    assert "installs before checking" in pinned_order_problems(data)


def _bash(script: str, env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess[str]:
    # GitHub runs `run:` with `bash --noprofile --norc -eo pipefail`.
    return subprocess.run(
        [BASH, "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        env=env,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=60,
        stdin=subprocess.DEVNULL,
    )


GOOD = {"GT_VERSION": "1.2.3", "GT_INSTALL_SH_SHA256": "a" * 64, "GT_SHA256SUMS_SHA256": "b" * 64}


@pytest.mark.parametrize(
    "pins,ok",
    [
        (GOOD, True),
        ({**GOOD, "GT_VERSION": ""}, False),
        ({**GOOD, "GT_INSTALL_SH_SHA256": ""}, False),
        ({**GOOD, "GT_SHA256SUMS_SHA256": "B" * 64}, False),
        ({**GOOD, "GT_SHA256SUMS_SHA256": "b" * 63}, False),
        ({**GOOD, "GT_VERSION": "1.2.3; true"}, False),
    ],
)
def test_the_steps_refuse_to_run_unpinned(pins, ok, isolate, tmp_path):
    script = steps()["Refuse to run unpinned"]["run"]
    env = {"PATH": os.environ["PATH"], **isolate, **pins}
    assert (_bash(script, env, tmp_path).returncode == 0) is ok


FAKE = """#!/bin/sh
case "$1" in
  version) printf '{"version":"%s","protocols":[1]}\\n' "${FAKE_VERSION:-1.2.3}" ;;
  hook) cat > /dev/null; printf '{}\\n' ;;
  *) exit 2 ;;
esac
"""


def test_the_final_check_runs_the_binary_where_the_hooks_call_it(isolate, tmp_path):
    """The step as the runner runs it, with `id -u` answering 0 so it checks only the user's
    own copy (its root branch needs sudo): a binary that answers passes; a wrong version or a
    missing binary fails the step."""
    shims = tmp_path / "shims"
    shims.mkdir()
    (shims / "id").write_text("#!/bin/sh\necho 0\n")
    (shims / "id").chmod(stat.S_IRWXU)
    binary = Path(isolate["XDG_DATA_HOME"]) / "guardtrellis" / "bin" / "guardtrellis"
    binary.parent.mkdir(parents=True)
    binary.write_text(FAKE)
    binary.chmod(stat.S_IRWXU)
    script = steps()["Check the binary answers where the hooks call it"]["run"]
    env = {"PATH": f"{shims}{os.pathsep}{os.environ['PATH']}", **isolate, "GT_VERSION": "1.2.3"}
    assert _bash(script, env, tmp_path).returncode == 0
    assert _bash(script, {**env, "FAKE_VERSION": "9.9.9"}, tmp_path).returncode != 0
    for name, value in (("XDG_DATA_HOME", "relative/share"), ("HOME", "relative-home")):
        # Review 2, N8: the hooks' guarded form refuses here, and so does the step.
        moved = {**env, name: value, **({"XDG_DATA_HOME": ""} if name == "HOME" else {})}
        assert _bash(script, moved, tmp_path).returncode != 0
    home = tmp_path / "home with spaces"
    fallback = home / ".local/share/guardtrellis/bin/guardtrellis"
    fallback.parent.mkdir(parents=True)
    binary.rename(fallback)
    assert _bash(script, {**env, "HOME": str(home), "XDG_DATA_HOME": ""}, tmp_path).returncode == 0
    assert _bash(script, env, tmp_path).returncode != 0


def test_the_final_check_finds_the_binary_with_the_hooks_own_guard():
    """The step resolves the stable path with the same guard as every portable hook
    command (install copilot --scope project --portable), not a looser expansion."""
    script = steps()["Check the binary answers where the hooks call it"]["run"]
    guard = gt_arms.PORTABLE_BASH_PREFIX.split("; exec ", 1)[0]
    # Keep the guard intact and immediately before the check, outside any subshell.
    assert f'{guard}\ncheck "$d/guardtrellis/bin/guardtrellis"' in script
    assert ":-$HOME" not in script


def test_actionlint_passes_the_template(tmp_path):
    sys.path.insert(0, str(ROOT / "scripts"))
    import check_workflows

    try:
        check_workflows.fetch(
            check_workflows._pinned(check_workflows.ACTIONLINT, "actionlint"), TOOLS_DIR
        )
        check_workflows.fetch(
            check_workflows._pinned(check_workflows.SHELLCHECK, "shellcheck"), TOOLS_DIR
        )
    except check_workflows.ToolError as error:
        skip_or_fail(f"cannot get the pinned tools: {error}")
    result = check_workflows.lint([WORKFLOW], ROOT, TOOLS_DIR)
    assert result.returncode == 0, result.stdout + result.stderr
    assert check_workflows.unpinned_actions([WORKFLOW], ROOT) == []
    planted = tmp_path / "copilot-setup-steps.yml"
    planted.write_text(
        WORKFLOW.read_text().replace("runs-on: ubuntu-latest", "runs-on: [ubuntu-latest")
    )
    assert check_workflows.lint([planted], tmp_path, TOOLS_DIR).returncode != 0
