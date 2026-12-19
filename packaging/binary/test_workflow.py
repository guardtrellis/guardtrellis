""".github/workflows/binaries.yml, read as data (WS1.4b review S1, S2 and nits 1-2).

- S1: both manylinux2014 images have a pin and the Linux builds run them by digest.
- S2: the container runs as the runner's user, with a writable HOME, so nothing it writes
  into the checkout belongs to root. The latency step creates and names its own output
  directory.
- Nit 1: the build job runs the conformance and build self-tests.
- Nit 2: every repository file the workflow reads exists, or is a merge dependency that
  the workflow names.

The pin check runs under bash with a temporary GITHUB_ENV; nothing else is executed.

    python -m pytest -q packaging/binary
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "binaries.yml"
MANYLINUX = ROOT / "packaging" / "binary" / "build-manylinux.sh"

# Files from branches that merge after this one; the workflow header must name each.
MERGE_DEPENDENCIES = {
    "scripts/ci-requirements.txt": "WS1.4a",
    "packaging/targets.toml": "WS1.5",
}

DIGEST = "sha256:" + "0123456789abcdef" * 4


@pytest.fixture(scope="module")
def workflow() -> dict[str, Any]:
    loaded = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _build_steps(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    steps = workflow["jobs"]["build"]["steps"]
    assert isinstance(steps, list)
    return steps


def _step(workflow: dict[str, Any], name: str) -> dict[str, Any]:
    found = [step for step in _build_steps(workflow) if step.get("name") == name]
    assert len(found) == 1, f"no single build step named {name!r}"
    return found[0]


def _named_step(workflow_file: str, name: str) -> dict[str, Any]:
    loaded = yaml.safe_load((WORKFLOW.parent / workflow_file).read_text(encoding="utf-8"))
    jobs = loaded["jobs"].values()
    (found,) = [s for job in jobs for s in job.get("steps", []) if s.get("name") == name]
    return found


def _linux(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    entries = workflow["jobs"]["build"]["strategy"]["matrix"]["include"]
    return [entry for entry in entries if entry.get("container")]


PIN_STEP = "The manylinux2014 image is pinned by digest"
DOCKER_STEP = "Build, conformance-test and archive in manylinux2014"
LATENCY_STEP = "Hook round trip within the latency budget"


def _run_pin_check(
    workflow: dict[str, Any], tmp_path: Path, entry: dict[str, Any], digests: dict[str, str]
) -> tuple[subprocess.CompletedProcess[str], str]:
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("needs bash")
    step = _step(workflow, PIN_STEP)
    github_env = tmp_path / "github_env"
    github_env.write_text("", encoding="utf-8")
    env = {"PATH": os.environ.get("PATH", ""), "GITHUB_ENV": str(github_env)}
    for key, value in step.get("env", {}).items():
        env[key] = str(value).replace("${{ matrix.container }}", entry["container"])
        env[key] = env[key].replace("${{ matrix.arch }}", entry["arch"])
    env.update(digests)
    done = subprocess.run(
        [bash, "-e", "-o", "pipefail", "-c", step["run"]],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return done, github_env.read_text(encoding="utf-8")


def test_the_digests_live_in_one_marked_place(workflow):
    names = sorted(name for name in workflow.get("env", {}) if name.startswith("MANYLINUX2014_"))
    assert names == ["MANYLINUX2014_AARCH64_DIGEST", "MANYLINUX2014_X86_64_DIGEST"]
    for name in names:
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", workflow["env"][name]), name
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "PIN REQUIRED" in text
    for entry in _linux(workflow):
        assert "@" not in entry["container"] and ":" not in entry["container"].split("/")[-1]
        assert entry["arch"] in ("x86_64", "aarch64")


@pytest.mark.parametrize(
    "value",
    [
        "",
        "latest",
        "sha256:",
        "sha256:" + "0" * 63,
        "md5:" + "0" * 64,
        # Review N1: grep matched line by line, so a second line rode into GITHUB_ENV.
        DIGEST + "\nLD_PRELOAD=/x.so",
        "x\n" + DIGEST,
        DIGEST + " ",
    ],
)
def test_the_pin_check_fails_while_a_digest_is_unset_or_malformed(workflow, tmp_path, value):
    for entry in _linux(workflow):
        name = f"MANYLINUX2014_{entry['arch'].upper()}_DIGEST"
        done, exported = _run_pin_check(workflow, tmp_path, entry, {name: value})
        assert done.returncode != 0, entry["target"]
        assert name in done.stdout + done.stderr
        assert "IMAGE=" not in exported


def test_the_pin_check_passes_a_digest_and_exports_the_pinned_image(workflow, tmp_path):
    for entry in _linux(workflow):
        name = f"MANYLINUX2014_{entry['arch'].upper()}_DIGEST"
        done, exported = _run_pin_check(workflow, tmp_path, entry, {name: DIGEST})
        assert done.returncode == 0, done.stdout + done.stderr
        assert exported == f"IMAGE={entry['container']}@{DIGEST}\n"


def test_the_workflows_own_pins_pass_or_fail_the_check(workflow, tmp_path):
    """As committed: a digest that is set must pass; an empty one must fail the build."""
    for entry in _linux(workflow):
        name = f"MANYLINUX2014_{entry['arch'].upper()}_DIGEST"
        value = str(workflow["env"][name])
        done, _ = _run_pin_check(workflow, tmp_path, entry, {name: value})
        assert (done.returncode == 0) == bool(re.fullmatch(r"sha256:[0-9a-f]{64}", value))


def test_docker_runs_only_the_pinned_image(workflow):
    steps = _build_steps(workflow)
    names = [step.get("name") for step in steps]
    assert names.index(PIN_STEP) < names.index(DOCKER_STEP)
    assert _step(workflow, PIN_STEP).get("if") == _step(workflow, DOCKER_STEP).get("if")
    for step in steps:
        run = step.get("run", "")
        for line in run.splitlines():
            assert "quay.io" not in line, "an image by name, not by the pinned $IMAGE"
        if "docker run" in run:
            assert '"$IMAGE"' in run
            assert "CONTAINER" not in step.get("env", {})


def test_the_container_runs_as_the_runner_with_a_writable_home(workflow):
    run = _step(workflow, DOCKER_STEP)["run"]
    assert '--user "$(id -u):$(id -g)"' in run
    assert "-e HOME=/tmp/" in run
    assert "test -w dist" in run
    script = MANYLINUX.read_text(encoding="utf-8")
    # /opt/python is root's: pip and uv go into a venv under HOME, never into it.
    assert re.search(r'"\$seed_python" -m venv "\$HOME/', script)
    assert not re.search(r'"\$seed_python" -m (pip|uv)\b', script)


def test_the_build_python_is_pinned_to_a_patch_release():
    script = MANYLINUX.read_text(encoding="utf-8")
    pinned = re.findall(r"^python_version=(\S+)$", script, re.MULTILINE)
    assert len(pinned) == 1 and re.fullmatch(r"3\.12\.\d+", pinned[0]), pinned
    assert set(re.findall(r"--python (\S+)", script)) == {'"$python_version"'}


def test_the_latency_step_creates_and_names_its_output_directory(workflow):
    step = _step(workflow, LATENCY_STEP)
    out = step["env"]["LATENCY_DIR"]
    assert out == "dist/latency"
    run = step["run"]
    assert 'mkdir -p "$LATENCY_DIR"' in run
    assert '--out "$LATENCY_DIR/latency.jsonl"' in run
    assert '--evidence "$LATENCY_DIR/latency.json"' in run
    uploads = [s for s in _build_steps(workflow) if "upload-artifact" in s.get("uses", "")]
    assert any(f"{out}/" in s["with"]["path"] for s in uploads)


def test_the_build_job_runs_the_conformance_and_build_self_tests(workflow):
    runs = [step.get("run", "") for step in _build_steps(workflow)]
    tests = [run for run in runs if "pytest" in run]
    assert any("../tests/conformance" in run and "../packaging/binary" in run for run in tests)


def test_every_file_the_workflow_reads_exists_or_is_a_named_merge_dependency():
    text = WORKFLOW.read_text(encoding="utf-8") + MANYLINUX.read_text(encoding="utf-8")
    read = set(re.findall(r"(?<![\w./-])((?:scripts|packaging|tests|gates)/[\w./-]+\.\w+)", text))
    assert "scripts/ci-requirements.txt" in read
    header = WORKFLOW.read_text(encoding="utf-8").split("\non:", 1)[0]
    for path in sorted(read):
        if (ROOT / path).exists() or (ROOT / "sdk" / path).exists():  # some steps run in sdk/
            continue
        assert path in MERGE_DEPENDENCIES, f"{path} is neither in the repository nor declared"
        assert path in header and MERGE_DEPENDENCIES[path] in header, path
    assert "packaging/targets.toml" in header


def test_every_build_uses_the_same_python_patch_release(workflow):
    """Review N2: only Linux named its Python exactly; macOS and Windows took whatever 3.12
    setup-python had. Every target now builds with uv's managed release of the pinned patch
    (setup-python has no such release for every runner image, so it only runs the tooling)."""
    script = MANYLINUX.read_text(encoding="utf-8")
    pinned = re.findall(r"^python_version=(\S+)$", script, re.MULTILINE)[0]
    assert "export UV_PYTHON_PREFERENCE=only-managed" in script
    native = _step(workflow, "Build, conformance-test and archive")
    # The VS Code arm's test build and the release dry run's build the same way (PR #148:
    # setup-python's 3.12 brought macOS framework links into the VSIX and libuuid on Linux).
    steps = [
        native,
        _named_step("vscode.yml", "Build the one-folder binary (conformance-tested by build.py)"),
        _named_step(
            "release-dry-run.yml",
            "Binary build environment (runtime dependencies and PyInstaller only)",
        ),
    ]
    for step in steps:
        assert step["env"]["UV_PYTHON_PREFERENCE"] == "only-managed", step["name"]
        versions = re.findall(r"--python (\S+)", step["run"])
        assert versions and set(versions) == {pinned}, (step["name"], versions)
