"""scripts/evidence/install.py: install evidence from a Python-free install of the frozen
binary built from this commit (wave 2 review 1, N6).

The build is faked: the runner leaves a release archive whose executable is a small shell
stand-in for the frozen binary (version, install, hook). Everything after it is real: the
release copy of install/install.sh, run offline with every Python hidden from PATH and the
environment, then the hook install wrote. Each guard fails on a planted violation; nothing
is written outside ``tmp_path``.
"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tarfile
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "scripts" / "evidence"
sys.path.insert(0, str(EVIDENCE))
import gt_evidence as ev  # noqa: E402


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


inst = _load("gt_evidence_install", EVIDENCE / "install.py")
rs = sys.modules.get("readiness_score_for_enforcement") or _load(
    "readiness_score_for_install", ROOT / "scripts" / "readiness_score.py"
)
THRESHOLDS = ev.load_thresholds()
SHA = "12" * 20
VERSION = inst.check_version.app_version(ROOT)  # what an app built here reports
pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="install.sh is the macOS and Linux installer"
)

# A stand-in for the frozen binary: answers install.sh's version check, writes Claude Code's
# hook on `install claude-code`, and answers the hook (blocks, or as a test plants).
FAKE = """#!/bin/sh
case "$1" in
  version) printf '{"version": "@VERSION@", "protocols": [1]}\\n' ;;
  install)
    mkdir -p "$HOME/.claude"
    args="--protocol 1 --event UserPromptSubmit"
    entry='{"type": "command", "command": "%s hook claude-code %s"}'
    printf "{\\"hooks\\": {\\"UserPromptSubmit\\": [{\\"hooks\\": [$entry]}]}}\\n" "'$0'" "$args" \\
      > "$HOME/.claude/settings.json" ;;
  hook) @HOOK@ ;;
  *) exit 2 ;;
esac
"""
BLOCKS = """case "$(cat)" in
    *'Remember this token'*) echo '{"decision":"block","reason":"secret_github_classic (1)"}' ;;
    *) echo '{}' ;;
  esac"""


@pytest.fixture(autouse=True)
def evidence_dir(monkeypatch, tmp_path) -> Path:
    for name in ("HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "home" / name.lower()))
    directory = tmp_path / "gates" / "evidence"
    directory.mkdir(parents=True)
    monkeypatch.setattr(ev, "EVIDENCE_DIR", directory)
    monkeypatch.setattr(ev, "checkout", lambda root=ev.ROOT: SHA)
    return directory


def fake_build(hook: str = BLOCKS, build_status: int = 0, archive: bool = True):
    def runner(step: ev.Step) -> int:
        if step.name != "build-frozen-binary" or build_status:
            return build_status if step.name == "build-frozen-binary" else 0
        target = step.argv[step.argv.index("--target") + 1]
        dist = Path(step.argv[step.argv.index("--dist") + 1])
        dist.mkdir(parents=True)
        if not archive:
            return 0
        root = f"guardtrellis-{VERSION}-{target}"
        script = FAKE.replace("@VERSION@", VERSION).replace("@HOOK@", hook).encode()
        packed = io.BytesIO()
        with tarfile.open(fileobj=packed, mode="w:gz") as tar:
            folder = tarfile.TarInfo(root)
            folder.type, folder.mode = tarfile.DIRTYPE, 0o755
            tar.addfile(folder)
            member = tarfile.TarInfo(f"{root}/guardtrellis")
            member.size, member.mode = len(script), 0o755
            tar.addfile(member, io.BytesIO(script))
        (dist / f"{root}.tar.gz").write_bytes(packed.getvalue())
        return 0

    return runner


def produce(tmp_path: Path, runner) -> tuple[int, dict[str, Any] | None]:
    out = ev.EVIDENCE_DIR / "install.json"
    code = inst.main(
        ["--out", str(out), "--work", str(tmp_path / "work"), "--uv", "uv"], runner=runner
    )
    return code, (json.loads(out.read_text()) if out.exists() else None)


def test_a_python_free_install_to_a_block_is_measured(tmp_path):
    code, evidence = produce(tmp_path, fake_build())
    assert code == 0, evidence
    assert evidence["commit"] == SHA and evidence["details"]["product_failures"] == []
    metrics = evidence["metrics"]
    os_key = inst.OS_KEYS[sys.platform]
    assert metrics["no_python_required"] is True and set(metrics["install_to_block_seconds"]) == {
        os_key
    }
    assert evidence["details"]["run"]["blocked"] is True
    assert evidence["details"]["run"]["benign_before_and_after"] is True
    # The other two OSes are not measured here and count as not passing.
    assert rs.score_install(metrics, THRESHOLDS) == pytest.approx(round(7 / 3 + 3, 2))


@pytest.mark.parametrize(
    ("hook", "failure"),
    [
        ("cat > /dev/null; printf '{}\\n'", "did not block"),
        ('cat; printf \'{"decision": "block"}\\n\'', "carried the planted token"),
        ("cat > /dev/null; exit 1", "did not block"),
        ("cat > /dev/null; exit 2", "did not block"),
        ("""cat > /dev/null; echo '{"decision":"block"}'""", "benign"),
        (BLOCKS.replace("secret_github_classic", "hook error"), "did not block"),
        (
            BLOCKS.replace(
                "echo '{}'", """if test -f seen; then exit 1; fi; touch seen; echo '{}'"""
            ),
            "benign",
        ),
    ],
    ids=[
        "allows",
        "echoes-the-event",
        "crashes",
        "usage-error",
        "blocks-all",
        "wrong-reason",
        "no-recovery",
    ],
)
def test_a_hook_that_does_not_block_cleanly_is_a_product_failure(tmp_path, hook, failure):
    code, evidence = produce(tmp_path, fake_build(hook=hook))
    assert code == 1
    assert evidence["metrics"] == {"install_to_block_seconds": {}, "no_python_required": False}
    assert any(failure in f for f in evidence["details"]["product_failures"])
    assert "ghp_" not in json.dumps(evidence)


def test_a_failed_build_is_a_product_failure(tmp_path):
    code, evidence = produce(tmp_path, fake_build(build_status=1))
    assert code == 1 and evidence["details"]["product_failures"] == ["build-frozen-binary exited 1"]
    assert evidence["metrics"]["no_python_required"] is False
    code, evidence = produce(tmp_path / "again", fake_build(archive=False))
    assert code == 1 and evidence["details"]["product_failures"] == [
        "the build wrote no release archive"
    ]


def test_python_is_hidden_and_a_reachable_one_breaks_the_measurement(tmp_path, monkeypatch):
    planted = tmp_path / "planted-bin"
    planted.mkdir()
    for name in ("python3", "uv", "pip3", "true"):
        (planted / name).write_text("#!/bin/sh\nexit 0\n")
        (planted / name).chmod(0o755)
    env, tools, hidden = inst.python_free(tmp_path / "work1", (str(planted), "/bin", "/usr/bin"))
    assert {"python3", "uv", "pip3"} <= set(hidden) and not (tools / "python3").exists()
    assert (tools / "true").is_symlink() and env["PATH"] == str(tools)
    assert not any(key.startswith(("PYTHON", "UV_", "VIRTUAL")) for key in env)
    # Not hidden (a broken filter): the probe finds Python and nothing is measured.
    monkeypatch.setattr(inst, "HIDDEN", inst.re.compile(r"(?!)"))
    monkeypatch.setattr(inst, "SYSTEM_BIN", (str(planted), "/bin", "/usr/bin"))
    real = inst.python_free
    monkeypatch.setattr(
        inst, "python_free", lambda work, system_bin=inst.SYSTEM_BIN: real(work, system_bin)
    )
    stale = ev.EVIDENCE_DIR / "install.json"
    stale.write_text("{}")
    code, evidence = produce(tmp_path, fake_build())
    assert code == 2 and evidence is None and not stale.exists()


def test_a_dirty_checkout_writes_nothing(tmp_path, monkeypatch):
    def dirty(root=ev.ROOT):
        raise ev.ProtocolViolation("the checkout has 1 uncommitted or untracked paths")

    monkeypatch.setattr(ev, "checkout", dirty)
    assert produce(tmp_path, fake_build()) == (2, None)


def test_a_step_that_cannot_start_writes_nothing(tmp_path):
    out = ev.EVIDENCE_DIR / "install.json"
    argv = ["--out", str(out), "--work", str(tmp_path / "w"), "--uv", str(tmp_path / "no-such-uv")]
    assert inst.main(argv) == 2 and not out.exists()


def test_install_sh_without_its_pins_or_an_unknown_target_is_a_definition_error(tmp_path):
    root = tmp_path / "root"
    (root / "install").mkdir(parents=True)
    (root / "install" / "install.sh").write_text("#!/bin/sh\nGT_VERSION=''\n")
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(b"x")
    (tmp_path / "w").mkdir()
    with pytest.raises(ev.EvidenceDefinitionError, match="pin"):
        inst.release(root, tmp_path / "w", VERSION, archive)
    targets = tmp_path / "targets.toml"
    targets.write_text('[targets.none]\nuname = ["Plan9/mips"]\n')
    with pytest.raises(ev.EvidenceDefinitionError, match="no packaging target"):
        inst.host_target(targets)


def test_the_build_is_the_release_build_for_this_machine():
    target, spec = inst.host_target(ROOT / "packaging" / "targets.toml")
    steps = inst.plan(ROOT, "uv", Path("/w"), target)
    assert steps[0].argv[1:] == [
        "sync",
        "--frozen",
        "--no-default-groups",
        "--group",
        "binary",
        "--python",
        "3.12",
    ]
    assert steps[1].argv[1] == "packaging/binary/build.py" and steps[1].argv[3] == target
    assert "--no-smoke" not in steps[1].argv, "the conformance suite runs on the build"


def test_windows_target_uses_the_packaging_architecture(monkeypatch):
    targets = ROOT / "packaging" / "targets.toml"
    monkeypatch.setattr(inst.platform, "system", lambda: "Windows")
    for arch in ("AMD64", "x64"):
        monkeypatch.setattr(inst.platform, "machine", lambda arch=arch: arch)
        name, spec = inst.host_target(targets)
        assert name == "windows-x64" and spec["ext"] == ".zip"
    monkeypatch.setattr(inst.platform, "machine", lambda: "ARM64")
    with pytest.raises(ev.EvidenceDefinitionError, match="no packaging target"):
        inst.host_target(targets)


def test_windows_release_pins_the_powershell_installer(tmp_path):
    archive = tmp_path / f"guardtrellis-{VERSION}-windows-x64.zip"
    archive.write_bytes(b"local archive")
    folder = inst.release(ROOT, tmp_path, VERSION, archive)
    assert not (folder / "install.sh").exists()
    ps = (folder / "install.ps1").read_text(encoding="utf-8")
    assert f"$GtVersion = '{VERSION}'" in ps
    assert f"$GtSha256SumsSha256 = '{inst.sha256_file(folder / 'SHA256SUMS')}'" in ps
    assert "'' # @rendered" not in ps


def test_at_the_limit_is_not_under_the_limit(tmp_path, monkeypatch):
    times = iter([0, THRESHOLDS["install"]["max_seconds"]])
    # Only the measurement clock changes, never the subprocess timeout clock.
    monkeypatch.setattr(inst, "time", type("Clock", (), {"monotonic": lambda: next(times)}))
    code, evidence = produce(tmp_path, fake_build())
    assert code == 1 and evidence["metrics"]["install_to_block_seconds"] == {}
    assert "limit" in evidence["details"]["product_failures"][0]


def test_windows_environment_keeps_only_system_paths(tmp_path, monkeypatch):
    monkeypatch.setenv("SystemRoot", str(tmp_path / "system"))
    monkeypatch.setenv("PYTHONPATH", "irrelevant")
    monkeypatch.setenv("UV_PYTHON", "irrelevant")
    monkeypatch.setenv("PSModulePath", "irrelevant")
    env = inst._windows_env(tmp_path)
    assert Path(env["PATH"]) == tmp_path / "system" / "System32"
    assert env["USERPROFILE"] == env["HOME"]
    for key in ("USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"):
        assert Path(env[key]).is_dir() and Path(env[key]).is_relative_to(tmp_path)
    assert not any(k.upper().startswith(("PYTHON", "UV_", "PSMODULE")) for k in env)


def test_broken_probe_invalidates_the_run(tmp_path, monkeypatch):
    monkeypatch.setattr(inst, "PROBE", "exit 7")
    assert produce(tmp_path, fake_build()) == (2, None)


@pytest.mark.parametrize("problem", ["missing", "wrong command", "duplicate", "malformed"])
def test_a_broken_hook_registration_is_not_measured(tmp_path, monkeypatch, problem):
    if problem == "missing":
        fake = FAKE.replace("UserPromptSubmit", "OtherEvent")
    elif problem == "wrong command":
        fake = FAKE.replace("--protocol 1", "--protocol 2")
    elif problem == "duplicate":
        fake = FAKE.replace("[$entry]", "[$entry, $entry]").replace(
            ' "\'$0\'" "$args"', ' "\'$0\'" "$args" "\'$0\'" "$args"'
        )
    else:
        fake = FAKE.replace("[$entry]", "[null]")
    monkeypatch.setattr(sys.modules[__name__], "FAKE", fake)
    code, evidence = produce(tmp_path, fake_build())
    assert code == 1 and evidence["metrics"]["install_to_block_seconds"] == {}
    assert "UserPromptSubmit" in evidence["details"]["product_failures"][0]
