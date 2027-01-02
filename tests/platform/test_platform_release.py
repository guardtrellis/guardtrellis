"""The platform release stays inert. Synthetic archives exercise the file handoffs offline."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from release_fakes import ROOT, VERSION, fake_prebuilt, needs

sys.path.insert(0, str(ROOT / "scripts"))
import platform_release as release  # noqa: E402
from sbom import gt_sbom  # noqa: E402

SHA = "a" * 40
REPO = "guardtrellis/guardtrellis"
WORKFLOW = ".github/workflows/release-platform.yml"
ROOT_JSON = '{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}\n'
TAG = f"v{VERSION}"


def test_dispatch_cannot_arm_the_workflow(monkeypatch, tmp_path):
    monkeypatch.setenv("RELEASE", "true")
    monkeypatch.setenv("HOLD", "")
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected tool call"))
    with pytest.raises(ValueError, match="on hold"):
        release.preflight()
    with pytest.raises(ValueError, match="on hold"):
        release.sign(tmp_path / "asset", tmp_path / "bundle")
    workflow = needs("yaml").safe_load((ROOT / WORKFLOW).read_text())
    assert set(workflow.get("on", workflow.get(True))) == {"workflow_dispatch"}
    assert workflow["permissions"] == {"contents": "read"}
    jobs = workflow["jobs"]
    assert jobs["verify"]["outputs"]["publication"] == "blocked"
    assert "needs.verify.outputs.publication == 'approved'" in jobs["publish"]["if"]
    assert jobs["publish"]["environment"] == "platform-publish"
    assert set(jobs["publish"]["needs"]) == {"sign", "verify"}
    assert "actions/checkout" not in str(jobs["publish"])
    for job, config in jobs.items():
        rights = config.get("permissions", {})
        assert (rights.get("contents") == "write") == (job == "publish")
        assert (rights.get("id-token") == "write") == (job in ("native", "sign"))
        if job in ("native", "sign"):
            assert config["environment"] == "platform-signing"
            assert rights["attestations"] == "write"
    assert jobs["binaries"]["needs"] == "preflight"
    assert jobs["binaries"]["uses"] == "./.github/workflows/binaries.yml"
    assert jobs["package"]["uses"] == "./.github/workflows/release-dry-run.yml"
    assert jobs["package"]["with"] == {"release": True, "prebuilt-artifacts": "platform-inputs"}
    matrix = jobs["native"]["strategy"]["matrix"]["include"]
    assert len(matrix) == 5
    assert {c["target"] for c in matrix} == set(release.CONFIG.targets)
    assert not any("secrets." in str(config) for config in jobs.values())


def test_only_the_protected_tag_on_the_reviewed_commit(monkeypatch):
    env = {
        "GITHUB_REPOSITORY": REPO,
        "GITHUB_REF": f"refs/tags/{TAG}",
        "GITHUB_WORKFLOW_REF": f"{REPO}/{WORKFLOW}@refs/tags/{TAG}",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF_PROTECTED": "true",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_SHA": SHA,
        "GITHUB_WORKFLOW_SHA": SHA,
        "REVIEWED_COMMIT": SHA,
    }
    monkeypatch.setitem(release.EXTENSION, "publisher", "guardtrellis")
    release.source(env, SHA, SHA, SHA)
    for key in env:
        with pytest.raises(ValueError, match=key):
            release.source({**env, key: "other"}, SHA, SHA, SHA)
    for refs in ((SHA, "b" * 40, SHA), (SHA, SHA, "b" * 40), ("abc",) * 3):
        with pytest.raises(ValueError, match="commit"):
            release.source(env, *refs)
    monkeypatch.setitem(release.EXTENSION, "publisher", "placeholder")
    with pytest.raises(ValueError, match="publisher"):
        release.source(env, SHA, SHA, SHA)


def test_foreign_pr_failed_and_rerun_evidence_refused():
    run = {
        "repository": {"full_name": REPO},
        "head_repository": {"full_name": REPO},
        "head_branch": "main",
        "head_sha": SHA,
        "path": ".github/workflows/sdk.yml",
        "event": "push",
        "run_attempt": 1,
        "conclusion": "success",
    }
    release.evidence_run(run, SHA)
    for field, wrong in {
        "repository": {},
        "head_repository": {"full_name": "fork/repo"},
        "head_branch": "other",
        "head_sha": "b" * 40,
        "event": "pull_request",
        "path": WORKFLOW,
        "run_attempt": 2,
        "conclusion": "failure",
    }.items():
        with pytest.raises(ValueError, match="SDK run"):
            release.evidence_run({**run, field: wrong}, SHA)


def test_environment_must_preexist_and_require_independent_review_for_this_tag_only():
    rule = {"type": "required_reviewers", "prevent_self_review": True, "reviewers": [{"id": 1}]}
    env = {
        "can_admins_bypass": False,
        "protection_rules": [rule],
        "deployment_branch_policy": {"custom_branch_policies": True},
    }
    tag = {"name": TAG, "type": "tag"}
    policy = {"total_count": 1, "branch_policies": [tag]}
    release.protection(env, policy)
    for bad in (
        {},
        {"can_admins_bypass": True},
        {"protection_rules": []},
        {"protection_rules": [{**rule, "prevent_self_review": False}]},
        {"protection_rules": [{**rule, "reviewers": []}]},
    ):
        with pytest.raises(ValueError):
            release.protection({**env, **bad} if bad else bad, policy)
    for bad in ([], [tag, tag], [{**tag, "name": "*"}], [{**tag, "type": "branch"}]):
        with pytest.raises(ValueError):
            release.protection(env, {"total_count": len(bad), "branch_policies": bad})


def test_trust_checks_bind_both_protocols_to_the_same_release(tmp_path, monkeypatch):
    asset = tmp_path / "asset"
    asset.write_bytes(b"test")
    monkeypatch.setenv("GITHUB_SHA", SHA)
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda args, **kw: calls.append((args, kw["check"])))
    for bundle in release.bundles(asset):
        with pytest.raises(ValueError, match="missing bundles"):
            release.verify(asset)
        bundle.write_bytes(b"fixture")
    release.verify(asset)
    (gh, strict), (cosign, strict_sig) = calls
    assert strict and strict_sig
    assert gh[:3] == ["gh", "attestation", "verify"] and "--deny-self-hosted-runners" in gh
    assert gh[gh.index("--repo") + 1] == REPO
    assert gh[gh.index("--source-digest") + 1] == SHA
    assert gh[gh.index("--source-ref") + 1] == f"refs/tags/{TAG}"
    assert gh[gh.index("--signer-workflow") + 1] == f"{REPO}/{WORKFLOW}"
    assert cosign[:2] == ["cosign", "verify-blob"]
    assert cosign[cosign.index("--certificate-identity") + 1] == (
        f"https://github.com/{REPO}/{WORKFLOW}@refs/tags/{TAG}"
    )
    assert cosign[cosign.index("--certificate-oidc-issuer") + 1] == (
        "https://token.actions.githubusercontent.com"
    )


def test_invalid_build_never_reaches_the_signer(tmp_path):
    name = "linux-x64"
    raw = fake_prebuilt(tmp_path / "input", [name], tamper=name)
    with pytest.raises(ValueError, match="invalid binary archive"):
        release.unpack(raw, name, tmp_path / "unpacked")


def test_prebuilt_inventory_and_sums(tmp_path):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    raw = fake_prebuilt(tmp_path / "raw")
    for name in release.native_files():
        shutil.copyfile(raw / name, inputs / name)
    root = inputs / release.ROOT_FILE
    root.write_text("stand-in")
    with pytest.raises(ValueError, match="trusted root"):
        release.assemble(inputs)
    root.write_text(ROOT_JSON)
    release.assemble(inputs)
    assert len(release.native_files()) == 17
    assert (inputs / "SHA256SUMS").read_bytes() == (raw / "SHA256SUMS").read_bytes()
    with pytest.raises(ValueError, match="unexpected"):
        release.assemble(inputs)


def make_vsix(path: Path, root: Path, target, *, alter: bool = False) -> None:
    extension = release.EXTENSION["name"]
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(
            "extension.vsixmanifest",
            f'<Identity Version="{VERSION}" TargetPlatform="{target.vscode_target}" '
            f'Publisher="guardtrellis" Id="{extension}"/>',
        )
        z.writestr(
            "extension/package.json",
            json.dumps(
                {
                    "name": extension,
                    "publisher": "guardtrellis",
                    "version": VERSION,
                }
            ),
        )
        pin = release.checks.sha256_file(root / release.delivery.MANIFEST_NAME)
        z.writestr(
            "extension/guardtrellis-binary.json",
            json.dumps({"version": VERSION, "manifest_sha256": pin}),
        )
        for file in root.rglob("*"):
            if file.is_file():
                data = (
                    b"other executable"
                    if alter and file.name == target.executable
                    else file.read_bytes()
                )
                z.writestr(f"extension/bin/guardtrellis/{file.relative_to(root).as_posix()}", data)


def write_inventories(directory, root, target):
    archive = directory / release.CONFIG.archive_name(VERSION, target.name)
    cli = gt_sbom.python_sbom(
        ROOT / "sdk/uv.lock",
        archive,
        VERSION,
        target=target.name,
        python="3.12.11",
        pyinstaller=True,
        build=root,
    )
    vsix = directory / release.vsix_name(target)
    npm = {"name": release.EXTENSION["name"], "version": VERSION}
    editor = gt_sbom.vsix_sbom(
        {"bomFormat": "CycloneDX", "metadata": {"component": npm}},
        vsix,
        VERSION,
        target.name,
        release.checks.sha256_file(root / target.executable),
        cli,
    )
    for asset, doc in ((archive, cli), (vsix, editor)):
        gt_sbom.write(doc, directory / release.CONFIG.sbom_name(asset.name))


@pytest.fixture
def candidate(tmp_path, monkeypatch):
    """Exercise the real archive -> manifest -> VSIX handoff without native or OIDC credentials."""
    monkeypatch.setenv("GITHUB_SHA", SHA)
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "result"))
    directory = tmp_path / "assets"
    directory.mkdir()
    raw = fake_prebuilt(tmp_path / "raw")
    for name in release.assets():
        file = raw / name
        (directory / name).write_bytes(file.read_bytes() if file.exists() else b"synthetic")
    (directory / release.ROOT_FILE).write_text(ROOT_JSON)
    for name, target in release.CONFIG.targets.items():
        build = release.build.load_target(name, VERSION)
        root = release.unpack(raw, name, tmp_path / name)
        for member in (root / target.executable, root / build.manifest):
            for bundle in release.bundles(member):
                bundle.write_bytes(b"test only")
        release.build.archive(root, build, directory)
        make_vsix(directory / release.vsix_name(target), root, target)
        write_inventories(directory, root, target)
    listed = release.assets() - {release.ROOT_FILE, release.SUMS, "install.ps1", "install.sh"}
    (directory / release.SUMS).write_bytes(release.sums(directory, listed).encode())
    manifest = {
        "schema": 1,
        "version": VERSION,
        "commit": SHA,
        "mode": "release",
        "published": False,
        "result": "passed",
        "blockers": [],
        "reasons": [],
        "validators_not_run": [],
        "version_agreement": {"result": "passed"},
        "destinations": {"not publishable": []},
        "artifacts": [
            {
                "artifact": name,
                "path": f"assets/{name}",
                "result": "passed",
                "stand_in": False,
                "stores": ["github-release"],
                "validators": [{"result": "passed"}],
                "origin": "prebuilt" if name in release.native_files() else "built here",
                "sha256": release.checks.sha256_file(directory / name),
            }
            for name in sorted(release.assets())
        ],
    }
    return directory, manifest


def test_five_archives_and_vsix_reverified_after_download(candidate, tmp_path, monkeypatch):
    directory, manifest = candidate
    report = tmp_path / "release-manifest.json"
    report.write_text(json.dumps(manifest))
    # Only the external clients are faked. Bundle presence, file equality and digest checks run.
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda args, **kw: calls.append(args[0]))
    release.check_release(directory, report, signed=False)
    assert calls == ["gh", "cosign"] * 10
    assert len(list(directory.glob("*.vsix"))) == 5
    for name in release.assets():
        for bundle in release.bundles(directory / name):
            bundle.write_bytes(b"test only")
    release.check_release(directory, report, signed=True)
    assert calls == ["gh", "cosign"] * (20 + len(release.assets()))
    actual = (tmp_path / "result").read_text().strip()
    expected = "".join(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
        for p in sorted(directory.iterdir())
    )
    assert actual == f"sha256={hashlib.sha256(expected.encode()).hexdigest()}"
    (directory / "install.sh.sigstore.json").unlink()
    with pytest.raises(ValueError, match="missing"):
        release.check_release(directory, report, signed=True)


@pytest.mark.parametrize(
    "change", ["nested", "both", "executable", "duplicate", "platform", "vsix-digest"]
)
def test_rechecks_inventories_even_if_the_manifest_matches(
    candidate, tmp_path, monkeypatch, change
):
    directory, manifest = candidate
    target = release.CONFIG.target("linux-x64")
    sidecar = directory / release.CONFIG.sbom_name(release.vsix_name(target))
    editor = json.loads(sidecar.read_bytes())
    binary = editor["components"][-1]
    if change in ("nested", "both"):

        def inventory(name):
            return directory / release.CONFIG.sbom_name(release.CONFIG.archive_name(VERSION, name))

        other = json.loads(inventory("windows-x64").read_bytes())["components"]
        assert other != binary["components"]
        binary["components"] = other
        if change == "both":
            original = json.loads(inventory(target.name).read_bytes())
            original["components"] = other
            gt_sbom.write(original, inventory(target.name))
    elif change == "executable":
        binary["hashes"][0]["content"] = "0" * 64
    elif change == "duplicate":
        editor["components"].append(binary)
    elif change == "platform":
        editor["metadata"]["component"]["properties"][-1]["value"] = "win32-x64"
    else:
        editor["metadata"]["component"]["hashes"][0]["content"] = "0" * 64
    gt_sbom.write(editor, sidecar)

    # Model a packaging mistake before the checksums and manifest were produced.
    listed = release.assets() - {release.ROOT_FILE, release.SUMS, "install.ps1", "install.sh"}
    (directory / release.SUMS).write_bytes(release.sums(directory, listed).encode())
    for row in manifest["artifacts"]:
        row["sha256"] = release.checks.sha256_file(directory / row["artifact"])
    release.check_manifest(manifest, directory, SHA)
    report = tmp_path / "report.json"
    report.write_text(json.dumps(manifest))
    monkeypatch.setattr(release, "verify", lambda path: None)
    with pytest.raises(ValueError, match="SBOM"):
        release.check_release(directory, report, signed=False)


def test_manifest_rejects_every_incomplete_result_and_wrong_input(candidate):
    directory, manifest = candidate
    release.check_manifest(manifest, directory, SHA)
    for field, wrong in {
        "schema": 2,
        "mode": "dry-run",
        "commit": "b" * 40,
        "version": "0.0.1",
        "published": True,
        "result": "incomplete",
        "blockers": ["unconfirmed"],
        "reasons": ["failed"],
        "validators_not_run": ["conformance"],
        "destinations": {"not publishable": ["x"]},
        "version_agreement": {"result": "failed"},
    }.items():
        with pytest.raises(ValueError):
            release.check_manifest({**manifest, field: wrong}, directory, SHA)
    entries = manifest["artifacts"]
    for invalid in (entries[1:], entries + [entries[0]]):
        with pytest.raises(ValueError):
            release.check_manifest({**manifest, "artifacts": invalid}, directory, SHA)
    native = next(a for a in entries if a["origin"] == "prebuilt")
    for field, wrong in {
        "stand_in": True,
        "origin": "built here",
        "result": "failed",
        "sha256": "0" * 64,
        "validators": [],
        "path": "render/test",
        "stores": [],
    }.items():
        changed = [{**a, field: wrong} if a is native else a for a in entries]
        with pytest.raises(ValueError):
            release.check_manifest({**manifest, "artifacts": changed}, directory, SHA)


def test_rewriting_a_manifest_cannot_hide_changed_sums_or_extra_files(candidate):
    directory, manifest = candidate
    artifact = directory / release.SUMS
    artifact.write_bytes(artifact.read_bytes().split(b"\n", maxsplit=1)[1])
    next(row for row in manifest["artifacts"] if row["artifact"] == release.SUMS)["sha256"] = (
        release.checks.sha256_file(artifact)
    )
    with pytest.raises(ValueError, match="SHA256SUMS"):
        release.check_manifest(manifest, directory, SHA)
    extra = directory / ".log"
    extra.write_bytes(b"unrelated")
    with pytest.raises(ValueError, match="unexpected"):
        release.inventory(directory, release.assets())
    extra.unlink()
    artifact.unlink()
    artifact.symlink_to(directory / "install.sh")
    with pytest.raises(ValueError, match="regular"):
        release.inventory(directory, release.assets())


def test_vsix_with_original_pin_but_different_executable_is_refused(tmp_path):
    target = release.CONFIG.target("windows-x64")
    raw = fake_prebuilt(tmp_path / "input", [target.name])
    root = release.unpack(raw, target.name, tmp_path / "unpacked")
    vsix = tmp_path / release.vsix_name(target)
    make_vsix(vsix, root, target, alter=True)
    with pytest.raises(ValueError, match="VSIX payload differs"):
        release.check_vsix(vsix, root, target)


def test_native_approval_and_real_sealed_archive_layout(tmp_path, monkeypatch):
    raw = fake_prebuilt(tmp_path / "input")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "outputs"))
    monkeypatch.delenv("APPLE_TEAM_ID", raising=False)
    monkeypatch.delenv("WINDOWS_SIGNER_THUMBPRINT", raising=False)
    for name in ("darwin-x64", "windows-x64"):
        work = tmp_path / name
        release.unpack(raw, name, work)
        with pytest.raises(ValueError, match="no approved"):
            release.prepare(work, name, tmp_path / "must-not-exist")
    assert not (tmp_path / "must-not-exist").exists()

    name = "linux-x64"
    work, output = tmp_path / name, tmp_path / "sealed"
    folder = release.unpack(raw, name, work)
    monkeypatch.chdir(ROOT)
    release.prepare(work, name, output)
    seen = []

    def fake_sign(path, _bundle):
        seen.append(path.name)
        for file in release.bundles(path):
            file.write_bytes(b"offline fixture")

    monkeypatch.setattr(release, "sign", fake_sign)
    release.pack(work, name, output, tmp_path / "dummy")
    assert seen == ["guardtrellis", release.delivery.MANIFEST_NAME]
    rebuilt = release.unpack(output, name, tmp_path / "again")
    assert {p.name for p in rebuilt.iterdir()} == {p.name for p in folder.iterdir()}
    archive = output / release.CONFIG.archive_name(VERSION, name)
    sidecar = output / release.CONFIG.sbom_name(archive.name)
    assert not release.checks.sbom_problems(sidecar, artifact=archive, version=VERSION)


# --- the Wave 4 evidence only a signed release has ---------------------------------------------


def fuzz_report() -> dict:
    ready = release.readiness
    policy = ready.ev.load_thresholds()["property_tests"]
    ok = {"ok": True, "counts": dict(total=1, passed=1, error=0, failed=0, skipped=0, xfailed=0, xpassed=0)}
    rows = [
        {
            "test": f"{file}::{func}",
            "host": host,
            "outcome": "passed",
            "seed": policy["seed"],
            "example_database": False,
            "valid_examples": policy["min_examples"],
            "max_examples": policy["min_examples"],
        }
        for file, func, host in ready.robustness.hypothesis_rows(
            ready.robustness.FUZZ_FILE, ready.robustness.FUZZ_TARGETS
        )
    ]
    return {
        "commit": SHA,
        "measured_on": ready.ev.today().isoformat(),
        "metrics": {"fuzz_ok": True},
        "details": {"fuzz": {"fuzz_targets": ok, "hostile_content": ok, "hypothesis": {"tests": rows}}},
    }


@pytest.fixture
def registry(monkeypatch):
    """PyPI and GitHub as they read once the SDK is published and main is scanned."""
    files = [f"guardtrellis-{VERSION}-py3-none-any.whl", f"guardtrellis-{VERSION}.tar.gz"]
    publisher = {"kind": "GitHub", "repository": REPO, "workflow": "release.yml"}
    replies = {
        "files": files,
        "bundle": {"publisher": publisher, "attestations": [{}]},
        "scans": [
            {"commit_sha": SHA, "tool": {"name": "CodeQL"}, "error": "", "category": f"/language:{name}"}
            for name in ("python", "actions", "javascript-typescript")
        ],
    }

    def get(*command):
        if command[0] == "gh":
            return replies["scans"]
        if command[-1].endswith("/provenance"):
            return {"attestation_bundles": [replies["bundle"]]}
        return replies["files"] and {"urls": [{"filename": name} for name in replies["files"]]}

    monkeypatch.setattr(release, "_get", get)
    monkeypatch.setattr(release.readiness.ev, "checkout", lambda root: SHA)
    monkeypatch.setenv("GITHUB_SHA", SHA)
    return replies


def evidence(folder, report=None):
    folder.mkdir()
    (folder / "robustness.json").write_text(json.dumps(report or fuzz_report()))
    release.write_evidence(folder, "f" * 64)
    names = ("release_security", "distribution")
    return [json.loads((folder / f"{name}.json").read_text()) for name in names]


def test_the_signed_release_measures_its_own_security(tmp_path, registry):
    security, channels = evidence(tmp_path / "all")
    assert security["commit"] == channels["commit"] == SHA
    assert all(security["metrics"].values()) and len(security["metrics"]) == 7
    assert channels["metrics"] == {
        "channels_planned": len(release.readiness.CHANNELS),
        "channels_published": 1,
    }
    registry["files"] = None  # not on PyPI yet
    security, channels = evidence(tmp_path / "unpublished")
    assert [k for k, v in security["metrics"].items() if not v] == ["trusted_publishing"]
    assert channels["metrics"]["channels_published"] == 0


@pytest.mark.parametrize("change", ["repository", "workflow", "no attestation", "missing file"])
def test_pypi_files_from_anywhere_else_earn_nothing(registry, change):
    assert release.pypi_provenance()
    if change == "missing file":
        registry["files"].pop()
    elif change == "no attestation":
        registry["bundle"]["attestations"] = []
    else:
        registry["bundle"]["publisher"][change] = "other"
    assert not release.pypi_provenance()


def test_a_partial_failed_or_older_scan_earns_nothing(registry):
    assert release.code_scanned(SHA)
    assert not release.code_scanned("b" * 40)
    registry["scans"][0]["error"] = "failed"
    assert not release.code_scanned(SHA)
    registry["scans"].pop(0)
    assert not release.code_scanned(SHA)


def test_evidence_of_another_commit_or_already_there_is_refused(tmp_path, registry):
    with pytest.raises(ValueError, match="another commit"):
        evidence(tmp_path / "other", {**fuzz_report(), "commit": "b" * 40})
    evidence(tmp_path / "twice")
    with pytest.raises(ValueError, match="unexpected release_security"):
        release.write_evidence(tmp_path / "twice", "f" * 64)


def test_the_final_gate_runs_on_signed_files_and_before_publication():
    jobs = needs("yaml").safe_load((ROOT / WORKFLOW).read_text())["jobs"]
    waves = {
        name: [w for w in (3, 4) if f"gate.py --wave {w}" in str(job.get("steps"))]
        for name, job in jobs.items()
    }
    # Wave 4 needs signatures: asked for in preflight, it could never pass.
    assert {name: w for name, w in waves.items() if w} == {"preflight": [3], "verify": [4]}
    steps = [step.get("run", "") for step in jobs["verify"]["steps"]]
    signed = next(i for i, run in enumerate(steps) if "platform_release.py verify" in run)
    assert signed < next(i for i, run in enumerate(steps) if "--wave 4" in run)
