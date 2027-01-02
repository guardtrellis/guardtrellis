#!/usr/bin/env python3
"""Validate the handoffs in release-platform.yml. Standard library and in-tree tools only.

Nothing in a dispatch, environment, artifact or tag can lift the source hold. Never
accept a manifest as an instruction about which paths to sign or upload.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "packaging"), str(ROOT / "sdk/src"), str(ROOT / "scripts/release")]

import gt_targets as targets  # noqa: E402
import readiness  # noqa: E402
import release_checks as checks  # noqa: E402
from binary import build  # noqa: E402
from guardtrellis import delivery  # noqa: E402
from sbom import gt_sbom  # noqa: E402

HOLD = "Native signing providers, protected environments and release approval are outstanding"
CONFIG = targets.load()
VERSION = targets.check_version((ROOT / "VERSION").read_text().strip())
TRUST = CONFIG.section("attestation")
REF = TRUST["source_ref"].format(version=VERSION)
EXTENSION = json.loads((ROOT / "arms/vscode/package.json").read_bytes())
PUBLISHER = "guardtrellis"
BUILD_PYTHON = "3.12.11"
ROOT_FILE = TRUST["trusted_root"]
SUMS = CONFIG.checksums_name
SUFFIXES = (TRUST["attestation_suffix"], TRUST["signature_suffix"])


def require(condition: object, message: str) -> None:
    if not condition:
        raise ValueError(message)


def source(env: dict[str, str], head: str, main: str, tag: str) -> None:
    """One manual run of the reviewed workflow at the protected release tag."""
    expected = {
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REPOSITORY": TRUST["repo"],
        "GITHUB_REF": REF,
        "GITHUB_REF_PROTECTED": "true",
        "GITHUB_WORKFLOW_REF": f"{TRUST['signer_workflow']}@{REF}",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_SHA": head,
        "GITHUB_WORKFLOW_SHA": head,
        "REVIEWED_COMMIT": head,
    }
    require(re.fullmatch("[0-9a-f]{40}", head) and head == main == tag, "release commit mismatch")
    for key, value in expected.items():
        require(env.get(key) == value, f"release source mismatch in {key}")
    require(EXTENSION["publisher"] == PUBLISHER, "organisation publisher is not configured")


def evidence_run(run: dict, sha: str) -> None:
    """Use the main-branch SDK run as evidence only, never as a source of binaries."""
    require(
        run.get("repository", {}).get("full_name") == TRUST["repo"]
        and run.get("head_repository", {}).get("full_name") == TRUST["repo"]
        and run.get("head_branch") == "main"
        and run.get("head_sha") == sha
        and run.get("path") == ".github/workflows/sdk.yml"
        and run.get("event") in ("push", "workflow_dispatch")
        and run.get("run_attempt") == 1
        and run.get("conclusion") == "success",
        "expected a successful first SDK run on this main commit",
    )


def protection(environment: dict, policies: dict) -> None:
    rules = environment.get("protection_rules", [])
    allowed = policies.get("branch_policies", [])
    require(
        environment.get("can_admins_bypass") is False
        and any(
            r.get("type") == "required_reviewers"
            and r.get("prevent_self_review") is True
            and r.get("reviewers")
            for r in rules
        )
        and (environment.get("deployment_branch_policy") or {}).get("custom_branch_policies")
        is True
        and policies.get("total_count") == len(allowed) == 1
        and allowed[0].get("type") == "tag"
        and allowed[0].get("name") == REF.removeprefix("refs/tags/"),
        "require independent review, no admin bypass and only the release tag",
    )


def preflight() -> None:
    require(not HOLD, f"Platform release on hold. {HOLD}")
    run = os.environ["EVIDENCE_RUN"]
    require(re.fullmatch("[1-9][0-9]*", run), "expected a numeric evidence run id")
    api = ["gh", "api", "--method", "GET"]
    repo = f"repos/{TRUST['repo']}"
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    main, tag = (
        subprocess.check_output([*api, f"{repo}/commits/{ref}", "--jq", ".sha"], text=True).strip()
        for ref in ("main", REF)
    )
    source(dict(os.environ), head, main, tag)
    evidence_run(json.loads(subprocess.check_output([*api, f"{repo}/actions/runs/{run}"])), head)
    for name in ("platform-signing", "platform-publish"):
        url = f"{repo}/environments/{name}"
        protection(
            json.loads(subprocess.check_output([*api, url])),
            json.loads(subprocess.check_output([*api, url + "/deployment-branch-policies"])),
        )


def pkg_name(target: str) -> str:
    return CONFIG.section("macos_pkg")["name"].format(version=VERSION, target=target)


def vsix_name(target: targets.Target) -> str:
    return CONFIG.section("vsix")["name"].format(
        extension=EXTENSION["name"], vscode_target=target.vscode_target, version=VERSION
    )


def native_files() -> set[str]:
    names = set()
    for name, target in CONFIG.targets.items():
        archive = CONFIG.archive_name(VERSION, name)
        names.update((archive, CONFIG.sbom_name(archive), CONFIG.manifest_asset(VERSION, name)))
        if target.os == "darwin":
            names.add(pkg_name(name))
    return names


def assets() -> set[str]:
    """The GitHub release. No logs, package-manager previews or other store inputs."""
    packages = {f"guardtrellis-{VERSION}-py3-none-any.whl", f"guardtrellis-{VERSION}.tar.gz"}
    packages.update(vsix_name(t) for t in CONFIG.targets.values())
    return (
        native_files()
        | packages
        | {CONFIG.sbom_name(p) for p in packages}
        | {
            SUMS,
            ROOT_FILE,
            "install.sh",
            "install.ps1",
            f"guardtrellis-claude-code-{VERSION}.zip",
            f"guardtrellis-cursor-{VERSION}.zip",
        }
    )


def inventory(directory: Path, expected: set[str]) -> None:
    files = list(directory.iterdir())
    require(
        not directory.is_symlink()
        and all(p.is_file() and not p.is_symlink() and p.stat().st_size for p in files),
        "expected regular, non-empty files",
    )
    require({p.name for p in files} == expected, f"unexpected or missing files in {directory.name}")


def sums(directory: Path, names: set[str]) -> str:
    return checks.format_sums({n: checks.sha256_file(directory / n) for n in names})


def assemble(directory: Path) -> None:
    inventory(directory, native_files() | {ROOT_FILE})
    require(not checks.trusted_root_problems(directory / ROOT_FILE), "invalid trusted root")
    (directory / SUMS).write_bytes(sums(directory, native_files()).encode("ascii"))


def check_manifest(manifest: dict, directory: Path, sha: str) -> None:
    expected = {
        "schema": 1,
        "version": VERSION,
        "commit": sha,
        "mode": "release",
        "published": False,
        "result": "passed",
        "blockers": [],
        "reasons": [],
        "validators_not_run": [],
    }
    for key, value in expected.items():
        require(manifest[key] == value, f"invalid release manifest field {key}")
    require(manifest["version_agreement"]["result"] == "passed", "version disagreement")
    require(manifest["destinations"]["not publishable"] == [], "unpublishable inputs")
    seen = set()
    required = assets()
    for item in manifest["artifacts"]:
        name = item["artifact"]
        require(name not in seen, "duplicate artifact")
        seen.add(name)
        require(
            item["result"] == "passed"
            and item["stand_in"] is False
            and item["origin"] in ("prebuilt", "built here")
            and item["validators"]
            and all(c["result"] == "passed" for c in item["validators"]),
            f"unchecked artifact {name}",
        )
        if name not in required:
            require("github-release" not in item["stores"], "unexpected release asset")
            continue
        require(
            "github-release" in item["stores"] and item["path"] == f"assets/{name}",
            f"wrong release path for {name}",
        )
        if name in native_files():
            require(item["origin"] == "prebuilt", f"not prebuilt: {name}")
        require(item["sha256"] == checks.sha256_file(directory / name), f"digest mismatch: {name}")
    require(required <= seen, "release manifest is incomplete")
    pinned = {ROOT_FILE, SUMS, "install.sh", "install.ps1"}
    require(
        (directory / SUMS).read_bytes() == sums(directory, required - pinned).encode("ascii"),
        "SHA256SUMS coverage or digest mismatch",
    )
    require(not checks.trusted_root_problems(directory / ROOT_FILE), "invalid trusted root")


def unpack(directory: Path, name: str, scratch: Path) -> Path:
    target = build.load_target(name, VERSION)
    report = checks.archive_problems(
        directory / target.archive,
        directory / target.manifest_asset,
        root_name=target.root,
        executable=target.executable,
        manifest_name=target.manifest,
        target=name,
        scratch=scratch,
        verify_build=delivery.verify_build,
    )
    require(
        not report.problems and report.version == VERSION and report.root,
        f"invalid binary archive: {name}",
    )
    root = report.root
    require(not any(p.is_symlink() for p in root.rglob("*")), "links cannot ship in a VSIX")
    require(not (root / delivery.RECEIPT_NAME).exists(), "unexpected installation receipt")
    return root


def check_vsix(path: Path, root: Path, target: targets.Target) -> None:
    """Compare *all* embedded bytes, including the executable and both pairs of bundles."""
    vsix = checks.read_vsix(path)
    binary_dir = CONFIG.section("vsix")["binary_dir"]
    require(
        not checks.vsix_problems(
            vsix, version=VERSION, vscode_target=target.vscode_target, binary_dir=binary_dir
        ),
        f"invalid VSIX: {path.name}",
    )
    require(
        vsix.package["publisher"] == PUBLISHER and vsix.package["name"] == EXTENSION["name"],
        "wrong extension identity",
    )
    require(
        vsix.binary_pin["manifest_sha256"] == checks.sha256_file(root / delivery.MANIFEST_NAME),
        "wrong VSIX manifest pin",
    )
    prefix = f"extension/{binary_dir}/"
    expected = {prefix + p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_file()}
    require(len(set(vsix.names)) == len(vsix.names), "duplicate VSIX member")
    with zipfile.ZipFile(path) as z:
        names = {n for n in z.namelist() if n.startswith(prefix) and not n.endswith("/")}
        require(names == expected.keys(), f"unexpected or missing binary payload in {path.name}")
        for name, local in expected.items():
            with z.open(name) as member:
                digest = hashlib.file_digest(member, "sha256").hexdigest()
            require(checks.sha256_file(local) == digest, f"VSIX payload differs: {name}")


def check_sboms(directory: Path, root: Path, target: targets.Target) -> None:
    """Reconstruct the CLI inventory from the checked files, even if both SBOMs agree."""
    archive = directory / CONFIG.archive_name(VERSION, target.name)
    expected = gt_sbom.python_sbom(
        ROOT / "sdk/uv.lock",
        archive,
        VERSION,
        target=target.name,
        python=BUILD_PYTHON,
        pyinstaller=True,
        build=root,
    )
    actual = json.loads((directory / CONFIG.sbom_name(archive.name)).read_bytes())
    # The native job and the two independent checks run at different times.
    for document in (actual, expected):
        require(
            isinstance(document, dict) and isinstance(document.get("metadata"), dict),
            f"invalid SBOM for {archive.name}",
        )
        document["metadata"].pop("timestamp", None)
    require(actual == expected, f"CLI SBOM differs from the build for {archive.name}")

    vsix = directory / vsix_name(target)
    editor = json.loads((directory / CONFIG.sbom_name(vsix.name)).read_bytes())
    require(
        isinstance(editor, dict)
        and editor.get("bomFormat") == "CycloneDX"
        and editor.get("specVersion") == gt_sbom.SPEC_VERSION
        and isinstance(editor.get("metadata"), dict)
        and isinstance(editor.get("components"), list),
        f"invalid SBOM for {vsix.name}",
    )

    def check_component(component: dict, name: str, file: Path, properties: dict) -> None:
        require(
            isinstance(component, dict)
            and component.get("name") == name
            and component.get("version") == VERSION
            and component.get("hashes") == [{"alg": "SHA-256", "content": checks.sha256_file(file)}]
            and isinstance(component.get("properties"), list),
            f"wrong SBOM component for {file.name}",
        )
        for key, value in properties.items():
            matches = [
                p.get("value")
                for p in component["properties"]
                if isinstance(p, dict) and p.get("name") == f"guardtrellis:{key}"
            ]
            require(matches == [value], f"wrong SBOM {key} for {file.name}")

    check_component(
        editor["metadata"].get("component"),
        EXTENSION["name"],
        vsix,
        {"artifact": vsix.name, "vscode-target": target.vscode_target},
    )
    project = CONFIG.section("project")["name"]
    matches = [
        c
        for c in editor["components"]
        if isinstance(c, dict) and c.get("bom-ref") == f"{project}-binary@{VERSION}"
    ]
    require(len(matches) == 1, f"expected one CLI in the SBOM for {vsix.name}")
    check_component(
        matches[0],
        project,
        root / target.executable,
        {
            "target": target.name,
            "path": f"{CONFIG.section('vsix')['binary_dir']}/{target.executable}",
        },
    )
    require(
        matches[0].get("components") == expected["components"],
        f"nested CLI SBOM differs from the build for {vsix.name}",
    )


def bundles(path: Path) -> tuple[Path, Path]:
    return (path.with_name(path.name + SUFFIXES[0]), path.with_name(path.name + SUFFIXES[1]))


def verify(path: Path) -> None:
    provenance, signature = bundles(path)
    require(
        all(
            p.is_file() and not p.is_symlink() and p.stat().st_size for p in (provenance, signature)
        ),
        f"missing bundles for {path.name}",
    )
    subprocess.run(
        [
            "gh",
            "attestation",
            "verify",
            str(path),
            "--bundle",
            str(provenance),
            "--repo",
            TRUST["repo"],
            "--signer-workflow",
            TRUST["signer_workflow"],
            "--source-ref",
            REF,
            "--source-digest",
            os.environ["GITHUB_SHA"],
            "--deny-self-hosted-runners",
        ],
        check=True,
    )
    subprocess.run(
        [
            "cosign",
            "verify-blob",
            "--bundle",
            str(signature),
            "--certificate-identity",
            TRUST["certificate_identity"].format(version=VERSION),
            "--certificate-oidc-issuer",
            TRUST["oidc_issuer"],
            str(path),
        ],
        check=True,
    )


def sign(path: Path, bundle: Path) -> None:
    require(not HOLD, "signing is on hold")
    provenance, signature = bundles(path)
    require(not provenance.exists() and not signature.exists(), "refusing existing signatures")
    shutil.copyfile(bundle, provenance)
    subprocess.run(
        ["cosign", "sign-blob", "--yes", "--bundle", str(signature), str(path)], check=True
    )
    verify(path)


def check_release(directory: Path, manifest: Path, signed: bool) -> str:
    names = assets()
    if signed:
        names |= {n + ext for n in names for ext in SUFFIXES}
    inventory(directory, names)
    check_manifest(json.loads(manifest.read_bytes()), directory, os.environ["GITHUB_SHA"])
    for name, target in CONFIG.targets.items():
        with tempfile.TemporaryDirectory() as scratch:
            root = unpack(directory, name, Path(scratch) / "archive")
            check_sboms(directory, root, target)
            verify(root / target.executable)
            verify(root / delivery.MANIFEST_NAME)
            check_vsix(directory / vsix_name(target), root, target)
    if signed:
        for name in sorted(assets()):
            verify(directory / name)
        # Includes both kinds of bundles. The upload job recomputes this after download.
        digest = hashlib.sha256(sums(directory, names).encode("ascii")).hexdigest()
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
            print(f"sha256={digest}", file=stream)
        return digest
    return ""


def _get(*command: str) -> object:
    """Public or repository metadata as JSON; None when it cannot be read (counts as absent)."""
    result = subprocess.run(
        command, check=False, stdin=subprocess.DEVNULL, capture_output=True, timeout=60
    )
    try:
        return json.loads(result.stdout) if result.returncode == 0 else None
    except ValueError:
        return None


def pypi_provenance() -> bool:
    """Every PyPI file of VERSION was published by this repository's release.yml."""
    fetch = ("curl", "-qfsS", "--proto", "=https", "--max-time", "45")
    data = _get(*fetch, f"https://pypi.org/pypi/guardtrellis/{VERSION}/json")
    files = [f["filename"] for f in data["urls"]] if isinstance(data, dict) else []
    expected = {f"guardtrellis-{VERSION}-py3-none-any.whl", f"guardtrellis-{VERSION}.tar.gz"}
    if set(files) != expected:
        return False
    for name in files:
        url = f"https://pypi.org/integrity/guardtrellis/{VERSION}/{name}/provenance"
        found = _get(*fetch, url)
        bundles_ = found.get("attestation_bundles") if isinstance(found, dict) else None
        if not bundles_ or not all(
            b["publisher"].get("kind") == "GitHub"
            and b["publisher"].get("repository") == TRUST["repo"]
            and b["publisher"].get("workflow") == "release.yml"
            and b.get("attestations")
            for b in bundles_
        ):
            return False
    return True


def code_scanned(sha: str) -> bool:
    """CodeQL finished without an error for every language on this main commit."""
    path = f"repos/{TRUST['repo']}/code-scanning/analyses?ref=refs/heads/main&per_page=100"
    scans = _get("gh", "api", "--method", "GET", path)
    languages = set()
    for scan in scans if isinstance(scans, list) else []:
        if scan["commit_sha"] == sha and scan["tool"]["name"] == "CodeQL":
            if scan["error"]:
                return False
            languages.update(re.findall(r"language:([a-z-]+)", scan["category"]))
    return languages >= readiness.LANGUAGES


def write_evidence(evidence: Path, digest: str) -> None:
    """The two Wave 4 dimensions only a signed release can show. Call only after
    check_release(signed=True): it checked every signature, provenance bundle and SBOM, and
    the attested executables exist only because prepare() accepted their native signatures."""
    ev = readiness.ev
    sha = ev.checkout(ROOT)
    require(sha == os.environ["GITHUB_SHA"], "evidence must name the release commit")
    report, _ = readiness.read_json(evidence / "robustness.json")
    require(report["commit"] == sha, "robustness evidence names another commit")
    limits = ev.load_thresholds(ROOT / "gates/thresholds.toml")
    day = dt.date.fromisoformat(report["measured_on"])
    age = (ev.today() - day).days
    require(0 <= age <= limits["evidence"]["max_age_days"], "invalid evidence age")
    targets_fuzzed = readiness.fuzz_count(report, limits)
    pypi = pypi_provenance()
    metrics = {
        "trusted_publishing": pypi,
        "attestations": True,
        "macos_signed": True,
        "windows_signed": True,
        "sbom": True,
        "code_scanning": code_scanned(sha),
        "fuzzing": True,
    }
    common = {"scope": "signed release candidate", "version": VERSION, "files_sha256": digest}
    channels = {
        "channels_planned": len(readiness.CHANNELS),
        "channels_published": int(pypi),  # this run has published nothing yet
    }
    for name, values, details, measured in (
        ("release_security", metrics, {**common, "fuzz_targets": targets_fuzzed}, day),
        ("distribution", channels, {**common, "published": ["pypi"] if pypi else []}, ev.today()),
    ):
        path = evidence / f"{name}.json"
        require(not path.exists() and not path.is_symlink(), f"unexpected {name} evidence")
        ev.write_json(path, ev.envelope(values, details, measured_on=measured, sha=sha))


def prepare(directory: Path, name: str, output: Path) -> None:
    """Run only after native signing. A provider must operate on the verified unpacked tree."""
    target = build.load_target(name, VERSION)
    root = directory / target.root
    binary = root / target.executable
    manifest = root / target.manifest
    require(
        not any(p.exists() or p.is_symlink() for f in (binary, manifest) for p in bundles(f)),
        "unexpected pre-existing bundles",
    )
    require(not any(p.is_symlink() for p in root.rglob("*")), "unexpected link after signing")
    if target.os == "darwin":
        team = os.environ.get("APPLE_TEAM_ID", "")
        require(re.fullmatch(r"[A-Z0-9]{10}", team), "no approved Apple team")
        subprocess.run(["codesign", "--verify", "--strict", "--verbose=2", str(binary)], check=True)
        info = subprocess.run(
            ["codesign", "--display", "--verbose=4", str(binary)],
            check=True,
            text=True,
            capture_output=True,
        ).stderr.splitlines()
        require(
            f"TeamIdentifier={team}" in info
            and any(line.startswith("Authority=Developer ID Application:") for line in info)
            and any(line.startswith("Timestamp=") for line in info)
            and any("flags=" in line and "runtime" in line for line in info),
            "expected the approved Developer ID, secure timestamp and hardened runtime",
        )
    elif target.os == "windows":
        require(os.environ.get("WINDOWS_SIGNER_THUMBPRINT"), "no approved Windows signer")
        subprocess.run(
            [
                "pwsh",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                """
            $ErrorActionPreference = "Stop"
            $sig = Get-AuthenticodeSignature -LiteralPath $env:GT_BINARY
            if ($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate -or
                !$env:WINDOWS_SIGNER_THUMBPRINT -or
                $sig.SignerCertificate.Thumbprint -ne $env:WINDOWS_SIGNER_THUMBPRINT) {
                throw 'Expected a valid timestamped signature from the approved publisher'
            }
        """,
            ],
            check=True,
            env={**os.environ, "GT_BINARY": str(binary)},
        )
    output.mkdir()
    digest = build.write_manifest(root, target, VERSION, output)
    build.check_manifest(root, digest)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        print(f"binary={binary.as_posix()}", file=stream)
        print(f"manifest={manifest.as_posix()}", file=stream)


def pack(directory: Path, name: str, output: Path, bundle: Path) -> None:
    target = build.load_target(name, VERSION)
    root = directory / target.root
    manifest = output / target.manifest_asset
    digest = checks.sha256_file(manifest)
    build.check_manifest(root, digest)
    for path in (root / target.executable, root / target.manifest):
        sign(path, bundle)
    build.check_manifest(root, digest)
    archive = build.archive(root, target, output)
    subprocess.run(
        [
            sys.executable,
            "packaging/sbom/gt_sbom.py",
            "binary",
            "--lock",
            "sdk/uv.lock",
            "--target",
            name,
            "--python",
            BUILD_PYTHON,
            "--version",
            VERSION,
            "--artifact",
            str(archive),
            "--build",
            str(root),
        ],
        check=True,
    )
    if target.os == "darwin":
        with tempfile.TemporaryDirectory() as scratch:
            release = Path(scratch)
            shutil.copyfile(archive, release / archive.name)
            (release / SUMS).write_bytes(sums(release, {archive.name}).encode("ascii"))
            subprocess.run(
                [
                    sys.executable,
                    "packaging/macos/build_pkg.py",
                    "--target",
                    name,
                    "--version",
                    VERSION,
                    "--release-dir",
                    str(release),
                    "--out",
                    str(output),
                ],
                env={**os.environ, "GT_PKG_REQUIRE_SIGNING": "1"},
                check=True,
            )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "step",
        choices=("preflight", "unpack", "prepare", "pack", "assemble", "check", "sign", "verify"),
    )
    step = parser.parse_args().step
    if step == "preflight":
        preflight()
        return
    temp = Path(os.environ["RUNNER_TEMP"])
    release = temp / "release"
    work, output = temp / "unpacked", temp / "sealed"
    if step == "unpack":
        unpack(temp / "binary", os.environ["TARGET"], work)
    elif step == "prepare":
        prepare(work, os.environ["TARGET"], output)
    elif step == "pack":
        pack(work, os.environ["TARGET"], output, Path(os.environ["BUNDLE"]))
    elif step == "assemble":
        assemble(temp / "inputs")
    else:
        directory = release / "assets"
        digest = check_release(
            directory, release / "release-manifest.json", signed=step == "verify"
        )
        if step == "verify":
            write_evidence(temp / "evidence", digest)
        if step == "sign":
            for name in sorted(assets()):
                sign(directory / name, Path(os.environ["BUNDLE"]))


if __name__ == "__main__":
    try:
        main()
    except (
        KeyError,
        ValueError,
        OSError,
        build.BuildError,
        subprocess.CalledProcessError,
    ) as error:
        sys.exit(f"platform release refused: {error}")
