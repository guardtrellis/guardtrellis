#!/usr/bin/env python3
"""Build one VS Code VSIX per platform with the guardtrellis binary inside (WS1.5).

    # Stage the editor separately for each target (arms/vscode/CONTRIBUTING.md).
    # Its manifest pin and third-party notices belong to that target's build.
    python packaging/vsix/build_platform_vsix.py --extension stage/linux-x64 \\
        --release-dir dist --targets linux-x64 --version 0.3.0 --out dist/vsix --sbom

    # From a matching one-folder directory or release archive:
    python packaging/vsix/build_platform_vsix.py --extension stage/linux-x64 --out dist/vsix \\
        --binary linux-x64=build/guardtrellis

vsce and its whole dependency tree come from packaging/vsix/tools/package-lock.json, which
pins every package with an integrity hash; they are installed with `npm ci --ignore-scripts`
into a temporary directory once per run, and vsce must be the version in
packaging/targets.toml ([vsix] vsce_version).

Targets may be named as release targets (windows-x64) or VS Code targets (win32-x64). For
each one: copy the extension to a staging directory, put the one-folder binary at
bin/guardtrellis/ (packaging/targets.toml, [vsix] binary_dir), make sure `files` or
.vscodeignore lets it in, run the pinned vsce (`vsce package --target <t>`), and then
open the VSIX and check that the binary is there byte for byte, executable on macOS and
Linux, and that the manifest names the target. The extension finds its binary at
<extensionPath>/bin/guardtrellis/guardtrellis[.exe].

Run it on Linux or macOS: a Windows file system cannot carry the executable bit that the
macOS and Linux binaries need, so building those targets on Windows is refused.

With --sbom, use an archive and its matching <archive>.cdx.json for each target. The
builder checks the inventories before packaging and nests each in its VSIX's SBOM.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent / "sbom"))

import gt_sbom  # noqa: E402
import gt_targets  # noqa: E402
from gt_targets import Config, ReleaseError, Target  # noqa: E402

_IGNORE = shutil.ignore_patterns(".git", "*.vsix")
PIN = "guardtrellis-binary.json"


@dataclass(frozen=True)
class Built:
    target: str
    vscode_target: str
    vsix: Path
    sha256: str
    binary_sha256: str
    sbom: Path | None = None


def resolve_target(name: str, config: Config) -> Target:
    for target in config.targets.values():
        if name in (target.name, target.vscode_target):
            return target
    known = ", ".join(sorted(t.vscode_target for t in config.targets.values()))
    raise ReleaseError(f"unknown target {name!r}; VS Code targets: {known}")


def _one_folder_from_archive(archive: Path, target: Target, scratch: Path) -> Path:
    scratch.mkdir(parents=True)
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                destination = (scratch / info.filename).resolve()
                if not destination.is_relative_to(scratch.resolve()):
                    raise ReleaseError(
                        f"{archive.name} holds a path outside the archive: {info.filename}"
                    )
            zf.extractall(scratch)
    elif archive.name.endswith(".tar.gz"):
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(scratch, filter="data")
    else:
        raise ReleaseError(f"not a release archive: {archive.name}")
    entries = list(scratch.iterdir())
    if len(entries) != 1 or not entries[0].is_dir():
        raise ReleaseError(f"{archive.name} must hold exactly one top-level directory")
    return entries[0]


def one_folder(path: Path, target: Target, scratch: Path) -> Path:
    """The one-folder build for `target` from a directory or a release archive."""
    folder = path if path.is_dir() else _one_folder_from_archive(path, target, scratch)
    exe = folder / target.executable
    if not exe.is_file() or exe.is_symlink():
        raise ReleaseError(f"{path} has no {target.executable}")
    if not target.is_windows and not os.access(exe, os.X_OK):
        raise ReleaseError(f"{target.executable} in {path} is not executable")
    # A VSIX is a zip: vsce ships a linked file as a copy and fails on a linked directory,
    # hiding why on GitHub Actions. A framework Python's build has both; build without one.
    for entry in folder.rglob("*"):
        if entry.is_symlink():
            raise ReleaseError(
                f"{entry.relative_to(folder)} in {path} is a symbolic link, "
                "which a VSIX cannot carry"
            )
    return folder


def stage_extension(
    extension: Path, folder: Path, stage: Path, binary_dir: str, version: str | None
) -> dict[str, Any]:
    # Links are copied as links and never written through: the files this function changes
    # must be regular files in the copy, and the binary's directory must hold no link.
    shutil.copytree(extension, stage, ignore=_IGNORE, symlinks=True)
    manifest_path = stage / "package.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ReleaseError(f"{extension}/package.json must be a regular file")
    manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
    if version is not None and manifest.get("version") != version:
        raise ReleaseError(
            f"{extension}/package.json has version {manifest.get('version')!r}, not {version}"
        )
    *parents, leaf = binary_dir.split("/")
    destination = gt_targets.ensure_dir(stage, *parents) / leaf
    if destination.is_symlink():
        raise ReleaseError(
            f"{extension}/{binary_dir} is a symbolic link; refusing to write through it"
        )
    if destination.exists():
        shutil.rmtree(destination)  # a real directory inside our own staging copy
    shutil.copytree(folder, destination, symlinks=True)
    pattern = f"{binary_dir}/**"
    if "files" in manifest:
        if pattern not in manifest["files"]:
            manifest["files"] = [*manifest["files"], pattern]
            gt_targets.write_file(manifest_path, json.dumps(manifest, indent=2) + "\n")
    elif (stage / ".vscodeignore").is_symlink() or (stage / ".vscodeignore").is_file():
        ignore = stage / ".vscodeignore"
        added = f"\n# Added by build_platform_vsix.py: the embedded binary ships.\n!{pattern}\n"
        gt_targets.write_file(ignore, ignore.read_text(encoding="utf-8") + added)
    return manifest


TOOLS = HERE / "tools"


def install_vsce(npm: str, node: str, into: Path, vsce_version: str) -> list[str]:
    """`npm ci` the pinned packaging tools into `into`; the command prefix that runs vsce."""
    lock = json.loads((TOOLS / "package-lock.json").read_text(encoding="utf-8"))
    locked = lock["packages"].get("node_modules/@vscode/vsce", {}).get("version")
    if locked != vsce_version:
        raise ReleaseError(
            f"the tools lockfile pins vsce {locked}, targets.toml says {vsce_version}"
        )
    gt_targets.ensure_dir(into)
    for name in ("package.json", "package-lock.json"):
        gt_targets.write_file(into / name, (TOOLS / name).read_bytes())
    result = subprocess.run(
        [npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
        cwd=into,
        env=_npm_env(),
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=900,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-500:]
        raise ReleaseError(f"npm ci of the pinned packaging tools failed: {detail}")
    package = into / "node_modules" / "@vscode" / "vsce"
    manifest = json.loads((package / "package.json").read_text(encoding="utf-8"))
    if manifest.get("version") != vsce_version:
        raise ReleaseError(f"npm ci installed vsce {manifest.get('version')}, not {vsce_version}")
    bin_entry = manifest["bin"]["vsce"] if isinstance(manifest["bin"], dict) else manifest["bin"]
    return [node, str(package / bin_entry)]


def vsce_command(
    vsce: list[str], target: Target, out: Path, pre_release: bool, no_dependencies: bool
) -> list[str]:
    command = [*vsce, "package", "--target", target.vscode_target, "--out", str(out)]
    if pre_release:
        command.append("--pre-release")
    if no_dependencies:
        command.append("--no-dependencies")
    return command


def check_vsix(vsix: Path, folder: Path, target: Target, binary_dir: str) -> str:
    """Check the packaged binary against its source; return the executable's SHA-256."""
    with zipfile.ZipFile(vsix) as zf:
        manifest = zf.read("extension.vsixmanifest").decode("utf-8")
        if f'TargetPlatform="{target.vscode_target}"' not in manifest:
            raise ReleaseError(
                f"{vsix.name} does not declare TargetPlatform {target.vscode_target}"
            )
        packed = {info.filename: info for info in zf.infolist()}
        for source in sorted(p for p in folder.rglob("*") if p.is_file() and not p.is_symlink()):
            relative = source.relative_to(folder).as_posix()
            entry = packed.get(f"extension/{binary_dir}/{relative}")
            if entry is None:
                raise ReleaseError(f"{vsix.name} is missing {binary_dir}/{relative}")
            if zf.read(entry) != source.read_bytes():
                raise ReleaseError(f"{vsix.name} has a different {binary_dir}/{relative}")
        exe_entry = packed[f"extension/{binary_dir}/{target.executable}"]
        if not target.is_windows and not (exe_entry.external_attr >> 16) & stat.S_IXUSR:
            raise ReleaseError(f"{vsix.name} lost the executable bit on {target.executable}")
        return gt_targets.sha256_file(folder / target.executable)


def check_binary_pin(vsix: Path, package: dict[str, Any], target: Target, config: Config) -> None:
    """Check the bytes the editor will read, before writing the VSIX or its SBOM."""
    pin_path = f"extension/{PIN}"
    binary_dir = config.section("vsix")["binary_dir"]
    build_path = f"extension/{binary_dir}/{config.section('archive')['manifest']}"
    with zipfile.ZipFile(vsix) as bundle:
        names = bundle.namelist()
        # GuardTrellis requires its pin even if accidentally omitted from the file list.
        requires_pin = package.get("name") == "guardtrellis-vscode" or PIN in (
            package.get("files") or []
        )
        if not requires_pin and pin_path not in names:
            return
        if names.count(pin_path) != 1 or names.count(build_path) != 1:
            raise ReleaseError(f"{vsix.name} needs exactly one {PIN} and one build manifest")
        raw = bundle.read(build_path)
        try:
            pin = json.loads(bundle.read(pin_path))
            build = json.loads(raw)
        except ValueError as error:
            raise ReleaseError(f"invalid {PIN} or build manifest in {vsix.name}") from error
    if (
        not isinstance(pin, dict)
        or pin.get("manifest_sha256") != hashlib.sha256(raw).hexdigest()
        or pin.get("version") != package["version"]
        or not isinstance(build, dict)
        or build.get("version") != package["version"]
        or build.get("target") != target.name
    ):
        raise ReleaseError(f"{PIN} does not match the {target.name} build for {vsix.name}")


def _npm_env() -> dict[str, str]:
    return dict(
        os.environ,
        npm_config_update_notifier="false",
        npm_config_fund="false",
        npm_config_audit="false",
    )


def npm_sbom(npm: str, stage: Path) -> dict[str, Any]:
    command = [npm, "sbom", "--sbom-format", "cyclonedx", "--omit", "dev"]
    if (stage / "package-lock.json").is_file():
        command.append("--package-lock-only")
    result = subprocess.run(
        command,
        cwd=stage,
        env=_npm_env(),
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=300,
    )
    if result.returncode != 0:
        raise ReleaseError(
            f"npm sbom failed (exit {result.returncode}): {result.stderr.strip()[-300:]}"
        )
    data: dict[str, Any] = json.loads(result.stdout)
    return data


def read_binary_sbom(archive: Path, target: str, config: Config) -> dict[str, Any]:
    """Bind the CLI inventory to the archive before copying its components into the VSIX."""
    path = archive.with_name(config.sbom_name(archive.name))
    if not path.is_file():
        raise ReleaseError(f"--sbom needs the {target} binary's SBOM: {path}")
    if not archive.is_file():
        raise ReleaseError(f"--sbom needs the {target} binary archive: {archive}")
    doc = json.loads(path.read_bytes())
    if (
        not isinstance(doc, dict)
        or doc.get("bomFormat") != "CycloneDX"
        or doc.get("specVersion") != "1.5"
        or not isinstance(doc.get("components"), list)
        or not doc["components"]
        or not all(isinstance(item, dict) and item.get("name") for item in doc["components"])
    ):
        raise ReleaseError(f"{path.name} needs a CycloneDX 1.5 CLI inventory")
    metadata = doc.get("metadata")
    subject = metadata.get("component") if isinstance(metadata, dict) else None
    if not isinstance(subject, dict) or subject.get("name") != config.section("project")["name"]:
        raise ReleaseError(f"{path.name} names no GuardTrellis binary")
    properties = subject.get("properties")
    if not isinstance(properties, list):
        raise ReleaseError(f"{path.name} is missing the binary properties")
    for key, expected in (("guardtrellis:target", target), ("guardtrellis:artifact", archive.name)):
        values = [
            p.get("value") for p in properties if isinstance(p, dict) and p.get("name") == key
        ]
        if values != [expected]:
            raise ReleaseError(f"{path.name} must identify {key} as {expected} exactly once")
    if subject.get("hashes") != [{"alg": "SHA-256", "content": gt_targets.sha256_file(archive)}]:
        raise ReleaseError(f"{path.name} does not carry the SHA-256 of {archive.name}")
    return doc


def build_one(
    extension: Path,
    target: Target,
    binary: Path,
    out_dir: Path,
    config: Config,
    *,
    version: str | None,
    pre_release: bool,
    no_dependencies: bool,
    binary_sbom: dict[str, Any] | None,
    vsce: list[str],
) -> Built:
    if os.name == "nt" and not target.is_windows:
        raise ReleaseError(
            f"build {target.vscode_target} on Linux or macOS: Windows drops the executable bit"
        )
    vsix_cfg = config.section("vsix")
    binary_dir = str(vsix_cfg["binary_dir"])
    real_extension = extension.resolve()
    real_temp = Path(tempfile.gettempdir()).resolve()
    if real_temp.is_relative_to(real_extension):
        raise ReleaseError("the temporary directory must lie outside the extension folder")
    with tempfile.TemporaryDirectory(prefix="guardtrellis-vsix.") as tmp:
        scratch = Path(tmp)
        # vsce and npm run only in this fresh staging copy, never in the extension folder or
        # anywhere else of the user's.
        real_extension, real_scratch = extension.resolve(), scratch.resolve()
        if real_scratch.is_relative_to(real_extension) or real_extension.is_relative_to(
            real_scratch
        ):
            raise ReleaseError("the temporary directory must lie outside the extension folder")
        folder = one_folder(binary, target, scratch / "binary")
        stage = scratch / "extension"
        manifest = stage_extension(extension, folder, stage, binary_dir, version)
        ext_version = str(manifest.get("version"))
        ext_name = str(manifest.get("name"))
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", ext_name) or ".." in ext_name:
            raise ReleaseError(f"extension name {ext_name!r} cannot be used in a file name")
        gt_targets.check_version(ext_version)
        name = str(vsix_cfg["name"]).format(
            extension=ext_name, vscode_target=target.vscode_target, version=ext_version
        )
        gt_targets.ensure_dir(out_dir)
        staged_vsix = scratch / name
        command = vsce_command(vsce, target, staged_vsix, pre_release, no_dependencies)
        result = subprocess.run(
            command,
            cwd=stage,
            env=_npm_env(),
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=900,
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()[-500:]
            raise ReleaseError(f"vsce package --target {target.vscode_target} failed: {detail}")
        binary_sha = check_vsix(staged_vsix, folder, target, binary_dir)
        check_binary_pin(staged_vsix, manifest, target, config)
        sbom_path = None
        if binary_sbom is not None:
            npm = shutil.which("npm")
            if npm is None:
                raise ReleaseError("npm is needed for --sbom")
            npm_document = npm_sbom(npm, stage)
            # npm uses the temporary directory name ("extension") for the root component.
            subject = npm_document.get("metadata", {}).get("component")
            if not isinstance(subject, dict):
                raise ReleaseError("npm sbom returned no extension component")
            subject["name"] = ext_name
            document = gt_sbom.vsix_sbom(
                npm_document, staged_vsix, ext_version, target.name, binary_sha, binary_sbom
            )
            sbom_path = gt_sbom.write(document, out_dir / config.sbom_name(name))
        final = gt_targets.write_file(out_dir / name, staged_vsix.read_bytes())
        return Built(
            target.name,
            target.vscode_target,
            final,
            gt_targets.sha256_file(final),
            binary_sha,
            sbom_path,
        )


def _binaries_from_release(
    release_dir: Path, version: str, names: list[str] | None, config: Config
) -> dict[str, Path]:
    sums_path = release_dir / config.checksums_name
    if not sums_path.is_file():
        raise ReleaseError(f"{release_dir} has no {config.checksums_name}")
    sums = gt_targets.parse_sha256sums(sums_path.read_text(encoding="utf-8"))
    chosen = [resolve_target(n, config) for n in names] if names else list(config.targets.values())
    binaries: dict[str, Path] = {}
    for target in chosen:
        archive_name = config.archive_name(version, target.name)
        archive = release_dir / archive_name
        expected = gt_targets.require_hashes(sums, [archive_name])[archive_name]
        if not archive.is_file() or gt_targets.sha256_file(archive) != expected:
            raise ReleaseError(
                f"{archive_name} is missing or does not match {config.checksums_name}"
            )
        binaries[target.name] = archive
    return binaries


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--extension",
        type=Path,
        required=True,
        help="the built extension folder (has package.json)",
    )
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--release-dir", type=Path, help="archives and SHA256SUMS of a release")
    parser.add_argument(
        "--version", help="release version; the extension's package.json must match it"
    )
    parser.add_argument("--targets", help="comma-separated subset of targets (with --release-dir)")
    parser.add_argument("--binary", action="append", default=[], metavar="TARGET=PATH")
    parser.add_argument("--pre-release", action="store_true")
    parser.add_argument(
        "--no-dependencies", action="store_true", help="pass --no-dependencies to vsce"
    )
    parser.add_argument(
        "--sbom", action="store_true", help="write <vsix>.cdx.json next to each VSIX"
    )
    args = parser.parse_args(argv)
    config = gt_targets.load()
    try:
        if args.version is not None:
            gt_targets.check_version(args.version)
        binaries: dict[str, Path] = {}
        if args.release_dir is not None:
            if args.version is None or args.binary:
                raise ReleaseError("--release-dir needs --version and excludes --binary")
            names = args.targets.split(",") if args.targets else None
            binaries = _binaries_from_release(args.release_dir, args.version, names, config)
        for spec in args.binary:
            name, sep, path = spec.partition("=")
            if not sep or not path:
                raise ReleaseError(f"--binary takes TARGET=PATH, got {spec!r}")
            target = resolve_target(name, config)
            if target.name in binaries:
                raise ReleaseError(f"{target.name} given twice")
            binaries[target.name] = Path(path)
        if not binaries:
            raise ReleaseError("give --release-dir or at least one --binary")
        inventories = {}
        version = args.version
        if args.sbom:
            for name, archive in binaries.items():
                doc = read_binary_sbom(archive, name, config)
                declared = doc["metadata"]["component"].get("version")
                if version is not None and declared != version:
                    raise ReleaseError(f"{name} binary SBOM does not describe version {version}")
                version = gt_targets.check_version(declared)
                inventories[name] = doc
        npm, node = shutil.which("npm"), shutil.which("node")
        if npm is None or node is None:
            raise ReleaseError("Node.js (node and npm) is needed to install and run vsce")
        if Path(tempfile.gettempdir()).resolve().is_relative_to(args.extension.resolve()):
            raise ReleaseError("the temporary directory must lie outside the extension folder")
        if len(binaries) > 1 and (args.extension / PIN).exists():
            raise ReleaseError(f"{PIN} is build-specific. Stage and package one target at a time")
        built = []
        with tempfile.TemporaryDirectory(prefix="guardtrellis-vsce.") as tools:
            vsce = install_vsce(
                npm, node, Path(tools) / "tools", str(config.section("vsix")["vsce_version"])
            )
            for target_name, path in binaries.items():
                target = config.target(target_name)
                built.append(
                    build_one(
                        args.extension, target, path, args.out, config,
                        version=version, pre_release=args.pre_release,
                        no_dependencies=args.no_dependencies,
                        binary_sbom=inventories.get(target_name), vsce=vsce,
                    )
                )  # fmt: skip
    except (ReleaseError, OSError, subprocess.TimeoutExpired, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    for item in built:
        print(
            json.dumps(
                {
                    "target": item.target,
                    "vscode_target": item.vscode_target,
                    "vsix": str(item.vsix),
                    "sha256": item.sha256,
                    "binary_sha256": item.binary_sha256,
                    "sbom": None if item.sbom is None else str(item.sbom),
                }
            )
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
