#!/usr/bin/env python3
"""Build, smoke-test and archive the one-folder `guardtrellis` binary for one target.

    python packaging/binary/build.py --target linux-x64
    python packaging/binary/build.py --target linux-x64 --skip-build   # test and archive only

Run it with the interpreter of the build environment (``uv sync --frozen --no-default-groups
--group binary`` in sdk/, so nothing but the runtime dependencies is bundled). It

1. runs PyInstaller on packaging/binary/guardtrellis.spec into ``dist/guardtrellis/`` and
   adds LICENSE.txt and ThirdPartyNotices.txt for the components in that build;
2. writes the build manifest (the SDK's ``guardtrellis.delivery.build_manifest``: every
   file's relative path and SHA-256) as ``guardtrellis-manifest.json`` next to the
   executable, and a copy as ``dist/<manifest_asset>`` for the release, and prints its
   SHA-256: the digest SHA256SUMS, the attestation and the editor extension name;
3. runs the conformance suite (tests/conformance/run.py) against the result, writing
   ``dist/conformance-<target>.json``; any failure stops the build;
4. on Linux, with ``--max-glibc``, refuses a bundle that needs a newer glibc than given;
5. checks every file against the manifest again (nothing may change after it), then
   archives the folder under the name and root directory packaging/targets.toml (WS1.5)
   gives the target: a deterministic .tar.gz (mode, owner and time normalised;
   SOURCE_DATE_EPOCH honoured) or .zip.

A release that signs the executables (macOS, Windows) changes them, so it must write the
manifest again after signing, with ``--skip-build --no-smoke``, before archiving. Keep
the original manifest in place so the notice files can be checked before re-packing.

Output goes only under ``--dist`` (default ``dist/`` at the repository root): it refuses a
symbolic link at or inside it, and writes each archive to a temporary file it then renames.
Exit status 0 on success, 1 when a check fails, 2 for bad arguments or inputs.
"""

from __future__ import annotations

import argparse
import contextlib
import gzip
import hashlib
import os
import platform
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path
from typing import BinaryIO

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "sbom"))

import gt_sbom  # noqa: E402

REPO = HERE.parents[1]
SPEC = HERE / "guardtrellis.spec"
TARGETS = REPO / "packaging" / "targets.toml"
CONFORMANCE = REPO / "tests" / "conformance" / "run.py"
# Versions end up in file names: digits and dots, an optional pre-release or local part.
VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z][0-9A-Za-z.-]*)?")
# Times before 1980 do not fit a zip entry.
DEFAULT_EPOCH = 315532800
_MACHINES = {"x86_64": "x64", "amd64": "x64", "arm64": "arm64", "aarch64": "arm64"}
_SYSTEMS = {"linux": "linux", "darwin": "darwin", "win32": "windows"}


class BuildError(Exception):
    """A check failed or an input cannot be trusted; never carries file contents."""


@dataclass(frozen=True)
class Target:
    name: str
    os: str
    arch: str
    ext: str
    executable: str
    archive: str  # file name
    root: str  # the one top-level directory inside it
    manifest: str  # the build manifest's name next to the executable
    manifest_asset: str  # its copy published next to the archive


def load_target(name: str, version: str, path: Path = TARGETS) -> Target:
    """The target's names from packaging/targets.toml (schema 1, WS1.5)."""
    if not VERSION_RE.fullmatch(version):
        raise BuildError(f"not a release version: {version!r}")
    if not path.is_file():
        raise BuildError(f"{path} is missing (WS1.5 delivery defines the artifact names)")
    with path.open("rb") as handle:
        raw = tomllib.load(handle)
    if raw.get("schema") != 1:
        raise BuildError(f"{path}: unsupported schema")
    table = raw.get("targets", {}).get(name)
    if not isinstance(table, dict):
        known = ", ".join(sorted(raw.get("targets", {})))
        raise BuildError(f"unknown target {name!r}; known: {known}")
    if name != f"{table['os']}-{table['arch']}":
        raise BuildError(f"target {name!r} must be named <os>-<arch>")
    archive = raw["archive"]
    fields = {"version": version, "target": name, "ext": table["ext"]}
    return Target(
        name=name,
        os=table["os"],
        arch=table["arch"],
        ext=table["ext"],
        executable=table["executable"],
        archive=str(archive["name"]).format(**fields),
        root=str(archive["root"]).format(**fields),
        manifest=str(archive["manifest"]),
        manifest_asset=str(archive["manifest_asset"]).format(**fields),
    )


def host_target() -> str:
    system = _SYSTEMS.get(sys.platform)
    machine = _MACHINES.get(platform.machine().lower())
    if system is None or machine is None:
        raise BuildError(f"no binary target for {sys.platform} {platform.machine()}")
    return f"{system}-{machine}"


def safe_dir(base: Path, *parts: str) -> Path:
    """base/parts..., created as needed, refusing a symbolic link at any step."""
    current = base
    for part in ("", *parts):
        current = current / part if part else current
        if current.is_symlink():
            raise BuildError(f"{current} is a symbolic link; refusing to write through it")
        if not current.exists():
            current.mkdir(parents=part == "")
        elif not current.is_dir():
            raise BuildError(f"{current} is not a directory")
    return current


def _replace(path: Path, write: Callable[[BinaryIO], None]) -> None:
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise BuildError(f"{path} is a link or not a regular file; refusing to replace it")
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            write(handle)
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)  # the file made just above, nothing else
        raise


def _entries(folder: Path) -> list[Path]:
    """Every path under ``folder``, sorted, without descending into linked directories."""
    found: list[Path] = []
    for directory, dirs, files in os.walk(folder, followlinks=False):
        dirs.sort()
        here = Path(directory)
        found.extend(here / name for name in sorted([*dirs, *files]))
    return sorted(found, key=lambda p: p.relative_to(folder).as_posix())


def _epoch() -> int:
    value = os.environ.get("SOURCE_DATE_EPOCH", "")
    return max(int(value), DEFAULT_EPOCH) if value.isdigit() else DEFAULT_EPOCH


def archive(folder: Path, target: Target, out_dir: Path) -> Path:
    """Write ``folder``'s contents as ``target.archive`` under ``target.root``."""
    if not (folder / target.executable).is_file():
        raise BuildError(f"{folder} has no {target.executable}")
    out = safe_dir(out_dir) / target.archive
    epoch = _epoch()
    items = _entries(folder)

    def mode(path: Path) -> int:
        executable = os.lstat(path).st_mode & stat.S_IXUSR
        return 0o755 if path.is_dir() or executable else 0o644

    if target.ext == ".zip":

        def write_zip(handle: BinaryIO) -> None:
            with zipfile.ZipFile(handle, "w", zipfile.ZIP_DEFLATED) as bundle:
                for path in items:
                    if path.is_symlink():
                        raise BuildError(f"{path} is a symbolic link; a .zip cannot hold it")
                    name = f"{target.root}/{path.relative_to(folder).as_posix()}"
                    info = zipfile.ZipInfo(name + ("/" if path.is_dir() else ""))
                    info.date_time = (1980, 1, 1, 0, 0, 0)
                    info.external_attr = (
                        (0o40000 if path.is_dir() else 0o100000) | mode(path)
                    ) << 16
                    info.compress_type = zipfile.ZIP_DEFLATED
                    bundle.writestr(info, b"" if path.is_dir() else path.read_bytes())

        _replace(out, write_zip)
    elif target.ext == ".tar.gz":

        def write_tar(handle: BinaryIO) -> None:
            with gzip.GzipFile(filename="", mode="wb", fileobj=handle, mtime=epoch) as zipped:
                with tarfile.open(fileobj=zipped, mode="w", format=tarfile.PAX_FORMAT) as bundle:
                    root = tarfile.TarInfo(target.root)
                    root.type, root.mode, root.mtime = tarfile.DIRTYPE, 0o755, epoch
                    bundle.addfile(root)
                    for path in items:
                        info = bundle.gettarinfo(
                            str(path), f"{target.root}/{path.relative_to(folder).as_posix()}"
                        )
                        info.uid = info.gid = 0
                        info.uname = info.gname = ""
                        info.mtime = epoch
                        if not info.issym():
                            info.mode = mode(path)
                        if info.isreg():
                            with path.open("rb") as source:
                                bundle.addfile(info, source)
                        else:
                            bundle.addfile(info)

        _replace(out, write_tar)
    else:
        raise BuildError(f"unsupported archive type {target.ext!r}")
    return out


_GLIBC = re.compile(rb"GLIBC_([0-9]+)\.([0-9]+)(?:\.([0-9]+))?")


def glibc_floor(folder: Path) -> tuple[int, ...]:
    """The newest GLIBC symbol version any ELF file under ``folder`` needs (objdump -T).
    An ELF file objdump cannot read fails the build: it would otherwise count as needing
    no glibc at all (review nit 3)."""
    newest: tuple[int, ...] = (0,)
    for path in _entries(folder):
        if path.is_symlink() or not path.is_file():
            continue
        with path.open("rb") as handle:
            if handle.read(4) != b"\x7fELF":
                continue
        done = subprocess.run(
            ["objdump", "-T", str(path)], capture_output=True, check=False, timeout=120
        )
        if done.returncode != 0:
            raise BuildError(
                f"objdump -T failed on {path.relative_to(folder)} (exit {done.returncode}); "
                "its glibc needs are unknown"
            )
        dump = done.stdout
        for match in _GLIBC.finditer(dump):
            version = tuple(int(part) for part in match.groups() if part is not None)
            newest = max(newest, version)
    return newest


def pyinstaller(dist: Path, work: Path) -> Path:
    command = [
        sys.executable,
        "-m",
        "PyInstaller",
        str(SPEC),
        "--distpath",
        str(dist),
        "--workpath",
        str(work),
        "--noconfirm",
        "--clean",
    ]
    subprocess.run(command, cwd=REPO / "sdk", check=True)
    return dist / "guardtrellis"


def _notice(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file() or not (text := path.read_bytes()).strip():
        raise BuildError(f"missing, linked or empty licence file: {path}")
    return text


def _distribution_notices(name: str, version: str) -> list[bytes]:
    """Read the pinned wheel's PEP 639 files, including any nested licence texts."""
    try:
        dist = metadata.distribution(name)
    except metadata.PackageNotFoundError:
        raise BuildError(f"missing build dependency: {name} {version}") from None
    if dist.version != version:
        raise BuildError(f"expected {name} {version} for notices, found {dist.version}")
    files: dict[str, Path] = {}
    for entry in dist.files or ():
        parts = entry.parts
        if len(parts) >= 3 and parts[0].endswith(".dist-info") and parts[1] == "licenses":
            key = "/".join(parts[2:])
            if entry.is_absolute() or ".." in parts or key in files:
                raise BuildError(f"invalid licence path for {name}: {entry}")
            files[key] = Path(dist.locate_file(entry))
    declared = set(dist.metadata.get_all("License-File", ()))
    if not files or declared - files.keys():
        raise BuildError(f"incomplete licence files for {name} {version}")
    return [_notice(files[key]) for key in sorted(files)]


def write_notices(folder: Path, target: Target, version: str) -> None:
    """Use the binary SBOM's selection before hashing the final archive."""
    # The archive does not exist yet. Only the component list from this inventory
    # of the frozen executable is used. Release tooling hashes the archive separately.
    inventory = gt_sbom.python_sbom(
        REPO / "sdk" / "uv.lock",
        folder / target.executable,
        version,
        target=target.name,
        python=platform.python_version(),
        pyinstaller=True,
        build=folder,
    )
    parts = [b"Third-party software in the standalone GuardTrellis CLI"]
    for component in sorted(inventory["components"], key=lambda item: item["purl"]):
        name, purl = component["name"], component["purl"]
        parts.append(f"--- {purl} ---".encode())
        if purl.startswith("pkg:pypi/"):
            parts.extend(_distribution_notices(name, component["version"]))
        elif purl.startswith("pkg:generic/cpython@"):
            parts.append(_notice(folder / "_internal" / "licenses" / "cpython" / "LICENSE.txt"))
        elif purl == f"pkg:generic/{name}" and any(n.name == name for n in gt_sbom.NATIVE):
            parts.append(_notice(gt_sbom.HERE / "licenses" / f"{name}.txt"))
        else:
            raise BuildError(f"no licence source for {purl}")
    project = _notice(REPO / "LICENSE")
    _replace(folder / "LICENSE.txt", lambda handle: handle.write(project))
    _replace(folder / "ThirdPartyNotices.txt", lambda handle: handle.write(b"\n\n".join(parts)))


def check_notices(folder: Path) -> None:
    """Signing can change executables. Check the notice files before replacing the manifest."""
    from guardtrellis import delivery

    try:
        original = delivery.read_manifest(folder)
    except delivery.ManifestError as error:
        raise BuildError(str(error)) from None
    for name in ("LICENSE.txt", "ThirdPartyNotices.txt"):
        if hashlib.sha256(_notice(folder / name)).hexdigest() != original.files.get(name):
            raise BuildError(f"{name} differs from the original build manifest")


def write_manifest(folder: Path, target: Target, version: str, out_dir: Path) -> str:
    """Write the build manifest into ``folder`` and beside the archive; its SHA-256."""
    from guardtrellis import delivery  # the SDK's one implementation, shared with doctor

    if target.manifest != delivery.MANIFEST_NAME:
        raise BuildError(
            f"targets.toml names the manifest {target.manifest!r}, the SDK reads another"
        )
    try:
        raw = delivery.build_manifest(folder, version=version, target=target.name)
    except delivery.ManifestError as error:
        raise BuildError(str(error)) from None
    _replace(folder / target.manifest, lambda handle: handle.write(raw))
    _replace(safe_dir(out_dir) / target.manifest_asset, lambda handle: handle.write(raw))
    return hashlib.sha256(raw).hexdigest()


def check_manifest(folder: Path, digest: str) -> None:
    """Every file of ``folder`` still as the manifest with ``digest`` lists it."""
    from guardtrellis import delivery

    try:
        delivery.verify_build(folder, digest)
    except delivery.ManifestError as error:
        raise BuildError(str(error)) from None


def smoke(binary: Path, report: Path) -> None:
    """The conformance suite against the built binary; any failure stops the build."""
    status = subprocess.run(
        [sys.executable, str(CONFORMANCE), "--binary", str(binary), "--report", str(report)],
        check=False,
    ).returncode
    if status != 0:
        raise BuildError(f"the binary failed conformance (see {report.name})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--target", default=None, help="a key of packaging/targets.toml")
    parser.add_argument("--version", default=None, help="default: the VERSION file")
    parser.add_argument("--targets", type=Path, default=TARGETS, help=argparse.SUPPRESS)
    parser.add_argument("--dist", type=Path, default=REPO / "dist")
    parser.add_argument("--work", type=Path, default=REPO / "build" / "pyinstaller")
    parser.add_argument("--skip-build", action="store_true", help="use dist/guardtrellis")
    parser.add_argument("--no-smoke", action="store_true", help="skip the conformance suite")
    parser.add_argument("--max-glibc", help="Linux: the newest glibc the bundle may need")
    args = parser.parse_args(argv)
    try:
        name = args.target or host_target()
        if name != host_target():
            raise BuildError(f"cannot build {name} on {host_target()} (no cross-compiling)")
        version = args.version or (REPO / "VERSION").read_text(encoding="utf-8").strip()
        target = load_target(name, version, args.targets)
        dist = safe_dir(args.dist.absolute())
        if args.skip_build:
            folder = dist / "guardtrellis"
            if folder.is_symlink() or not folder.is_dir():
                raise BuildError(f"expected a build directory at {folder}")
        else:
            folder = pyinstaller(dist, safe_dir(args.work.absolute()))
        # A raw PyInstaller folder has none of these yet. Once staged, never
        # silently replace the original notices with files from a signing host.
        if args.skip_build and any(
            (folder / name).exists() or (folder / name).is_symlink()
            for name in (target.manifest, "LICENSE.txt", "ThirdPartyNotices.txt")
        ):
            check_notices(folder)
        else:
            write_notices(folder, target, version)
        binary = folder / target.executable
        digest = write_manifest(folder, target, version, dist)
        if not args.no_smoke:
            smoke(binary, dist / f"conformance-{target.name}.json")
        if args.max_glibc:
            if target.os != "linux":
                raise BuildError("--max-glibc applies to Linux targets only")
            limit = tuple(int(part) for part in args.max_glibc.split("."))
            floor = glibc_floor(folder)
            print(f"build: the bundle needs glibc {'.'.join(map(str, floor))} or newer")
            if floor > limit:
                raise BuildError(f"the bundle needs a glibc newer than {args.max_glibc}")
        check_manifest(folder, digest)
        out = archive(folder, target, dist)
    except BuildError as error:
        print(f"build: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"build: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    print(f"build: wrote {out}")
    print(f"build: manifest sha256 {digest} ({target.manifest_asset})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
