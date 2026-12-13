"""Build fake GuardTrellis releases on disk for the delivery tests (WS1.5).

A fake release is a directory of real archives in the real layout (packaging/targets.toml),
with a real SHA256SUMS. The "binary" inside is a small script (or, on Windows, a tiny
console program) that answers `version --json` like the real one.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKAGING = ROOT / "packaging"
INSTALL = ROOT / "install"
if str(PACKAGING) not in sys.path:
    sys.path.insert(0, str(PACKAGING))

import gt_targets  # noqa: E402

CONFIG = gt_targets.load()
ON_WINDOWS = os.name == "nt"


def fake_binary_script(version: str, *, exit_code: int = 0, reported: str | None = None) -> str:
    reported = version if reported is None else reported
    return (
        "#!/bin/sh\n"
        'if [ "$1" = version ] && [ "$2" = --json ]; then\n'
        f'  printf \'%s\\n\' \'{{"version": "{reported}", "protocols": [1]}}\'\n'
        f"  exit {exit_code}\n"
        "fi\n"
        'echo "fake guardtrellis $*"\n'
    )


_CSHARP = r"""
using System;
public static class FakeGuardTrellis {
    public static int Main(string[] args) {
        if (args.Length == 2 && args[0] == "version" && args[1] == "--json") {
            Console.WriteLine("{\"version\": \"@REPORTED@\", \"protocols\": [1]}");
            return @EXIT@;
        }
        Console.WriteLine("fake guardtrellis");
        return 0;
    }
}
"""


def fake_windows_exe(
    path: Path, version: str, *, exit_code: int = 0, reported: str | None = None
) -> None:
    """Compile a tiny console program with Windows PowerShell's Add-Type (Windows only)."""
    source = _CSHARP.replace("@REPORTED@", version if reported is None else reported)
    source = source.replace("@EXIT@", str(exit_code))
    src = path.with_suffix(".cs")
    src.write_text(source, encoding="utf-8")
    command = (
        f"Add-Type -OutputType ConsoleApplication -OutputAssembly '{path}' "
        f"-TypeDefinition ([IO.File]::ReadAllText('{src}'))"
    )
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        check=True,
        timeout=180,
    )
    src.unlink()


@dataclass
class FakeRelease:
    directory: Path
    version: str
    archives: dict[str, Path] = field(default_factory=dict)

    @property
    def sums(self) -> Path:
        return self.directory / CONFIG.checksums_name

    def archive(self, target: str) -> Path:
        return self.archives[target]

    def rewrite_sums(self, entries: dict[str, str] | None = None, raw: str | None = None) -> None:
        if raw is None:
            assert entries is not None
            raw = gt_targets.format_sha256sums(entries)
        self.sums.write_text(raw, encoding="utf-8", newline="\n")

    def current_sums(self) -> dict[str, str]:
        return gt_targets.parse_sha256sums(self.sums.read_text(encoding="utf-8"))

    def add_sidecars(
        self, target: str, *, attestation: bool = True, signature: bool = True
    ) -> None:
        att = CONFIG.section("attestation")
        name = self.archives[target].name
        if attestation:
            (self.directory / f"{name}{att['attestation_suffix']}").write_text(
                '{"fake": "bundle"}\n'
            )
        if signature:
            (self.directory / f"{name}{att['signature_suffix']}").write_text(
                '{"fake": "signature"}\n'
            )

    def add_trusted_root(self) -> Path:
        path = self.directory / CONFIG.section("attestation")["trusted_root"]
        path.write_text('{"fake": "trusted root"}\n')
        return path


def _one_folder(staging: Path, version: str, target: str, binary: str | bytes | Path) -> Path:
    t = CONFIG.target(target)
    root = staging / CONFIG.archive_root(version, target)
    (root / "_internal").mkdir(parents=True)
    (root / "_internal" / "base_library.zip").write_bytes(b"not really a zip")
    # The build manifest (packaging/binary/build.py); install scripts record its SHA-256.
    (root / str(CONFIG.section("archive")["manifest"])).write_bytes(b'{"schema": 1}\n')
    exe = root / t.executable
    if isinstance(binary, Path):
        shutil.copyfile(binary, exe)
    elif isinstance(binary, bytes):
        exe.write_bytes(binary)
    else:
        exe.write_text(binary, encoding="utf-8", newline="\n")
    exe.chmod(0o755)
    return root


def _write_tar(
    archive: Path, root: Path, executable: str, extra_top_level: dict[str, bytes] | None
) -> None:
    with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT) as tar:
        for path in sorted([root, *root.rglob("*")]):
            arcname = path.relative_to(root.parent).as_posix()
            info = tar.gettarinfo(str(path), arcname=arcname)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mode = 0o755 if path.is_dir() or path.name == executable else 0o644
            if path.is_file():
                with path.open("rb") as handle:
                    tar.addfile(info, handle)
            else:
                tar.addfile(info)
        for name, data in (extra_top_level or {}).items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))


def _write_zip(archive: Path, root: Path, extra_top_level: dict[str, bytes] | None) -> None:
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted([root, *root.rglob("*")]):
            arcname = path.relative_to(root.parent).as_posix()
            if path.is_dir():
                zf.writestr(zipfile.ZipInfo(arcname + "/"), b"")
            else:
                info = zipfile.ZipInfo(arcname)
                info.external_attr = (stat.S_IFREG | 0o755) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(info, path.read_bytes())
        for name, data in (extra_top_level or {}).items():
            zf.writestr(name, data)


def build_release(
    directory: Path,
    version: str,
    targets: list[str] | None = None,
    *,
    binary: dict[str, str | bytes | Path] | None = None,
    omit_executable: bool = False,
    extra_top_level: dict[str, bytes] | None = None,
) -> FakeRelease:
    """Write archives for `targets` (default: all) and SHA256SUMS into `directory`."""
    directory.mkdir(parents=True, exist_ok=True)
    release = FakeRelease(directory=directory, version=version)
    staging = directory / ".staging"
    for target in targets or list(CONFIG.targets):
        t = CONFIG.target(target)
        work = staging / target
        content = (binary or {}).get(target, fake_binary_script(version))
        root = _one_folder(work, version, target, content)
        if omit_executable:
            (root / t.executable).unlink()
        archive = directory / CONFIG.archive_name(version, target)
        if t.ext == ".zip":
            _write_zip(archive, root, extra_top_level)
        else:
            _write_tar(archive, root, t.executable, extra_top_level)
        release.archives[target] = archive
    shutil.rmtree(staging)
    release.rewrite_sums({p.name: gt_targets.sha256_file(p) for p in release.archives.values()})
    return release


def host_target() -> str | None:
    """The target for the machine running the tests, by the same rules as the scripts."""
    import platform

    system, machine = platform.system(), platform.machine()
    for name, t in CONFIG.targets.items():
        if f"{system}/{machine}" in t.raw.get("uname", []):
            return name
        if system == "Windows" and machine.upper() in t.raw.get("windows_arch", []):
            return name
    return None


def read_receipt(install_dir: Path) -> dict[str, object]:
    path = install_dir / CONFIG.section("install")["receipt"]
    data: dict[str, object] = json.loads(path.read_text(encoding="utf-8"))
    return data


COPY_NAME = r"[0-9A-Za-z.+-]+\.[0-9A-Za-z]{6}"


def is_copy_of(name: str, version: str) -> bool:
    """Install directories are <version>.<6 random characters>, fresh for every install."""
    import re

    return re.fullmatch(re.escape(version) + r"\.[0-9A-Za-z]{6}", name) is not None


def target_for_uname(system: str, machine: str) -> str | None:
    for name, t in CONFIG.targets.items():
        if f"{system}/{machine}" in t.raw.get("uname", []):
            return name
    return None
