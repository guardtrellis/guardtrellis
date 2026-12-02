"""Release names from packaging/targets.toml, and SHA256SUMS parsing (WS1.5).

Standard library only, so the release workflow can run it with any Python 3.11+. Every other
packaging script imports this module instead of spelling an artifact name itself.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
TARGETS_TOML = HERE / "targets.toml"

# The versions a release may carry: digits, dots and an optional pre-release or local part.
# Strict on purpose, because the version ends up in URLs, file names and shell commands.
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z][0-9A-Za-z.-]*)?$")
_SUMS_LINE_RE = re.compile(r"^([0-9a-fA-F]{64}) [ *](\S+)$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class ReleaseError(ValueError):
    """Inputs that cannot be trusted; every caller fails closed on it."""


@dataclass(frozen=True)
class Target:
    name: str
    os: str
    arch: str
    ext: str
    executable: str
    vscode_target: str
    raw: dict[str, Any]

    @property
    def is_windows(self) -> bool:
        return self.os == "windows"


@dataclass(frozen=True)
class Config:
    raw: dict[str, Any]
    targets: dict[str, Target]

    def section(self, name: str) -> dict[str, Any]:
        value = self.raw[name]
        assert isinstance(value, dict)
        return value

    def target(self, name: str) -> Target:
        try:
            return self.targets[name]
        except KeyError:
            known = ", ".join(sorted(self.targets))
            raise ReleaseError(f"unknown target {name!r}; known targets: {known}") from None

    def archive_name(self, version: str, target: str) -> str:
        t = self.target(target)
        return str(self.section("archive")["name"]).format(
            version=check_version(version), target=t.name, ext=t.ext
        )

    def archive_root(self, version: str, target: str) -> str:
        t = self.target(target)
        return str(self.section("archive")["root"]).format(
            version=check_version(version), target=t.name
        )

    def download_base(self, version: str) -> str:
        return str(self.section("project")["download_base"]).format(version=check_version(version))

    def download_url(self, version: str, target: str) -> str:
        return f"{self.download_base(version)}/{self.archive_name(version, target)}"

    @property
    def checksums_name(self) -> str:
        return str(self.section("archive")["checksums"])

    def sbom_name(self, artifact: str) -> str:
        return f"{artifact}{self.section('archive')['sbom_suffix']}"

    def all_archive_names(self, version: str) -> dict[str, str]:
        return {name: self.archive_name(version, name) for name in self.targets}


def load(path: Path = TARGETS_TOML) -> Config:
    with path.open("rb") as handle:
        raw = tomllib.load(handle)
    if raw.get("schema") != 1:
        raise ReleaseError(f"{path}: unsupported schema {raw.get('schema')!r}")
    targets: dict[str, Target] = {}
    for name, table in raw["targets"].items():
        if name != f"{table['os']}-{table['arch']}":
            raise ReleaseError(f"target {name!r} must be named <os>-<arch>")
        targets[name] = Target(
            name=name,
            os=table["os"],
            arch=table["arch"],
            ext=table["ext"],
            executable=table["executable"],
            vscode_target=table["vscode_target"],
            raw=table,
        )
    return Config(raw=raw, targets=targets)


def check_version(version: str) -> str:
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise ReleaseError(f"not a release version: {version!r}")
    return version


def parse_sha256sums(text: str) -> dict[str, str]:
    """Parse `sha256sum` output (text or binary mode). Any malformed line is an error.

    A name listed twice with different hashes is an error; with the same hash it is kept once.
    Hashes come back lower-case.
    """
    sums: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        match = _SUMS_LINE_RE.fullmatch(line)
        if not match:
            raise ReleaseError(f"SHA256SUMS line {number} is malformed")
        digest, name = match.group(1).lower(), match.group(2)
        if sums.get(name, digest) != digest:
            raise ReleaseError(f"SHA256SUMS lists {name} twice with different hashes")
        sums[name] = digest
    if not sums:
        raise ReleaseError("SHA256SUMS is empty")
    return sums


def format_sha256sums(entries: dict[str, str]) -> str:
    lines = []
    for name in sorted(entries):
        digest = entries[name]
        if not _HEX64_RE.fullmatch(digest):
            raise ReleaseError(f"not a SHA-256 hex digest for {name}")
        lines.append(f"{digest}  {name}\n")
    return "".join(lines)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def require_hashes(sums: dict[str, str], names: Iterable[str]) -> dict[str, str]:
    """The hash for each name, or a ReleaseError naming every missing one."""
    names = list(names)
    missing = [name for name in names if name not in sums]
    if missing:
        raise ReleaseError("SHA256SUMS has no entry for " + ", ".join(missing))
    return {name: sums[name] for name in names}
