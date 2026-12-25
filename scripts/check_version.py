#!/usr/bin/env python3
"""Check that every artifact carries the version in the root VERSION file.

Artifacts and where each keeps its version:
  - sdk/pyproject.toml                          [project] version
  - arms/**/package.json                        "version" (the VS Code extension, npm arms)
  - **/.<host>-plugin/plugin.json               "version" (Claude Code, Cursor, Codex plugins),
                                                under arms/ or at the repo root
  - arms/**/package-lock.json                   "version" and packages[""].version
  - **/.<host>-plugin/marketplace.json          "metadata.version", and the "version" and a
                                                version-shaped "source.ref" (v1.2.3) of each
                                                listed plugin that states one

Not yet covered: WS1.5's packaging manifests (winget, Scoop, Homebrew). Add them here when
their layout is decided.

A manifest without a version, or one that cannot be read, fails the check: every artifact
must embed VERSION. Manifests under node_modules/ and test or fixture directories are not
artifacts and are skipped. Versions must be equal as strings, with one exception: while VERSION
is a final X.Y.Z, the SDK may be its release candidate, X.Y.ZrcN. PyPI takes that form, and the
editor and plugin manifests cannot. The SDK's own check
(sdk/scripts/release_artifacts.py) still verifies agreement inside the SDK.
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

ARMS = "arms"
SKIPPED_DIRS = frozenset({"node_modules", ".git"})
NOT_ARTIFACT_DIRS = frozenset({"tests", "test", "__tests__", "fixtures"})
PLUGIN_DIR = re.compile(r"^\.[A-Za-z0-9_-]+-plugin$")
VERSION_TAG = re.compile(r"^v?\d+\.\d+")


SDK = "sdk/pyproject.toml"


def carries(path: str, version: str, expected: str) -> bool:
    """Whether the artifact at ``path`` may carry ``version`` when VERSION is ``expected``."""
    if version == expected:
        return True
    final = re.fullmatch(r"\d+\.\d+\.\d+", expected) is not None
    candidate = re.fullmatch(re.escape(expected) + r"rc[1-9]\d*", version) is not None
    return path == SDK and final and candidate


def sdk_version(root: Path, expected: str) -> str:
    """What the wheel and sdist carry: VERSION, or the SDK's release candidate of it."""
    with (root / SDK).open("rb") as handle:
        version = str(tomllib.load(handle)["project"]["version"])
    return version if carries(SDK, version, expected) else expected


def app_version(root: Path) -> str:
    """The version an app built from this checkout reports: VERSION, or 0.3.0-rc.1 (SemVer)
    from the SDK candidate 0.3.0rc1. The installers refuse an app under any other version."""
    sdk = sdk_version(root, read_version_file(root))
    return re.sub(r"(?<=\d)rc(\d+)$", r"-rc.\1", sdk)


class ManifestError(ValueError):
    """A manifest has no version, or cannot be read."""


def read_version_file(root: Path) -> str:
    version = (root / "VERSION").read_text().strip()
    if not version or any(ch.isspace() for ch in version):
        raise ValueError(f"VERSION must hold one version string, got {version!r}")
    return version


def _is_artifact(relative: Path) -> bool:
    parts = set(relative.parts[:-1])
    return not (parts & SKIPPED_DIRS or parts & NOT_ARTIFACT_DIRS)


def manifest_paths(root: Path) -> Iterator[Path]:
    """Arm and plugin manifests, relative to root, in a stable order."""
    found: set[Path] = set()
    arms = root / ARMS
    if arms.is_dir():
        for name in ("package.json", "package-lock.json", "plugin.json", "marketplace.json"):
            for path in arms.rglob(name):
                found.add(path.relative_to(root))
    for name in ("plugin.json", "marketplace.json"):
        for path in root.glob(f".*-plugin/{name}"):
            found.add(path.relative_to(root))
    for relative in sorted(found):
        if not _is_artifact(relative):
            continue
        npm = relative.name in ("package.json", "package-lock.json")
        if not npm and not PLUGIN_DIR.match(relative.parent.name):
            continue
        yield relative


def _version_of(data: object, keys: tuple[str, ...], where: str) -> str:
    value = data
    for key in keys:
        if not isinstance(value, dict) or key not in value:
            raise ManifestError(f"{where} has no {'.'.join(keys)}")
        value = value[key]
    if not isinstance(value, str) or not value:
        raise ManifestError(f"{where}: {'.'.join(keys)} must be a version string")
    return value


def _manifest_versions(root: Path, relative: Path) -> Iterator[tuple[str, str]]:
    where = relative.as_posix()
    try:
        data = json.loads((root / relative).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ManifestError(f"{where} cannot be read: {error}") from error
    if relative.name == "marketplace.json":
        yield where, _version_of(data, ("metadata", "version"), where)
        plugins = data.get("plugins", []) if isinstance(data, dict) else []
        for index, plugin in enumerate(plugins if isinstance(plugins, list) else []):
            if isinstance(plugin, dict) and "version" in plugin:
                label = f"{where} plugins[{index}]"
                yield label, _version_of(plugin, ("version",), label)
            source = plugin.get("source") if isinstance(plugin, dict) else None
            ref = source.get("ref") if isinstance(source, dict) else None
            if isinstance(ref, str) and VERSION_TAG.match(ref):
                yield f"{where} plugins[{index}].source.ref", ref.removeprefix("v")
    elif relative.name == "package-lock.json":
        yield where, _version_of(data, ("version",), where)
        packages = data.get("packages") if isinstance(data, dict) else None
        if isinstance(packages, dict) and "" in packages:
            label = f'{where} packages[""]'
            yield label, _version_of(packages[""], ("version",), label)
    else:
        yield where, _version_of(data, ("version",), where)


def artifact_versions(root: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    pyproject = root / "sdk" / "pyproject.toml"
    with pyproject.open("rb") as handle:
        found[SDK] = tomllib.load(handle)["project"]["version"]
    for relative in manifest_paths(root):
        for label, version in _manifest_versions(root, relative):
            found[label] = version
    return found


def main(root: Path = ROOT) -> int:
    expected = read_version_file(root)
    try:
        versions = artifact_versions(root)
    except ManifestError as error:
        print(f"Every artifact must carry VERSION ({expected}): {error}")
        return 1
    mismatches = {path: v for path, v in versions.items() if not carries(path, v, expected)}
    if mismatches:
        print(f"VERSION is {expected}, but:")
        for path, version in mismatches.items():
            print(f"  - {path} says {version}")
        return 1
    print(f"All {len(versions)} artifact(s) carry {expected}: {', '.join(versions)}")
    if versions[SDK] != expected:
        print(f"The SDK is the release candidate {versions[SDK]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
