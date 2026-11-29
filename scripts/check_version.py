#!/usr/bin/env python3
"""Check that every artifact carries the version in the root VERSION file.

Today that is the SDK's pyproject.toml. Each arm adds its manifest here when it lands
in Wave 2 (VS Code package.json, plugin manifests). The SDK's own check
(sdk/scripts/release_artifacts.py) still verifies agreement inside the SDK.
"""

from __future__ import annotations

import json
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read_version_file(root: Path) -> str:
    version = (root / "VERSION").read_text().strip()
    if not version or any(ch.isspace() for ch in version):
        raise ValueError(f"VERSION must hold one version string, got {version!r}")
    return version


def artifact_versions(root: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    pyproject = root / "sdk" / "pyproject.toml"
    with pyproject.open("rb") as handle:
        found["sdk/pyproject.toml"] = tomllib.load(handle)["project"]["version"]
    for manifest in sorted((root / "arms").glob("*/package.json")) if (root / "arms").exists() else []:
        found[str(manifest.relative_to(root))] = json.loads(manifest.read_text())["version"]
    for manifest in sorted((root / "arms").glob("*/.*-plugin/plugin.json")) if (root / "arms").exists() else []:
        found[str(manifest.relative_to(root))] = json.loads(manifest.read_text())["version"]
    return found


def main(root: Path = ROOT) -> int:
    expected = read_version_file(root)
    mismatches = {path: v for path, v in artifact_versions(root).items() if v != expected}
    if mismatches:
        print(f"VERSION is {expected}, but:")
        for path, version in mismatches.items():
            print(f"  - {path} says {version}")
        return 1
    print(f"All artifacts carry {expected}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
