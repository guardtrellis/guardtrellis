"""Fake release inputs for the release dry run's tests (tests/platform/test_release_*.py):
other targets' archives, build manifests, SBOMs and macOS packages, as CI would hand them
to `dry_run.py --prebuilt`. Written only where the caller says (a ``tmp_path``)."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import shutil
import struct
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packaging"))

import gt_targets  # noqa: E402
import pytest  # noqa: E402

VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()


def needs(module: str, *, required: bool = True):
    """``module``. The SDK's own modules come from sdk/src when this interpreter does not
    have the SDK installed. Anything else missing skips the test, or fails it under
    GT_REQUIRE_SPEC (CI) when ``required``."""
    try:
        return importlib.import_module(module)
    except ImportError:
        if module.split(".")[0] == "guardtrellis":
            sys.path.insert(0, str(ROOT / "sdk" / "src"))
            return importlib.import_module(module)
        reason = f"{module} is not installed here; run with `uv run --frozen --project sdk`"
        if required and os.environ.get("GT_REQUIRE_SPEC"):
            pytest.fail(f"{reason} (GT_REQUIRE_SPEC is set)")
        pytest.skip(reason)


def make_xar(path: Path, members: dict[str, bytes], *, gzip: bool = False) -> Path:
    """A minimal xar archive (the format of a productbuild .pkg) holding ``members``."""
    heap = b""
    entries = []
    style = "application/x-gzip" if gzip else "application/octet-stream"
    for number, (name, data) in enumerate(members.items(), start=1):
        stored = zlib.compress(data) if gzip else data
        entries.append(
            f'<file id="{number}"><name>{name}</name><type>file</type><data>'
            f"<offset>{len(heap)}</offset><length>{len(stored)}</length>"
            f'<size>{len(data)}</size><encoding style="{style}"/></data></file>'
        )
        heap += stored
    toc = f'<?xml version="1.0" encoding="UTF-8"?><xar><toc>{"".join(entries)}</toc></xar>'
    raw_toc = toc.encode()
    packed = zlib.compress(raw_toc)
    header = struct.pack(">4sHHQQI", b"xar!", 28, 1, len(packed), len(raw_toc), 1)
    path.write_bytes(header + packed + heap)
    return path


def distribution(identifier: str, version: str, arch: str) -> bytes:
    template = (ROOT / "packaging" / "macos" / "distribution.xml.in").read_text(encoding="utf-8")
    values = {
        "@VERSION@": version,
        "@PKG_ARCH@": arch,
        "@MINIMUM_OS@": "12.0",
        "@IDENTIFIER@": identifier,
        "@COMPONENT@": "component.pkg",
    }
    for key, value in values.items():
        template = template.replace(key, value)
    return template.encode()


def fake_prebuilt(directory: Path, targets=None, *, tamper: str | None = None) -> Path:
    """Release archives, build manifests and SBOMs for ``targets`` (default: all) in the
    layout packaging/targets.toml names, as binaries.yml would hand them over."""
    delivery = needs("guardtrellis.delivery")

    config = gt_targets.load(ROOT / "packaging" / "targets.toml")
    directory.mkdir(parents=True, exist_ok=True)
    for name in targets or list(config.targets):
        target = config.target(name)
        root_name = config.archive_root(VERSION, name)
        folder = directory / ".build" / name / root_name
        (folder / "_internal").mkdir(parents=True)
        exe = folder / target.executable
        exe.write_bytes(b"fake binary " + name.encode())
        exe.chmod(0o755)
        (folder / "_internal" / "base_library.zip").write_bytes(b"library")
        raw = delivery.build_manifest(folder, version=VERSION, target=name)
        (folder / delivery.MANIFEST_NAME).write_bytes(raw)
        (directory / config.manifest_asset(VERSION, name)).write_bytes(raw)
        if tamper == name:
            (folder / "_internal" / "base_library.zip").write_bytes(b"changed after the build")
        archive = directory / config.archive_name(VERSION, name)
        if target.ext == ".zip":
            with zipfile.ZipFile(archive, "w") as bundle:
                for path in sorted(folder.rglob("*")):
                    bundle.write(path, path.relative_to(folder.parent).as_posix())
        else:
            with tarfile.open(archive, "w:gz") as bundle:
                bundle.add(folder, arcname=root_name)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {
                "component": {"version": VERSION, "hashes": [{"alg": "SHA-256", "content": digest}]}
            },
        }
        (directory / config.sbom_name(archive.name)).write_text(json.dumps(sbom))
        if target.os == "darwin":
            section = config.section("macos_pkg")
            pkg = str(section["name"]).format(version=VERSION, target=name)
            identifier = str(section["identifier"])
            members = {"Distribution": distribution(identifier, VERSION, target.raw["pkg_arch"])}
            make_xar(directory / pkg, members)
    shutil.rmtree(directory / ".build")
    return directory
