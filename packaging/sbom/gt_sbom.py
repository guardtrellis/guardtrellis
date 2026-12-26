#!/usr/bin/env python3
"""CycloneDX 1.5 JSON SBOMs for GuardTrellis release artifacts (WS1.5). Standard library only.

    # A binary archive: the locked runtime dependencies for that target, plus CPython, the
    # PyInstaller bootloader and the native libraries the frozen build bundles (NATIVE:
    # those CPython links into its extension modules always, and with --build, every one
    # found next to CPython in the one-folder build; one not in NATIVE fails the run).
    python packaging/sbom/gt_sbom.py binary --lock sdk/uv.lock --target linux-x64 \\
        --python 3.12.8 --version 0.3.0 --artifact dist/guardtrellis-0.3.0-linux-x64.tar.gz \\
        [--build dist/guardtrellis]

    # The wheel or sdist: the same runtime dependencies, for any platform (markers kept).
    python packaging/sbom/gt_sbom.py python --lock sdk/uv.lock --version 0.3.0 \\
        --artifact dist/guardtrellis-0.3.0-py3-none-any.whl

    # A platform VSIX: `npm sbom --sbom-format cyclonedx` of the extension, with the embedded
    # binary (and that binary's own SBOM, when given) added as a component.
    python packaging/sbom/gt_sbom.py vsix --artifact dist/x-linux-x64-0.3.0.vsix \\
        --npm-sbom npm.cdx.json --binary-sha256 <hex> --version 0.3.0 --target linux-x64 \\
        [--binary-sbom dist/guardtrellis-0.3.0-linux-x64.tar.gz.cdx.json]

Each writes <artifact>.cdx.json unless --out is given. Output is deterministic for the same
inputs: the serial number derives from the artifact's hash, and the timestamp comes from
SOURCE_DATE_EPOCH when set.

Which locked packages a target gets is decided by evaluating each dependency's PEP 508
marker for that target ([targets.*].markers in packaging/targets.toml). A marker this
module cannot evaluate keeps the package in (an SBOM may over-list, never under-list) and
records the marker as a property. Which wheel a target installs is picked from
[targets.*].wheel_platforms; when the pick is ambiguous, no hash is claimed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import os
import re
import sys
import tomllib
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import gt_targets  # noqa: E402
from gt_targets import ReleaseError  # noqa: E402

SPEC_VERSION = "1.5"
TOOL = {"type": "application", "name": "guardtrellis-sbom", "version": "1"}
_NAMESPACE = uuid.UUID("4f0d3c55-9c56-4a0e-8d55-0f1e4b2b6c1a")
_VERSION_KEYS = {"python_version", "python_full_version", "implementation_version"}
_TOKEN_RE = re.compile(
    r"""\s*(?:
        (?P<lp>\() | (?P<rp>\)) |
        (?P<str>'[^']*'|"[^"]*") |
        (?P<op>===|==|!=|<=|>=|~=|<|>|not\s+in\b|in\b) |
        (?P<bool>and\b|or\b) |
        (?P<var>[A-Za-z_][A-Za-z0-9_.]*)
    )""",
    re.X,
)


# --- PEP 508 markers ----------------------------------------------------------------------------


class MarkerError(ValueError):
    """A marker this evaluator does not understand."""


def _tokens(marker: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    position = 0
    marker = marker.strip()
    while position < len(marker):
        match = _TOKEN_RE.match(marker, position)
        if not match or match.end() == position:
            raise MarkerError(f"cannot read marker at {marker[position:]!r}")
        kind = match.lastgroup
        assert kind is not None
        tokens.append((kind, match.group(kind)))
        position = match.end()
        while position < len(marker) and marker[position].isspace():
            position += 1
    return tokens


def _version_tuple(text: str) -> tuple[int, ...] | None:
    if not re.fullmatch(r"[0-9]+(\.[0-9]+)*", text):
        return None
    parts = [int(p) for p in text.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _compare(left: str, op: str, right: str, as_version: bool) -> bool:
    op = " ".join(op.split())
    if op == "in":
        return left in right
    if op == "not in":
        return left not in right
    if op == "===":
        return left == right
    if as_version:
        lv, rv = _version_tuple(left), _version_tuple(right)
        if lv is not None and rv is not None:
            if op == "~=":
                prefix = _version_tuple(right.rsplit(".", 1)[0]) or ()
                return lv >= rv and lv[: len(prefix)] == prefix
            return {
                "==": lv == rv,
                "!=": lv != rv,
                "<": lv < rv,
                "<=": lv <= rv,
                ">": lv > rv,
                ">=": lv >= rv,
            }[op]
    if op == "==":
        return left == right
    if op == "!=":
        return left != right
    raise MarkerError(f"cannot compare {left!r} {op} {right!r}")


def evaluate_marker(marker: str, env: Mapping[str, str]) -> bool:
    """Evaluate a PEP 508 marker. Raises MarkerError when it cannot be decided."""
    tokens = _tokens(marker)
    position = 0

    def peek() -> tuple[str, str] | None:
        return tokens[position] if position < len(tokens) else None

    def take(kind: str) -> str:
        nonlocal position
        token = peek()
        if token is None or token[0] != kind:
            raise MarkerError(f"expected {kind} in marker {marker!r}")
        position += 1
        return token[1]

    def value() -> tuple[str, str | None]:
        token = peek()
        if token is None:
            raise MarkerError(f"marker {marker!r} ends early")
        if token[0] == "str":
            take("str")
            return token[1][1:-1], None
        name = take("var")
        if name not in env:
            raise MarkerError(f"unknown marker variable {name}")
        return env[name], name

    def atom() -> bool:
        token = peek()
        if token is not None and token[0] == "lp":
            take("lp")
            result = disjunction()
            take("rp")
            return result
        left, left_name = value()
        op = take("op")
        right, right_name = value()
        as_version = bool({left_name, right_name} & _VERSION_KEYS)
        return _compare(left, op, right, as_version)

    def conjunction() -> bool:
        result = atom()
        while (token := peek()) is not None and token == ("bool", "and"):
            take("bool")
            right = atom()
            result = result and right
        return result

    def disjunction() -> bool:
        result = conjunction()
        while (token := peek()) is not None and token == ("bool", "or"):
            take("bool")
            right = conjunction()
            result = result or right
        return result

    result = disjunction()
    if position != len(tokens):
        raise MarkerError(f"trailing text in marker {marker!r}")
    return result


def marker_env(target: str | None, python: str) -> dict[str, str] | None:
    """The marker environment for a target and a Python version, or None for 'any platform'."""
    if target is None:
        return None
    t = gt_targets.load().target(target)
    full = python if python.count(".") == 2 else f"{python}.0"
    env = dict(t.raw["markers"])
    env.update(
        python_version=".".join(full.split(".")[:2]),
        python_full_version=full,
        implementation_name="cpython",
        implementation_version=full,
        platform_python_implementation="CPython",
        extra="",
    )
    return env


# --- uv.lock ------------------------------------------------------------------------------------


@dataclass
class Locked:
    name: str
    version: str
    marker: str | None = None
    wheel: dict[str, Any] | None = None
    wheel_note: str | None = None
    sdist: dict[str, Any] | None = None
    depends_on: list[str] = field(default_factory=list)

    @property
    def ref(self) -> str:
        return f"pkg:pypi/{self.name}@{self.version}"


def _wheel_tags(filename: str) -> tuple[set[str], set[str], list[str]]:
    parts = filename[: -len(".whl")].split("-")
    if len(parts) not in (5, 6):
        raise ReleaseError(f"not a wheel file name: {filename}")
    py, abi, plat = parts[-3], parts[-2], parts[-1]
    return set(py.split(".")), set(abi.split(".")), plat.split(".")


def pick_wheel(
    wheels: list[dict[str, Any]], target: str | None, python: str
) -> tuple[dict[str, Any] | None, str]:
    """The wheel a target installs, and a note saying how it was picked."""
    if not wheels:
        return None, "no wheel in the lock"
    if target is None:
        if len(wheels) == 1 and wheels[0]["url"].endswith("-none-any.whl"):
            return wheels[0], "the only wheel"
        return None, "platform-dependent; no single wheel"
    patterns = list(gt_targets.load().target(target).raw["wheel_platforms"])
    cp = "cp" + "".join(python.split(".")[:2])
    minor = int(python.split(".")[1])
    ranked: list[tuple[tuple[int, int], dict[str, Any]]] = []
    for wheel in wheels:
        filename = wheel["url"].rsplit("/", 1)[1]
        py, abi, plats = _wheel_tags(filename)
        if cp in py and cp in abi:
            abi_rank = 0
        elif "abi3" in abi and any(t.startswith("cp3") and int(t[3:] or 99) <= minor for t in py):
            abi_rank = 1
        elif "none" in abi and any(t in py for t in ("py3", cp, "py2.py3")):
            abi_rank = 2
        else:
            continue
        if "any" in plats:
            plat_rank = len(patterns)
        else:
            matches = [
                i
                for i, p in enumerate(patterns)
                if any(fnmatch.fnmatchcase(tag, p) for tag in plats)
            ]
            if not matches:
                continue
            plat_rank = min(matches)
        ranked.append(((plat_rank, abi_rank), wheel))
    if not ranked:
        return None, f"no wheel for {target} on CPython {python}"
    ranked.sort(key=lambda item: item[0])
    best = [w for rank, w in ranked if rank == ranked[0][0]]
    if len(best) > 1:
        return None, "more than one wheel fits; no hash claimed"
    return best[0], "picked for the target"


def lock_closure(
    lock_path: Path,
    root: str,
    target: str | None,
    python: str,
    extras: Iterable[str] = (),
) -> tuple[Locked, list[Locked]]:
    """The root package and every locked package its runtime dependencies pull in."""
    with lock_path.open("rb") as handle:
        lock = tomllib.load(handle)
    by_name: dict[str, list[dict[str, Any]]] = {}
    for package in lock.get("package", []):
        by_name.setdefault(package["name"], []).append(package)
    env = marker_env(target, python)

    def find(name: str, version: str | None) -> dict[str, Any]:
        candidates = by_name.get(name, [])
        if version is not None:
            candidates = [p for p in candidates if p.get("version") == version]
        if len(candidates) != 1:
            raise ReleaseError(
                f"uv.lock has {len(candidates)} matches for {name} {version or ''}".rstrip()
            )
        return candidates[0]

    root_pkg = find(root, None)
    seen: dict[str, Locked] = {}
    extras_done: dict[str, set[str]] = {}

    def add_deps(node: Locked, deps: Iterable[dict[str, Any]]) -> None:
        for dep in deps:
            dep_marker = dep.get("marker")
            if dep_marker and env is not None:
                try:
                    if not evaluate_marker(dep_marker, env):
                        continue
                    dep_marker = None
                except MarkerError:
                    pass  # keep it, and say why in the SBOM
            child = visit(find(dep["name"], dep.get("version")), dep_marker, dep.get("extra", []))
            if child.ref not in node.depends_on:
                node.depends_on.append(child.ref)

    def visit(package: dict[str, Any], marker: str | None, wanted_extras: Iterable[str]) -> Locked:
        key = f"{package['name']}@{package.get('version')}"
        node = seen.get(key)
        if node is None:
            wheel, note = pick_wheel(list(package.get("wheels", [])), target, python)
            node = Locked(
                name=package["name"],
                version=str(package.get("version", "")),
                marker=marker,
                wheel=wheel,
                wheel_note=note,
                sdist=package.get("sdist"),
            )
            seen[key] = node
            extras_done[key] = set()
            add_deps(node, package.get("dependencies", []))
        elif marker is None:
            node.marker = None
        # Extras are tracked per package: one reached first plainly and later as pkg[x]
        # still gains x's dependencies.
        for extra in sorted(set(wanted_extras) - extras_done[key]):
            extras_done[key].add(extra)
            add_deps(node, package.get("optional-dependencies", {}).get(extra, []))
        return node

    top = visit(root_pkg, None, extras)
    others = [node for node in seen.values() if node is not top]
    return top, sorted(others, key=lambda n: n.name)


# --- documents ----------------------------------------------------------------------------------


def _timestamp() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    when = dt.datetime.fromtimestamp(int(epoch), dt.UTC) if epoch else dt.datetime.now(dt.UTC)
    return when.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _hash(content: str) -> list[dict[str, str]]:
    return [{"alg": "SHA-256", "content": content}]


def _props(**values: str | None) -> list[dict[str, str]]:
    return [
        {"name": f"guardtrellis:{k.replace('_', '-')}", "value": v} for k, v in values.items() if v
    ]


def _component(node: Locked) -> dict[str, Any]:
    component: dict[str, Any] = {
        "type": "library",
        "bom-ref": node.ref,
        "name": node.name,
        "version": node.version,
        "purl": node.ref,
    }
    references = []
    wheel_name = None
    if node.wheel is not None:
        wheel_name = node.wheel["url"].rsplit("/", 1)[1]
        digest = node.wheel["hash"].split(":", 1)[1]
        component["hashes"] = _hash(digest)
        references.append(
            {"type": "distribution", "url": node.wheel["url"], "hashes": _hash(digest)}
        )
    if node.sdist is not None and "url" in node.sdist:
        references.append(
            {
                "type": "distribution",
                "url": node.sdist["url"],
                "hashes": _hash(node.sdist["hash"].split(":", 1)[1]),
            }
        )
    if references:
        component["externalReferences"] = references
    properties = _props(
        wheel=wheel_name or None,
        wheel_note=None if wheel_name else node.wheel_note,
        marker=node.marker,
    )
    if properties:
        component["properties"] = properties
    return component


def _document(
    main: dict[str, Any],
    components: list[dict[str, Any]],
    dependencies: list[dict[str, Any]],
    seed: str,
) -> dict[str, Any]:
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid5(_NAMESPACE, seed)}",
        "version": 1,
        "metadata": {"timestamp": _timestamp(), "tools": {"components": [TOOL]}, "component": main},
        "components": components,
        "dependencies": dependencies,
    }


def python_sbom(
    lock: Path,
    artifact: Path,
    version: str,
    *,
    target: str | None = None,
    python: str = "3.12",
    pyinstaller: bool = False,
    extras: Iterable[str] = (),
    build: Path | None = None,
) -> dict[str, Any]:
    """SBOM for a binary archive (target given, pyinstaller=True) or the wheel/sdist, with
    the root package's `extras` when the artifact bundles them. ``build`` is the one-folder
    build, whose native libraries are listed (native_libraries)."""
    # A wheel or sdist (no target) may be a release candidate, written the PEP 440 way.
    final = version if target is not None else re.sub(r"(?<=[0-9])rc[1-9][0-9]*$", "", version)
    gt_targets.check_version(final)
    config = gt_targets.load()
    project = config.section("project")
    top, nodes = lock_closure(lock, str(project["name"]), target, python, extras)
    artifact_sha = gt_targets.sha256_file(artifact)
    main_ref = f"{project['name']}@{version}"
    main: dict[str, Any] = {
        "type": "application" if target else "library",
        "bom-ref": main_ref,
        "name": str(project["name"]),
        "version": version,
        "purl": f"pkg:github/{project['repo']}@v{version}"
        if target
        else f"pkg:pypi/{project['name']}@{version}",
        "licenses": [{"license": {"id": str(project["license"])}}],
        "hashes": _hash(artifact_sha),
        "properties": _props(artifact=artifact.name, target=target),
    }
    components = [_component(node) for node in nodes]
    dependencies: list[dict[str, Any]] = [{"ref": main_ref, "dependsOn": list(top.depends_on)}]
    dependencies += [{"ref": node.ref, "dependsOn": node.depends_on} for node in nodes]
    if pyinstaller:
        full = python if python.count(".") == 2 else f"{python}.0"
        runtime: dict[str, Any] = {
            "type": "library",
            "bom-ref": f"pkg:generic/cpython@{full}",
            "name": "cpython",
            "version": full,
            "purl": f"pkg:generic/cpython@{full}",
            "properties": _props(role="interpreter bundled by PyInstaller"),
        }
        bootloader_nodes = [p for p in _locked_packages(lock) if p["name"] == "pyinstaller"]
        if len(bootloader_nodes) != 1:
            raise ReleaseError("uv.lock must lock exactly one pyinstaller for a binary SBOM")
        boot = bootloader_nodes[0]
        bootloader: dict[str, Any] = {
            "type": "library",
            "bom-ref": f"pkg:pypi/pyinstaller@{boot['version']}",
            "name": "pyinstaller",
            "version": str(boot["version"]),
            "purl": f"pkg:pypi/pyinstaller@{boot['version']}",
            "properties": _props(role="bootloader and runtime hooks"),
        }
        components += [runtime, bootloader]
        dependencies[0]["dependsOn"] += [runtime["bom-ref"], bootloader["bom-ref"]]
        dependencies += [
            {"ref": runtime["bom-ref"], "dependsOn": []},
            {"ref": bootloader["bom-ref"], "dependsOn": []},
        ]
        bundled = native_libraries(build) if build is not None else {}
        for native in NATIVE:
            if native.in_cpython or native.name in bundled:
                item = _native_component(native, bundled.get(native.name, []))
                components.append(item)
                dependencies[0]["dependsOn"].append(item["bom-ref"])
                dependencies.append({"ref": item["bom-ref"], "dependsOn": []})
    return _document(main, components, dependencies, f"{artifact.name}:{artifact_sha}")


@dataclass(frozen=True)
class Native:
    """A native library a frozen build can carry. Its licence text is
    packaging/sbom/licenses/<name>.txt, which the third-party notices include."""

    name: str
    license: str  # an SPDX expression
    prefixes: tuple[str, ...]  # file names it ships as start with one of these (any case)
    in_cpython: bool  # linked into CPython's own extension modules in common builds


NATIVE: tuple[Native, ...] = (
    Native("openssl", "Apache-2.0", ("libssl", "libcrypto"), True),
    Native("libffi", "MIT", ("libffi",), True),
    Native("zlib", "Zlib", ("libz.", "zlib"), True),
    Native("expat", "MIT", ("libexpat",), True),
    Native("mpdecimal", "BSD-2-Clause", ("libmpdec",), True),
    Native("bzip2", "bzip2-1.0.6", ("libbz2",), True),
    Native("xz", "0BSD", ("liblzma",), True),
    Native("zstd", "BSD-3-Clause", ("libzstd",), False),  # needed by some Linux OpenSSL builds
    Native("libgcc", "GPL-3.0-or-later WITH GCC-exception-3.1", ("libgcc_s",), False),
    Native("sqlite", "blessing", ("libsqlite3", "sqlite3.dll"), False),
    Native(
        "msvc-runtime",
        "LicenseRef-Microsoft-Visual-Studio-Distributable-Code",
        ("vcruntime", "msvcp", "concrt"),
        False,
    ),
)
_NATIVE_FILE = re.compile(r"\.(so(\.[0-9]+)*|dylib|dll|pyd)$", re.IGNORECASE)
_CPYTHON_FILE = re.compile(r"^(libpython3.*|python3[0-9]*\.dll|python)$", re.IGNORECASE)


def native_libraries(build: Path) -> dict[str, list[str]]:
    """Native library name -> its files (relative to _internal/) in a one-folder build.

    CPython's own files (libpython, pythonXY.dll, the standard library's extension modules
    in lib-dynload/ or at the top level as .pyd) are CPython's component, and a library
    inside a package's folder is that package's. Any other native file must match NATIVE,
    or the run fails: a build never ships a library without its notice."""
    internal = build / "_internal" if (build / "_internal").is_dir() else build
    found: dict[str, list[str]] = {}
    for path in sorted(internal.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        relative = path.relative_to(internal)
        name = relative.name
        if not (_NATIVE_FILE.search(name) or _CPYTHON_FILE.match(name)):
            continue
        if len(relative.parts) > 1:
            continue  # lib-dynload/ (CPython's) or a package's own folder
        if _CPYTHON_FILE.match(name) or name.lower().endswith(".pyd"):
            continue
        match = next((item for item in NATIVE if name.lower().startswith(item.prefixes)), None)
        if match is None:
            raise ReleaseError(
                f"{relative.as_posix()}: a native library with no licence entry; add it to "
                "gt_sbom.NATIVE with its text in packaging/sbom/licenses/"
            )
        found.setdefault(match.name, []).append(relative.as_posix())
    return found


def _native_component(native: Native, files: Sequence[str]) -> dict[str, Any]:
    role = (
        "native library bundled next to CPython"
        if files
        else "native library linked into CPython's extension modules"
    )
    return {
        "type": "library",
        "bom-ref": f"pkg:generic/{native.name}",
        "name": native.name,
        "purl": f"pkg:generic/{native.name}",
        "licenses": [{"expression": native.license}],
        "properties": _props(role=role, files=",".join(files) or None),
    }


def _locked_packages(lock: Path) -> list[dict[str, Any]]:
    with lock.open("rb") as handle:
        packages: list[dict[str, Any]] = tomllib.load(handle).get("package", [])
    return packages


def vsix_sbom(
    npm_sbom: Mapping[str, Any],
    artifact: Path,
    version: str,
    target: str,
    binary_sha256: str,
    binary_sbom: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """SBOM for a platform VSIX: npm's view of the extension plus the embedded binary."""
    gt_targets.check_version(version)
    config = gt_targets.load()
    t = config.target(target)
    if npm_sbom.get("bomFormat") != "CycloneDX":
        raise ReleaseError("the npm SBOM is not CycloneDX")
    if not re.fullmatch(r"[0-9a-f]{64}", binary_sha256):
        raise ReleaseError("binary SHA-256 must be 64 lower-case hex digits")
    artifact_sha = gt_targets.sha256_file(artifact)
    npm_main = dict(npm_sbom.get("metadata", {}).get("component", {}))
    main_ref = str(npm_main.get("bom-ref") or f"vsix:{artifact.name}")
    main = dict(npm_main)
    main.update(
        {
            "type": "application",
            "bom-ref": main_ref,
            "hashes": _hash(artifact_sha),
            "properties": [
                *main.get("properties", []),
                *_props(artifact=artifact.name, vscode_target=t.vscode_target),
            ],
        }
    )
    project = config.section("project")
    binary_ref = f"{project['name']}-binary@{version}"
    binary: dict[str, Any] = {
        "type": "application",
        "bom-ref": binary_ref,
        "name": str(project["name"]),
        "version": version,
        "purl": f"pkg:github/{project['repo']}@v{version}",
        "hashes": _hash(binary_sha256),
        "properties": _props(
            target=target, path=f"{config.section('vsix')['binary_dir']}/{t.executable}"
        ),
    }
    if binary_sbom is not None:
        binary["components"] = list(binary_sbom.get("components", []))
    components = [*npm_sbom.get("components", []), binary]
    dependencies = [dict(d) for d in npm_sbom.get("dependencies", [])]
    for entry in dependencies:
        if entry.get("ref") == main_ref:
            entry["dependsOn"] = [*entry.get("dependsOn", []), binary_ref]
            break
    else:
        dependencies.append({"ref": main_ref, "dependsOn": [binary_ref]})
    dependencies.append({"ref": binary_ref, "dependsOn": []})
    return _document(main, components, dependencies, f"{artifact.name}:{artifact_sha}")


def write(document: Mapping[str, Any], path: Path) -> Path:
    """Write the SBOM without following a link at `path` (gt_targets.write_file)."""
    return gt_targets.write_file(path, json.dumps(document, indent=2, sort_keys=False) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="kind", required=True)
    for kind in ("binary", "python", "vsix"):
        p = sub.add_parser(kind)
        p.add_argument("--artifact", type=Path, required=True)
        p.add_argument("--version", required=True)
        p.add_argument("--out", type=Path)
        if kind in ("binary", "python"):
            p.add_argument("--lock", type=Path, required=True)
            p.add_argument("--python", default="3.12", help="CPython version of the build")
            p.add_argument(
                "--extra",
                action="append",
                default=[],
                help="an extra of the root package to include",
            )
        if kind in ("binary", "vsix"):
            p.add_argument("--target", required=True)
        if kind == "binary":
            p.add_argument(
                "--build", type=Path, help="the one-folder build, for its native libraries"
            )
        if kind == "vsix":
            p.add_argument("--npm-sbom", type=Path, required=True)
            p.add_argument("--binary-sha256", required=True)
            p.add_argument("--binary-sbom", type=Path)
    args = parser.parse_args(argv)
    config = gt_targets.load()
    try:
        if args.kind == "binary":
            doc = python_sbom(
                args.lock,
                args.artifact,
                args.version,
                target=args.target,
                python=args.python,
                pyinstaller=True,
                extras=args.extra,
                build=args.build,
            )
        elif args.kind == "python":
            doc = python_sbom(
                args.lock, args.artifact, args.version, python=args.python, extras=args.extra
            )
        else:
            npm = json.loads(args.npm_sbom.read_text(encoding="utf-8"))
            embedded = (
                json.loads(args.binary_sbom.read_text(encoding="utf-8"))
                if args.binary_sbom
                else None
            )
            doc = vsix_sbom(
                npm, args.artifact, args.version, args.target, args.binary_sha256, embedded
            )
        out = args.out or args.artifact.with_name(config.sbom_name(args.artifact.name))
        print(write(doc, out))
    except (ReleaseError, MarkerError, OSError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
