"""Checks the release dry run (scripts/release/dry_run.py) applies to finished artifacts.

Every function here reads files the dry run built or was given, and returns a list of
problems (empty when the check passes). None of them runs a tool, touches the network or
writes outside the directory it is given. Standard library only, except `schema_problems`,
which needs jsonschema (the SDK's own dependency) and says so when it is missing.
"""

from __future__ import annotations

import bz2
import hashlib
import json
import os
import re
import stat
import struct
import tarfile
import unicodedata
import xml.etree.ElementTree as ElementTree
import zipfile
import zlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

HEX64 = re.compile(r"^[0-9a-f]{64}$")
# What `sha256sum` writes in text mode: lower-case hex, two spaces, a bare file name.
SUMS_LINE = re.compile(r"^([0-9a-f]{64})  ([^\s/\\]+)$")
# `# @rendered <key>` pins (packaging/render.py): the quoted value before the marker.
PIN_LINE = re.compile(r"""^.*?(['"])([^'"]*)\1\s*#\s*@rendered\s+([A-Za-z0-9_-]+)\s*$""", re.M)
ANY_PIN = re.compile(r"#\s*@rendered\b")
PLACEHOLDER = re.compile(r"@[A-Z][A-Z0-9_-]*@")
ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)
MAX_BUNDLE_BYTES = 16 * 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


# --- SHA256SUMS ---------------------------------------------------------------------------------


def format_sums(entries: Mapping[str, str]) -> str:
    for name, digest in entries.items():
        if not HEX64.fullmatch(digest) or not SUMS_LINE.fullmatch(f"{digest}  {name}"):
            raise ValueError(f"cannot list {name!r} in SHA256SUMS")
    return "".join(f"{entries[name]}  {name}\n" for name in sorted(entries))


def sums_problems(
    sums: Path,
    directory: Path,
    required: Iterable[str] = (),
    forbidden: Iterable[str] = (),
    unlisted: Iterable[str] = (),
) -> list[str]:
    """SHA256SUMS' shape and coverage: `sha256sum` text-mode lines, sorted, one per file,
    bare names; every listed file is in ``directory`` with that hash; every other file in
    ``directory`` is listed, but for the ``unlisted`` ones (files that pin SHA256SUMS or are
    pinned by hash elsewhere), which must not be; every ``required`` name is listed."""
    problems: list[str] = []
    raw = sums.read_bytes()
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return ["SHA256SUMS is not ASCII"]
    if not text:
        return ["SHA256SUMS is empty"]
    if not text.endswith("\n") or "\r" in text:
        problems.append("SHA256SUMS must end with a newline and use LF line endings")
    listed: dict[str, str] = {}
    names: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        match = SUMS_LINE.fullmatch(line)
        if match is None:
            problems.append(f"SHA256SUMS line {number} is not `<sha256>  <name>`")
            continue
        digest, name = match.groups()
        if name in listed:
            problems.append(f"SHA256SUMS lists {name} twice")
        listed[name] = digest
        names.append(name)
    if names != sorted(names):
        problems.append("SHA256SUMS is not sorted by name")
    for name, digest in sorted(listed.items()):
        path = directory / name
        if path.is_symlink() or not path.is_file():
            problems.append(f"SHA256SUMS lists {name}, which is not a file in the release")
        elif sha256_file(path) != digest:
            problems.append(f"SHA256SUMS has the wrong hash for {name}")
    unlisted = set(unlisted)
    present = {p.name for p in directory.iterdir() if p.name != sums.name}
    for name in sorted(present - set(listed) - unlisted):
        problems.append(f"{name} is in the release but not in SHA256SUMS")
    for name in sorted(set(required) - set(listed)):
        problems.append(f"SHA256SUMS does not list {name}")
    for name in sorted((set(forbidden) | unlisted) & set(listed)):
        problems.append(f"SHA256SUMS lists {name}, which is pinned by hash elsewhere")
    return problems


# --- the build manifest inside a binary archive -------------------------------------------------


def _safe_member(name: str) -> bool:
    path = PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts and "\\" not in name


def extract_archive(archive: Path, destination: Path) -> Path:
    """Extract a release archive into the new directory ``destination``; its one root."""
    destination.mkdir(parents=True)
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as bundle:
            for info in bundle.infolist():
                if not _safe_member(info.filename):
                    raise ValueError(f"{archive.name} holds an unsafe path")
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise ValueError(f"{archive.name} holds a symbolic link")
            bundle.extractall(destination)
    elif archive.name.endswith(".tar.gz"):
        with tarfile.open(archive, "r:gz") as bundle:
            bundle.extractall(destination, filter="data")
    else:
        raise ValueError(f"not a release archive: {archive.name}")
    entries = list(destination.iterdir())
    if len(entries) != 1 or not entries[0].is_dir() or entries[0].is_symlink():
        raise ValueError(f"{archive.name} must hold exactly one top-level directory")
    return entries[0]


@dataclass
class ArchiveReport:
    problems: list[str] = field(default_factory=list)
    version: str | None = None
    manifest_sha256: str | None = None
    root: Path | None = None  # where the archive was unpacked


def archive_problems(
    archive: Path,
    manifest_asset: Path | None,
    *,
    root_name: str,
    executable: str,
    manifest_name: str,
    target: str,
    scratch: Path,
    verify_build: Any,
) -> ArchiveReport:
    """A binary archive against its build manifest (WS2.5): one root directory with the name
    targets.toml gives, the executable in it, the manifest inside equal to the published
    copy, naming this target, and every file of the build as the manifest lists it
    (``verify_build`` is guardtrellis.delivery.verify_build)."""
    report = ArchiveReport()
    try:
        root = extract_archive(archive, scratch)
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        report.problems.append(f"cannot open {archive.name}: {error}")
        return report
    report.root = root
    if root.name != root_name:
        report.problems.append(f"{archive.name}'s root is {root.name}, not {root_name}")
    exe = root / executable
    if exe.is_symlink() or not exe.is_file():
        report.problems.append(f"{archive.name} has no {executable}")
    inside = root / manifest_name
    if inside.is_symlink() or not inside.is_file():
        report.problems.append(f"{archive.name} has no {manifest_name}")
        return report
    raw = inside.read_bytes()
    report.manifest_sha256 = hashlib.sha256(raw).hexdigest()
    if manifest_asset is None or not manifest_asset.is_file():
        report.problems.append("the build manifest's published copy is missing")
    elif manifest_asset.read_bytes() != raw:
        report.problems.append(f"{manifest_asset.name} differs from the manifest in the archive")
    try:
        body = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        report.problems.append(f"{manifest_name} is not JSON")
        return report
    report.version = body.get("version") if isinstance(body, dict) else None
    if not isinstance(body, dict) or body.get("target") != target:
        report.problems.append(f"{manifest_name} does not name the target {target}")
    try:
        verify_build(root, report.manifest_sha256)
    except ValueError as error:  # delivery.ManifestError
        report.problems.append(f"the build does not match its manifest: {error}")
    return report


# --- VSIX: VS Code Marketplace and Open VSX -----------------------------------------------------


@dataclass
class Vsix:
    package: dict[str, Any]
    identity: dict[str, str]
    properties: dict[str, str]
    names: list[str]
    binary_pin: dict[str, Any] | None


def read_vsix(path: Path) -> Vsix:
    with zipfile.ZipFile(path) as bundle:
        names = [info.filename for info in bundle.infolist()]
        for name in names:
            if not _safe_member(name):
                raise ValueError(f"{path.name} holds an unsafe path")
        raw = bundle.read("extension.vsixmanifest")
        if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
            raise ValueError("extension.vsixmanifest declares a DOCTYPE or entities")
        package = json.loads(bundle.read("extension/package.json"))
        pin = None
        if "extension/guardtrellis-binary.json" in names:
            pin = json.loads(bundle.read("extension/guardtrellis-binary.json"))
    root = ElementTree.fromstring(raw)
    identity: dict[str, str] = {}
    properties: dict[str, str] = {}
    for element in root.iter():
        tag = element.tag.rsplit("}", 1)[-1]
        if tag == "Identity":
            identity = dict(element.attrib)
        elif tag == "Property" and "Id" in element.attrib:
            properties[element.attrib["Id"]] = element.attrib.get("Value", "")
    return Vsix(package, identity, properties, names, pin)


def vsix_problems(vsix: Vsix, *, version: str, vscode_target: str, binary_dir: str) -> list[str]:
    """What the Marketplace and Open VSX read from a platform VSIX, and the bundled binary."""
    problems = []
    if vsix.identity.get("Version") != version or vsix.package.get("version") != version:
        problems.append(
            f"the VSIX says version {vsix.identity.get('Version')!r} "
            f"(package.json {vsix.package.get('version')!r}), not {version}"
        )
    if vsix.identity.get("TargetPlatform") != vscode_target:
        problems.append(f"the VSIX does not declare TargetPlatform {vscode_target}")
    if vsix.identity.get("Publisher") != vsix.package.get("publisher"):
        problems.append("the VSIX manifest's publisher differs from package.json's")
    if vsix.identity.get("Id") != vsix.package.get("name"):
        problems.append("the VSIX manifest's id differs from package.json's name")
    if not any(name.startswith(f"extension/{binary_dir}/") for name in vsix.names):
        problems.append(f"the VSIX carries no {binary_dir}/")
    pin = vsix.binary_pin
    if not isinstance(pin, dict) or pin.get("version") != version:
        problems.append("guardtrellis-binary.json is missing or names another version")
    elif not HEX64.fullmatch(str(pin.get("manifest_sha256", ""))):
        problems.append("guardtrellis-binary.json has no build manifest SHA-256")
    for development in ("scripts", "devDependencies", "private"):
        if development in vsix.package:
            problems.append(f"package.json in the VSIX still has {development!r}")
    return problems


# Open VSX's publish-time metadata rules, transcribed from
# eclipse/openvsx@10beb87326e2c4e64958a638b331330b4eddcafd
# server/src/main/java/org/eclipse/openvsx/ExtensionValidator.java (with util/TargetPlatform
# and entities/SemanticVersion), 3 Dec 2026. Open VSX publishes no offline validator; this
# checks our VSIX against that reading of its source, not against the server.
OPENVSX_SOURCE = (
    "eclipse/openvsx@10beb87326e2c4e64958a638b331330b4eddcafd ExtensionValidator.java "
    "(transcribed 3 Dec 2026)"
)
_OVSX_NAME = re.compile(r"^[\w\-+$~]+$", re.ASCII)
_OVSX_SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)
_OVSX_TARGETS = frozenset(
    {
        "universal",
        "win32-x64",
        "win32-ia32",
        "win32-arm64",
        "linux-x64",
        "linux-arm64",
        "linux-armhf",
        "alpine-x64",
        "alpine-arm64",
        "darwin-x64",
        "darwin-arm64",
        "web",
    }
)
_OVSX_BAD_CATEGORIES = frozenset({"Cc", "Cf", "Cn", "Co", "Zl", "Zp"})
_OVSX_STRING = 255
_OVSX_DESCRIPTION = 2048


def _java_length(value: str) -> int:
    return len(value.encode("utf-16-le")) // 2


def _bad_characters(value: str, allowed: str = "") -> bool:
    return any(
        unicodedata.category(ch) in _OVSX_BAD_CATEGORIES and ch not in allowed for ch in value
    )


def _bad_url(value: str) -> bool:
    if value.startswith("git+") and len(value) > 4:
        value = value[4:]
    try:
        parts = urlsplit(value)
    except ValueError:
        return True
    if not parts.scheme:
        return True
    if parts.scheme in ("http", "https"):
        return not parts.hostname
    return parts.scheme not in ("ftp", "file", "jar", "mailto")


def _url_of(value: Any) -> str | None:
    if isinstance(value, dict):
        value = value.get("url")
    return value if isinstance(value, str) else None


def openvsx_problems(package: Mapping[str, Any], target_platform: str) -> list[str]:
    """Open VSX's checks on the namespace (publisher), name, version, target platform and the
    metadata it reads from package.json."""
    problems: list[str] = []
    for label, value in (("namespace", package.get("publisher")), ("name", package.get("name"))):
        if not isinstance(value, str) or value in ("", "-"):
            problems.append(f"Open VSX: the {label} must not be empty")
        elif not _OVSX_NAME.fullmatch(value) or _java_length(value) > _OVSX_STRING:
            problems.append(f"Open VSX: invalid {label} {value!r}")
    version = package.get("version")
    if not isinstance(version, str) or not version:
        problems.append("Open VSX: the version must not be empty")
    else:
        if version in ("latest", "pre-release", "reviews"):
            problems.append(f"Open VSX: the version {version!r} is reserved")
        if not _OVSX_SEMVER.fullmatch(version):
            problems.append("Open VSX: the version is not a semantic version")
    if target_platform not in _OVSX_TARGETS:
        problems.append(f"Open VSX: unsupported target platform {target_platform!r}")

    def text(field_name: str, value: Any, limit: int, allowed: str = "") -> None:
        values = value if isinstance(value, list) else [value]
        for item in values:
            if item is None:
                continue
            if not isinstance(item, str):
                problems.append(f"Open VSX: {field_name} must be text")
            elif _bad_characters(item, allowed):
                problems.append(f"Open VSX: invalid character in {field_name}")
            elif _java_length(item) > limit:
                problems.append(f"Open VSX: {field_name} is over {limit} characters")

    text("displayName", package.get("displayName"), _OVSX_STRING)
    text("description", package.get("description"), _OVSX_DESCRIPTION, allowed="‍")
    text("categories", package.get("categories"), _OVSX_STRING)
    text("keywords", package.get("keywords"), _OVSX_STRING)
    text("license", package.get("license"), _OVSX_STRING)
    for name in ("homepage", "repository", "bugs"):
        url = _url_of(package.get(name))
        if url:
            if _bad_url(url):
                problems.append(f"Open VSX: invalid URL in {name}")
            if _java_length(url) > _OVSX_STRING:
                problems.append(f"Open VSX: {name} is over {_OVSX_STRING} characters")
    markdown = package.get("markdown")
    if markdown and markdown not in ("github", "standard"):
        problems.append("Open VSX: markdown must be github or standard")
    banner = package.get("galleryBanner")
    if isinstance(banner, dict):
        text("galleryBanner.color", banner.get("color"), 16)
        if banner.get("theme") and banner["theme"] not in ("dark", "light"):
            problems.append("Open VSX: galleryBanner.theme must be dark or light")
    qna = package.get("qna")
    if isinstance(qna, str) and qna and qna not in ("marketplace", "false") and _bad_url(qna):
        problems.append("Open VSX: qna must be marketplace, false or a URL")
    return problems


# --- the macOS installer package ---------------------------------------------------------------

_XAR_HEADER = struct.Struct(">4sHHQQI")
_XAR_LIMIT = 16 * 1024 * 1024


def _inflate(data: bytes, style: str) -> bytes:
    if style in ("", "application/octet-stream"):
        return data
    if style == "application/x-gzip":
        inflater = zlib.decompressobj()
        out = inflater.decompress(data, _XAR_LIMIT)
        if inflater.unconsumed_tail:
            raise ValueError("a xar member is over 16 MiB")
        return out
    if style == "application/x-bzip2":
        out = bz2.BZ2Decompressor().decompress(data, _XAR_LIMIT)
        return out
    raise ValueError(f"unknown xar encoding {style!r}")


def _xml(raw: bytes) -> ElementTree.Element:
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        raise ValueError("XML with a DOCTYPE or entities is refused")
    return ElementTree.fromstring(raw)


def xar_member(path: Path, name: str) -> bytes:
    """A top-level member of a xar archive (a .pkg made by productbuild)."""
    raw = path.read_bytes()
    if len(raw) < _XAR_HEADER.size:
        raise ValueError(f"{path.name} is not a xar archive")
    magic, header_size, _, toc_size, toc_length, _ = _XAR_HEADER.unpack_from(raw)
    if magic != b"xar!" or toc_length > _XAR_LIMIT:
        raise ValueError(f"{path.name} is not a xar archive")
    toc = _inflate(raw[header_size : header_size + toc_size], "application/x-gzip")
    if len(toc) != toc_length:
        raise ValueError(f"{path.name}'s table of contents is damaged")
    heap = header_size + toc_size
    for entry in _xml(toc).iterfind("toc/file"):
        data = entry.find("data")
        if entry.findtext("name") != name or data is None:
            continue
        offset, length = int(data.findtext("offset", "-1")), int(data.findtext("length", "-1"))
        if offset < 0 or length < 0 or heap + offset + length > len(raw):
            raise ValueError(f"{path.name}: {name} lies outside the archive")
        encoding = data.find("encoding")
        style = encoding.get("style", "") if encoding is not None else ""
        return _inflate(raw[heap + offset : heap + offset + length], style)
    raise ValueError(f"{path.name} has no {name}")


def pkg_problems(
    path: Path, *, identifier: str, version: str, host_architecture: str
) -> tuple[list[str], str | None]:
    """The product archive's Distribution names this release's component, version and CPU.
    Its signature and notarization are checked on macOS (pkgutil, spctl), not here."""
    try:
        distribution = _xml(xar_member(path, "Distribution"))
    except (OSError, ValueError, zlib.error, ElementTree.ParseError) as error:
        return [f"cannot read the package's Distribution: {error}"], None
    problems = []
    refs = [
        r for r in distribution.iter("pkg-ref") if r.get("id") == identifier and r.get("version")
    ]
    found = refs[0].get("version") if refs else None
    if found is None:
        problems.append(f"the Distribution has no versioned pkg-ref for {identifier}")
    options = distribution.find("options")
    if options is None or options.get("hostArchitectures") != host_architecture:
        problems.append(f"the Distribution does not require the {host_architecture} CPU")
    return problems, found


# --- CycloneDX SBOMs ----------------------------------------------------------------------------


def sbom_problems(path: Path, *, artifact: Path, version: str) -> list[str]:
    """The SBOM next to an artifact (packaging/sbom/gt_sbom.py): CycloneDX 1.5 JSON whose
    subject is that artifact, by name and SHA-256, at this version. Its full schema is
    checked by tests/delivery against the pinned CycloneDX schema."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        return [f"{path.name} cannot be read as JSON: {error}"]
    problems = []
    if not isinstance(data, dict):
        return [f"{path.name} is not a JSON object"]
    if data.get("bomFormat") != "CycloneDX" or data.get("specVersion") != "1.5":
        problems.append(f"{path.name} is not CycloneDX 1.5")
    metadata = data.get("metadata")
    component = metadata.get("component") if isinstance(metadata, dict) else None
    if not isinstance(component, dict):
        return [*problems, f"{path.name} names no subject component"]
    hashes = {
        h.get("alg"): h.get("content") for h in component.get("hashes", []) if isinstance(h, dict)
    }
    if hashes.get("SHA-256") != sha256_file(artifact):
        problems.append(f"{path.name} does not carry {artifact.name}'s SHA-256")
    if version not in (component.get("version"), f"v{version}"):
        problems.append(f"{path.name} describes version {component.get('version')!r}")
    return problems


# --- rendered release copies --------------------------------------------------------------------


def rendered_pins(text: str) -> list[tuple[str, str]]:
    """(key, value) of every `# @rendered <key>` pin."""
    return [(match.group(3), match.group(2)) for match in PIN_LINE.finditer(text)]


def pin_problems(text: str, expected: Mapping[str, str], required: Iterable[str] = ()) -> list[str]:
    """A release copy has every ``required`` pin, each pin filled with the value this release
    gives it, and no template placeholder left."""
    problems = []
    pins = rendered_pins(text)
    if len(pins) != len(ANY_PIN.findall(text)):
        problems.append("a `# @rendered` marker is not on a quoted pin")
    keys = [key for key, _ in pins]
    for key in required:
        if keys.count(key) != 1:
            problems.append(f"expected one {key} pin, found {keys.count(key)}")
    for key, value in pins:
        if not value:
            problems.append(f"the {key} pin is empty")
        elif key not in expected:
            problems.append(f"unknown pin {key!r}")
        elif value != expected[key]:
            problems.append(f"the {key} pin is not this release's")
    left = PLACEHOLDER.search(text)
    if left:
        problems.append(f"a template placeholder is left: {left.group(0)}")
    return problems


# --- package-manager manifests: every archive URL and hash ---------------------------------------

_HOMEBREW_PAIR = re.compile(r'^\s*url "([^"]*)"\s*\n\s*sha256 "([^"]*)"', re.M)
_ANY_URL = re.compile(r"https?://[^\s'\"]+")


def package_pairs(kind: str, text: str) -> list[tuple[str, str]]:
    """(archive URL, hash) for every archive a Homebrew formula, Scoop manifest or winget
    installer manifest installs; hashes lower-cased."""
    if kind == "homebrew":
        pairs = _HOMEBREW_PAIR.findall(text)
    elif kind == "scoop":
        data = json.loads(text)
        architectures = data.get("architecture", {}) if isinstance(data, dict) else {}
        pairs = [
            (str(entry.get("url", "")), str(entry.get("hash", "")))
            for entry in architectures.values()
            if isinstance(entry, dict)
        ]
    elif kind == "winget":
        import yaml

        data = yaml.safe_load(text)
        installers = data.get("Installers", []) if isinstance(data, dict) else []
        pairs = [
            (str(entry.get("InstallerUrl", "")), str(entry.get("InstallerSha256", "")))
            for entry in installers
            if isinstance(entry, dict)
        ]
    else:
        raise ValueError(f"no archive hashes in a {kind} manifest")
    return [(url, digest.lower()) for url, digest in pairs]


def package_hash_problems(kind: str, text: str, expected: Mapping[str, str]) -> list[str]:
    """The manifest installs exactly the archives in ``expected`` (URL to hash, from the
    SHA256SUMS the release copies were rendered from), each with its hash."""
    try:
        pairs = package_pairs(kind, text)
    except (ValueError, ImportError) as error:
        return [f"cannot read the {kind} manifest: {error}"]
    problems = []
    found = dict(pairs)
    if len(found) != len(pairs):
        problems.append("an archive URL is listed twice")
    downloads = {url for url in _ANY_URL.findall(text) if "/releases/download/" in url}
    for url in sorted(downloads - set(found)):
        problems.append(f"{url} has no hash")
    for url in sorted(set(expected) - set(found)):
        problems.append(f"{url.rsplit('/', 1)[-1]} is not installed")
    for url in sorted(set(found) - set(expected)):
        problems.append(f"{url} is not an archive of this release")
    for url in sorted(set(found) & set(expected)):
        digest = found[url]
        if not digest:
            problems.append(f"{url.rsplit('/', 1)[-1]} has no hash")
        elif set(digest) <= {"0"}:
            problems.append(f"{url.rsplit('/', 1)[-1]} has an all-zero hash")
        elif digest != expected[url].lower():
            problems.append(f"{url.rsplit('/', 1)[-1]} has a hash SHA256SUMS does not give")
    return problems


# --- the release's Sigstore trusted root ----------------------------------------------------------

SIGSTORE_TRUSTED_ROOT = "application/vnd.dev.sigstore.trustedroot+json"


def trusted_root_problems(path: Path) -> list[str]:
    """A Sigstore trusted root as `gh attestation trusted-root` writes it: JSON lines, every
    one a trusted root by its mediaType. Stand-in text anywhere is refused."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        return [f"cannot read it: {error}"]
    if "STAND-IN" in text.upper():
        return ["it holds stand-in text, so it is not the release's trusted root"]
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return ["it is empty"]
    problems = []
    for number, line in enumerate(lines, start=1):
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            problems.append(f"line {number} is not JSON")
            continue
        media = data.get("mediaType") if isinstance(data, dict) else None
        if not isinstance(media, str) or not media.startswith(SIGSTORE_TRUSTED_ROOT):
            problems.append(f"line {number} is not a Sigstore trusted root (its mediaType)")
    return problems


# --- glibc floor of Linux executables (a small ELF reader) ----------------------------------------

_SHT_GNU_VERNEED = 0x6FFFFFFE
_GLIBC = re.compile(r"^GLIBC_(\d+)\.(\d+)(?:\.(\d+))?$")
_ELF_LIMIT = 4096  # version-need entries read at most


def elf_glibc_versions(path: Path) -> set[tuple[int, ...]] | None:
    """The GLIBC_x.y symbol versions an ELF file needs (its .gnu.version_r section); None
    when the file is not ELF. A damaged ELF file raises ValueError: its needs are unknown."""
    with path.open("rb") as handle:
        raw = handle.read()
    if raw[:4] != b"\x7fELF":
        return None
    if len(raw) < 64 or raw[4] not in (1, 2) or raw[5] not in (1, 2):
        raise ValueError(f"{path.name}: not a readable ELF header")
    wide = raw[4] == 2
    order = "<" if raw[5] == 1 else ">"
    try:
        if wide:
            shoff = struct.unpack_from(order + "Q", raw, 0x28)[0]
            shentsize, shnum = struct.unpack_from(order + "HH", raw, 0x3A)
            section = struct.Struct(order + "IIQQQQIIQQ")
        else:
            shoff = struct.unpack_from(order + "I", raw, 0x20)[0]
            shentsize, shnum = struct.unpack_from(order + "HH", raw, 0x2E)
            section = struct.Struct(order + "IIIIIIIIII")
        if shoff == 0 or shnum == 0:
            raise ValueError(f"{path.name} has no section headers; its glibc needs are unknown")
        if shentsize != section.size or shoff + shnum * shentsize > len(raw):
            raise ValueError(f"{path.name}: section headers lie outside the file")
        headers = [section.unpack_from(raw, shoff + i * shentsize) for i in range(shnum)]
        found: set[tuple[int, ...]] = set()
        need = struct.Struct(order + "HHIII")
        aux = struct.Struct(order + "IHHII")
        for header in headers:
            if header[1] != _SHT_GNU_VERNEED:
                continue
            offset, size, link, count = header[4], header[5], header[6], header[7]
            strtab = headers[link]
            strings = raw[strtab[4] : strtab[4] + strtab[5]]
            entry = offset
            for _ in range(min(count, _ELF_LIMIT)):
                if entry + need.size > offset + size:
                    raise ValueError(f"{path.name}: a version need lies outside its section")
                _, aux_count, _, aux_offset, next_offset = need.unpack_from(raw, entry)
                item = entry + aux_offset
                for _ in range(min(aux_count, _ELF_LIMIT)):
                    _, _, _, name, next_aux = aux.unpack_from(raw, item)
                    end = strings.find(b"\0", name)
                    text = strings[name : end if end >= 0 else None].decode("ascii", "replace")
                    match = _GLIBC.match(text)
                    if match:
                        found.add(tuple(int(g) for g in match.groups() if g is not None))
                    if next_aux == 0:
                        break
                    item += next_aux
                if next_offset == 0:
                    break
                entry += next_offset
        return found
    except (struct.error, IndexError) as error:
        raise ValueError(f"{path.name}: damaged ELF file ({error})") from None


def glibc_problems(root: Path, floor: tuple[int, ...]) -> tuple[list[str], tuple[int, ...]]:
    """Every ELF file under ``root`` (the executable and the libraries bundled with it) needs
    no GLIBC_ version above ``floor``; the newest version found."""
    problems: list[str] = []
    newest: tuple[int, ...] = (0,)
    for directory, _, files in os.walk(root, followlinks=False):
        for name in sorted(files):
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file():
                continue
            try:
                versions = elf_glibc_versions(path)
            except (OSError, ValueError) as error:
                problems.append(str(error))
                continue
            for version in versions or ():
                newest = max(newest, version)
                if version > floor:
                    problems.append(
                        f"{path.relative_to(root).as_posix()} needs GLIBC_"
                        f"{'.'.join(map(str, version))}, above {'.'.join(map(str, floor))}"
                    )
    return problems, newest


# --- JSON Schema (vendored host schemas, tests/arms/schemas) --------------------------------------


def schema_problems(schema: Path, instance: Any) -> list[str] | None:
    """Errors of ``instance`` against the Draft 7 schema at ``schema``; None when jsonschema
    is not installed (the check cannot run)."""
    try:
        from jsonschema import Draft7Validator
    except ImportError:
        return None
    loaded = json.loads(schema.read_text(encoding="utf-8"))
    errors = Draft7Validator(loaded).iter_errors(instance)
    return sorted(f"{'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}" for e in errors)


# --- deterministic bundles (the Claude Code and Cursor listings) ----------------------------------


def bundle_members(root: Path, entries: Iterable[str]) -> list[Path]:
    """Every regular file under each of ``entries`` (relative to ``root``), sorted; a link or
    anything else that is not a file or directory is refused."""
    found: list[Path] = []
    for entry in entries:
        start = root / entry
        if start.is_symlink():
            raise ValueError(f"{entry} is a symbolic link")
        if start.is_file():
            found.append(start)
            continue
        if not start.is_dir():
            raise ValueError(f"{entry} is missing")
        for directory, dirs, files in os.walk(start, followlinks=False):
            for name in sorted([*dirs, *files]):
                path = Path(directory) / name
                if path.is_symlink():
                    raise ValueError(f"{path.relative_to(root)} is a symbolic link")
                if path.is_file():
                    found.append(path)
                elif not path.is_dir():
                    raise ValueError(f"{path.relative_to(root)} is not a regular file")
    return sorted(set(found), key=lambda p: p.relative_to(root).as_posix())


def bundle_bytes(root: Path, entries: Iterable[str]) -> bytes:
    """A deterministic zip of ``entries``: sorted names, fixed times, modes 0644."""
    import io

    buffer = io.BytesIO()
    total = 0
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
        for path in bundle_members(root, entries):
            data = path.read_bytes()
            total += len(data)
            if total > MAX_BUNDLE_BYTES:
                raise ValueError("the bundle is over 16 MiB")
            info = zipfile.ZipInfo(path.relative_to(root).as_posix(), ZIP_EPOCH)
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            bundle.writestr(info, data)
    return buffer.getvalue()


def extract_bundle(bundle: Path, destination: Path) -> Path:
    destination.mkdir(parents=True)
    with zipfile.ZipFile(bundle) as archive:
        for info in archive.infolist():
            if not _safe_member(info.filename) or stat.S_ISLNK(info.external_attr >> 16):
                raise ValueError(f"{bundle.name} holds an unsafe entry")
        archive.extractall(destination)
    return destination


def plugin_path_problems(plugin: Path, manifest: Mapping[str, Any]) -> list[str]:
    """Every path a plugin manifest names exists inside the plugin."""
    problems = []
    for key in ("logo", "icon", "commands", "hooks", "agents", "skills", "mcpServers"):
        value = manifest.get(key)
        if isinstance(value, str) and not value.startswith(("http://", "https://")):
            target = (plugin / value).resolve()
            if not target.is_relative_to(plugin.resolve()) or not target.exists():
                problems.append(f"the plugin's {key} ({value}) is not in the bundle")
    return problems


def marketplace_problems(root: Path, marketplace: Mapping[str, Any], plugin_dir: str) -> list[str]:
    """Every plugin a marketplace lists is a folder of the bundle whose manifest has its name."""
    problems = []
    plugins = marketplace.get("plugins")
    if not isinstance(plugins, list) or not plugins:
        return ["the marketplace lists no plugin"]
    for entry in plugins:
        source = entry.get("source") if isinstance(entry, dict) else None
        if not isinstance(source, str) or not source.startswith("./") or ".." in source:
            problems.append("a marketplace entry's source is not a ./ path inside the bundle")
            continue
        manifest = root / source / plugin_dir / "plugin.json"
        try:
            name = json.loads(manifest.read_text(encoding="utf-8")).get("name")
        except (OSError, ValueError):
            problems.append(f"{source} has no readable {plugin_dir}/plugin.json")
            continue
        if name != entry.get("name"):
            problems.append(f"{source}'s plugin is named {name!r}, not {entry.get('name')!r}")
    return problems
