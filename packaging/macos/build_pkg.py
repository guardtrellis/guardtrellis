#!/usr/bin/env python3
"""Build the macOS installer package for one darwin target (WS1.5).

    python packaging/macos/build_pkg.py --version 0.3.0 --target darwin-arm64 \\
        --release-dir dist --out dist/pkg

Steps: check the archive against SHA256SUMS; lay out the payload exactly as install.sh
does, under the system prefix in packaging/targets.toml ([macos_pkg]); `pkgbuild` the
component; `productbuild` the product with the rendered distribution.xml; then, when the
signing workflow (Wave 4) provides them, sign, notarise and staple.

Signing hooks. The Wave 4 signing workflow sets these in its `release` environment; no
secret lives in the repo, and none is ever printed:

    GT_MACOS_INSTALLER_IDENTITY   "Developer ID Installer: <name> (<team id>)" in the
                                  runner's keychain; passed to productbuild --sign
    GT_NOTARY_KEY_PATH            App Store Connect API key (.p8) file for notarytool
    GT_NOTARY_KEY_ID              its key id
    GT_NOTARY_ISSUER              its issuer id
    GT_PKG_REQUIRE_SIGNING=1      fail unless all four are set and the binary inside the
                                  archive already carries a valid Developer ID signature

Without them the package is unsigned and only good for tests. The binary itself is signed
(codesign, hardened runtime) before it is archived; this script never re-signs it.

`--render-only DIR` writes the payload and distribution.xml without calling any Apple tool,
on any OS; the tests use it. Building needs macOS and refuses elsewhere.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import gt_targets  # noqa: E402
from gt_targets import Config, ReleaseError  # noqa: E402

SIGNING_ENV = (
    "GT_MACOS_INSTALLER_IDENTITY",
    "GT_NOTARY_KEY_PATH",
    "GT_NOTARY_KEY_ID",
    "GT_NOTARY_ISSUER",
)


@dataclass(frozen=True)
class PkgSpec:
    version: str
    target: str
    identifier: str
    prefix: str
    paths_d: str
    minimum_os: str
    pkg_arch: str
    executable: str
    archive_root: str
    product_name: str

    @property
    def component_name(self) -> str:
        return f"{self.identifier}.component.pkg"


def spec_for(version: str, target: str, config: Config | None = None) -> PkgSpec:
    config = config or gt_targets.load()
    t = config.target(target)
    if t.os != "darwin":
        raise ReleaseError(f"{target} is not a macOS target")
    pkg = config.section("macos_pkg")
    return PkgSpec(
        version=gt_targets.check_version(version),
        target=target,
        identifier=str(pkg["identifier"]),
        prefix=str(pkg["prefix"]),
        paths_d=str(pkg["paths_d"]),
        minimum_os=str(pkg["minimum_os"]),
        pkg_arch=str(t.raw["pkg_arch"]),
        executable=t.executable,
        archive_root=config.archive_root(version, target),
        product_name=str(pkg["name"]).format(version=version, target=target),
    )


def render_distribution(spec: PkgSpec) -> str:
    template = (HERE / "distribution.xml.in").read_text(encoding="utf-8")
    values = {
        "VERSION": spec.version,
        "PKG_ARCH": spec.pkg_arch,
        "MINIMUM_OS": spec.minimum_os,
        "IDENTIFIER": spec.identifier,
        "COMPONENT": spec.component_name,
    }
    for key, value in values.items():
        template = template.replace(f"@{key}@", escape(value, {'"': "&quot;"}))
    if "@" in template.split("-->", 1)[1]:
        raise ReleaseError("distribution.xml still holds a placeholder")
    return template


def checked_archive(
    release_dir: Path, version: str, target: str, config: Config | None = None
) -> Path:
    """The target's archive in release_dir, after checking it against SHA256SUMS."""
    config = config or gt_targets.load()
    name = config.archive_name(version, target)
    archive = release_dir / name
    sums_path = release_dir / config.checksums_name
    if not archive.is_file():
        raise ReleaseError(f"{release_dir} has no {name}")
    if not sums_path.is_file():
        raise ReleaseError(f"{release_dir} has no {config.checksums_name}")
    sums = gt_targets.parse_sha256sums(sums_path.read_text(encoding="utf-8"))
    expected = gt_targets.require_hashes(sums, [name])[name]
    if gt_targets.sha256_file(archive) != expected:
        raise ReleaseError(f"checksum mismatch for {name}")
    return archive


def build_payload(spec: PkgSpec, archive: Path, root: Path) -> Path:
    """Lay out <root>/<prefix>/versions/<v>/, <prefix>/bin/<exe> and the paths.d entry.

    `root` must not exist: it is made here (mkdir fails on anything already there, a link
    included), so every write below lands in directories this function made.
    """
    root.mkdir()
    prefix = gt_targets.ensure_dir(root, *spec.prefix.strip("/").split("/"))
    versions = gt_targets.ensure_dir(prefix, "versions")
    with tarfile.open(archive, "r:gz") as tar:
        names = {member.name.split("/", 1)[0] for member in tar.getmembers()}
        if names != {spec.archive_root}:
            raise ReleaseError(f"{archive.name} must hold only {spec.archive_root}/")
        tar.extractall(versions, filter="data")
    installed = versions / spec.version
    (versions / spec.archive_root).rename(installed)
    exe = installed / spec.executable
    if not exe.is_file() or exe.is_symlink():
        raise ReleaseError(f"{archive.name} has no {spec.archive_root}/{spec.executable}")
    exe.chmod(0o755)  # a regular file just extracted into our own directory
    bin_dir = gt_targets.ensure_dir(prefix, "bin")
    (bin_dir / spec.executable).symlink_to(f"../versions/{spec.version}/{spec.executable}")
    *parents, leaf = spec.paths_d.strip("/").split("/")
    gt_targets.write_file(gt_targets.ensure_dir(root, *parents) / leaf, f"{spec.prefix}/bin\n")
    return exe


def write_scripts(work: Path) -> Path:
    """The installer scripts directory for pkgbuild --scripts: the preinstall link check."""
    scripts = gt_targets.ensure_dir(work, "scripts")
    source = (HERE / "scripts" / "preinstall").read_bytes()
    gt_targets.write_file(scripts / "preinstall", source, 0o755)
    return scripts


def _fresh_dir(path: Path) -> Path:
    """`path` as a new or empty real directory; never a link."""
    gt_targets.ensure_dir(path)
    if any(path.iterdir()):
        raise ReleaseError(f"{path} must be empty")
    return path


def missing_signing_env(env: Mapping[str, str]) -> list[str]:
    return [name for name in SIGNING_ENV if not env.get(name)]


def plan_commands(spec: PkgSpec, work: Path, out: Path, env: Mapping[str, str]) -> list[list[str]]:
    """The Apple tool calls, in order. Signing and notarising only when configured."""
    component = work / spec.component_name
    product = out / spec.product_name
    commands = [
        [
            "pkgbuild", "--root", str(work / "root"), "--scripts", str(work / "scripts"),
            "--identifier", spec.identifier, "--version", spec.version,
            "--install-location", "/", "--ownership", "recommended", str(component),
        ],
    ]  # fmt: skip
    productbuild = [
        "productbuild", "--distribution", str(work / "distribution.xml"),
        "--package-path", str(work),
    ]  # fmt: skip
    identity = env.get("GT_MACOS_INSTALLER_IDENTITY")
    if identity:
        productbuild += ["--sign", identity, "--timestamp"]
    commands.append([*productbuild, str(product)])
    if identity and not missing_signing_env(env):
        commands += [
            [
                "xcrun", "notarytool", "submit", str(product),
                "--key", env["GT_NOTARY_KEY_PATH"], "--key-id", env["GT_NOTARY_KEY_ID"],
                "--issuer", env["GT_NOTARY_ISSUER"], "--wait",
            ],
            ["xcrun", "stapler", "staple", str(product)],
            ["xcrun", "stapler", "validate", str(product)],
            ["pkgutil", "--check-signature", str(product)],
            ["spctl", "--assess", "--type", "install", "--verbose", str(product)],
        ]  # fmt: skip
    return commands


def _describe(command: list[str], env: Mapping[str, str]) -> str:
    secret_values = {env[name] for name in SIGNING_ENV[1:] if env.get(name)}
    return " ".join("<redacted>" if part in secret_values else part for part in command)


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    env = os.environ if env is None else env
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--version", required=True)
    parser.add_argument("--target", required=True, choices=["darwin-arm64", "darwin-x64"])
    parser.add_argument(
        "--release-dir", type=Path, required=True, help="holds the archive and SHA256SUMS"
    )
    parser.add_argument("--out", type=Path, help="where the .pkg goes")
    parser.add_argument(
        "--render-only", type=Path, metavar="DIR", help="write payload and distribution.xml only"
    )
    args = parser.parse_args(argv)
    try:
        spec = spec_for(args.version, args.target)
        if args.render_only is None:
            if sys.platform != "darwin":
                raise ReleaseError(
                    "building a .pkg needs macOS (pkgbuild, productbuild); "
                    "use --render-only elsewhere"
                )
            if args.out is None:
                raise ReleaseError("--out is required to build")
            if env.get("GT_PKG_REQUIRE_SIGNING") == "1" and missing_signing_env(env):
                raise ReleaseError(
                    "GT_PKG_REQUIRE_SIGNING=1 but these are not set: "
                    + ", ".join(missing_signing_env(env))
                )
        archive = checked_archive(args.release_dir, args.version, args.target)
        if args.render_only is not None:
            work = _fresh_dir(args.render_only)
            build_payload(spec, archive, work / "root")
            write_scripts(work)
            gt_targets.write_file(work / "distribution.xml", render_distribution(spec))
            print(work)
            return 0
        with tempfile.TemporaryDirectory(prefix="guardtrellis-pkg.") as tmp:
            work = Path(tmp)
            exe = build_payload(spec, archive, work / "root")
            if env.get("GT_PKG_REQUIRE_SIGNING") == "1":
                subprocess.run(
                    ["codesign", "--verify", "--strict", "--verbose=2", str(exe)], check=True
                )
            write_scripts(work)
            gt_targets.write_file(work / "distribution.xml", render_distribution(spec))
            gt_targets.ensure_dir(args.out)
            product = args.out / spec.product_name
            if product.is_symlink() or (product.exists() and not product.is_file()):
                raise ReleaseError(f"{product} is not a regular file; refusing to write it")
            for command in plan_commands(spec, work, args.out, env):
                print("+ " + _describe(command, env), file=sys.stderr)
                subprocess.run(command, check=True, env=dict(env))
            if not env.get("GT_MACOS_INSTALLER_IDENTITY"):
                print("warning: unsigned package, for tests only", file=sys.stderr)
            print(product)
    except subprocess.CalledProcessError as error:
        # Name the tool only: the command line may hold notarisation settings.
        tool = " ".join(str(part) for part in list(error.cmd)[:2])
        print(f"error: {tool} failed (exit {error.returncode})", file=sys.stderr)
        return 1
    except (ReleaseError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
