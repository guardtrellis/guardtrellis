#!/usr/bin/env python3
"""Render release copies of the install scripts and package-manager manifests (WS1.5).

Every output pins the SHA-256 of each archive it points at, taken from the release's
SHA256SUMS, and every name comes from packaging/targets.toml. Standard library only.

Usage (the release workflow runs these after SHA256SUMS is written and before it is signed;
the install scripts are published next to the archives, not listed in SHA256SUMS, because
they pin SHA256SUMS' own hash):

    python packaging/render.py all --version 0.3.0 --sha256sums dist/SHA256SUMS \\
        --trusted-root dist/trusted_root.jsonl --out dist/render
    python packaging/render.py install|homebrew|scoop|winget ...   (one kind only)
    python packaging/render.py repository --version 0.3.0 --sha256sums dist/SHA256SUMS \\
        --out dist/repository

    python packaging/render.py arms ...           (the arms' release copies; renders the
                                                   install scripts too, for install.sh's hash)

Outputs under --out:
    install/install.sh, install/install.ps1      pinned to the version and SHA256SUMS
    arms/copilot-setup-steps.yml                  the Copilot cloud agent's setup steps
                                                   (arms/copilot), pinned to the version,
                                                   the rendered install.sh and SHA256SUMS
    arms/claude-code-managed-settings.plugin.json the managed-plugin snippet
                                                   (arms/claude-code), at the tag v<version>
    homebrew/guardtrellis.rb                      Homebrew release artifact
    scoop/guardtrellis.json                       bucket manifest
    winget/manifests/g/GuardTrellis/GuardTrellis/<version>/*.yaml   winget-pkgs manifests

The separate repository mode stages the same Homebrew and Scoop files under Formula/
and bucket/ for review in the product repository. It does not publish or use Git.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gt_targets  # noqa: E402
from gt_targets import Config, ReleaseError  # noqa: E402

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
_PLACEHOLDER_RE = re.compile(r"@[A-Z][A-Z0-9_-]*@")
_RENDERED_LINE = {
    "install.sh": {
        "version": re.compile(r"^GT_VERSION='' # @rendered version$", re.M),
        "sha256sums": re.compile(r"^GT_SHA256SUMS_SHA256='' # @rendered sha256sums$", re.M),
        "trusted-root": re.compile(r"^GT_TRUSTED_ROOT_SHA256='' # @rendered trusted-root$", re.M),
    },
    "install.ps1": {
        "version": re.compile(r"^\$GtVersion = '' # @rendered version$", re.M),
        "sha256sums": re.compile(r"^\$GtSha256SumsSha256 = '' # @rendered sha256sums$", re.M),
        "trusted-root": re.compile(r"^\$GtTrustedRootSha256 = '' # @rendered trusted-root$", re.M),
    },
}


class Release:
    """One release: its version, its SHA256SUMS, and the names in targets.toml."""

    def __init__(
        self,
        version: str,
        sha256sums: Path,
        config: Config | None = None,
        base_url: str | None = None,
    ) -> None:
        self.config = config or gt_targets.load()
        self.version = gt_targets.check_version(version)
        self.sums_path = sha256sums
        self.sums_sha256 = gt_targets.sha256_file(sha256sums)
        self.sums = gt_targets.parse_sha256sums(sha256sums.read_text(encoding="utf-8"))
        names = self.config.all_archive_names(self.version)
        self.hashes = gt_targets.require_hashes(self.sums, names.values())
        base = base_url or self.config.download_base(self.version)
        if not base.startswith("https://"):
            raise ReleaseError(f"release downloads must be https: {base}")
        self.base_url = base.rstrip("/")

    def url(self, target: str) -> str:
        return f"{self.base_url}/{self.config.archive_name(self.version, target)}"

    def sha256(self, target: str) -> str:
        return self.hashes[self.config.archive_name(self.version, target)]

    def root(self, target: str) -> str:
        return self.config.archive_root(self.version, target)

    def common(self) -> dict[str, str]:
        project = self.config.section("project")
        return {
            "VERSION": self.version,
            "DESCRIPTION": str(project["description"]),
            "HOMEPAGE": str(project["homepage"]),
            "LICENSE": str(project["license"]),
            "PUBLISHER": str(project["publisher"]),
            "PUBLISHER_URL": str(project["homepage"]).rsplit("/", 1)[0],
            "LICENSE_URL": f"{project['homepage']}/blob/main/LICENSE",
        }


def _fill(template: str, values: dict[str, str], quote: Callable[[str], str] | None = None) -> str:
    def replace(match: re.Match[str]) -> str:
        key = match.group(0)[1:-1]
        if key not in values:
            raise ReleaseError(f"template placeholder @{key}@ has no value")
        return values[key] if quote is None else quote(values[key])

    out = _PLACEHOLDER_RE.sub(replace, template)
    left = _PLACEHOLDER_RE.search(out)
    if left:
        raise ReleaseError(f"rendered output still holds {left.group(0)}")
    return out


def _ruby_safe(value: str) -> str:
    if any(ch in value for ch in '"\\#\n'):
        raise ReleaseError(f"value not safe inside a Ruby string: {value!r}")
    return value


def _yaml_scalar(value: str) -> str:
    if "\n" in value:
        raise ReleaseError("multi-line YAML values are not rendered")
    return "'" + value.replace("'", "''") + "'"


def _write(base: Path, path: Path, text: str, mode: int = 0o644) -> Path:
    """Write `path` (under `base`) refusing links at base or below (no writes through links)."""
    directory = gt_targets.ensure_dir(base, *path.parent.relative_to(base).parts)
    return gt_targets.write_file(directory / path.name, text, mode)


# --- install scripts -------------------------------------------------------------------------


def pin_install_script(
    text: str, kind: str, version: str, sums_sha256: str, trusted_root_sha256: str
) -> str:
    """Pin the version, SHA256SUMS' hash and the offline trusted root's hash."""
    patterns = _RENDERED_LINE[kind]
    pins = (
        ("version", version),
        ("sha256sums", sums_sha256),
        ("trusted-root", trusted_root_sha256),
    )
    for key, value in pins:
        matches = patterns[key].findall(text)
        if len(matches) != 1:
            raise ReleaseError(f"{kind}: expected one unrendered {key} line, found {len(matches)}")
        line = matches[0]
        text = text.replace(line, line.replace("''", f"'{value}'", 1), 1)
    return text


def render_install_scripts(
    version: str, sha256sums: Path, out: Path, trusted_root: Path
) -> list[Path]:
    """Release copies of both install scripts. `trusted_root` is the Sigstore trusted root
    (`gh attestation trusted-root`) published with the release for offline installs; the
    scripts pin its hash, so a different file next to the artifacts is refused."""
    release = Release(version, sha256sums)
    root_sha256 = gt_targets.sha256_file(trusted_root)
    written = []
    for kind in ("install.sh", "install.ps1"):
        source = (REPO / "install" / kind).read_text(encoding="utf-8")
        text = pin_install_script(source, kind, release.version, release.sums_sha256, root_sha256)
        written.append(_write(out, out / kind, text, 0o755 if kind == "install.sh" else 0o644))
    return written


# --- arms (WS2) -------------------------------------------------------------------------------

SETUP_STEPS = REPO / "arms" / "copilot" / "templates" / ".github" / "workflows"
SETUP_STEPS = SETUP_STEPS / "copilot-setup-steps.yml"
MANAGED_PLUGIN = REPO / "arms" / "claude-code" / "managed" / "managed-settings.plugin.json"
_SETUP_PINS = {
    "version": re.compile(r'^      GT_VERSION: "" # @rendered version$', re.M),
    "install-sh": re.compile(r'^      GT_INSTALL_SH_SHA256: "" # @rendered install-sh$', re.M),
    "sha256sums": re.compile(r'^      GT_SHA256SUMS_SHA256: "" # @rendered sha256sums$', re.M),
}
_UNRENDERED_PIN = re.compile(r'^.*:\s*""\s*# @rendered .*$', re.M)


def unrendered_pins(text: str) -> list[str]:
    """The pin lines of a workflow template still empty: a release copy has none."""
    return _UNRENDERED_PIN.findall(text)


def pin_setup_steps(text: str, version: str, install_sh_sha256: str, sums_sha256: str) -> str:
    """Pin the Copilot setup steps to one release: its version, its rendered install.sh and
    its SHA256SUMS. Refused unless each pin is there exactly once, unrendered, and none is
    left empty after."""
    pins = (("version", version), ("install-sh", install_sh_sha256), ("sha256sums", sums_sha256))
    for key, value in pins:
        matches = _SETUP_PINS[key].findall(text)
        if len(matches) != 1:
            raise ReleaseError(
                f"copilot-setup-steps.yml: expected one unrendered {key} pin, found {len(matches)}"
            )
        text = text.replace(matches[0], matches[0].replace('""', f'"{value}"', 1), 1)
    left = unrendered_pins(text)
    if left:
        raise ReleaseError(f"copilot-setup-steps.yml: a pin is still empty: {left[0].strip()}")
    return text


def render_arms(release: Release, install_sh: Path, out: Path) -> list[Path]:
    """The arms' release copies: the Copilot setup steps, pinned, and the Claude Code
    managed-plugin snippet at the release's tag."""
    steps = pin_setup_steps(
        SETUP_STEPS.read_text(encoding="utf-8"),
        release.version,
        gt_targets.sha256_file(install_sh),
        release.sums_sha256,
    )
    managed = _fill(MANAGED_PLUGIN.read_text(encoding="utf-8"), {"VERSION": release.version})
    json.loads(managed)
    return [
        _write(out, out / "arms" / "copilot-setup-steps.yml", steps),
        _write(out, out / "arms" / "claude-code-managed-settings.plugin.json", managed),
    ]


# --- Homebrew --------------------------------------------------------------------------------


def homebrew_blocks(release: Release) -> str:
    groups: dict[str, list[tuple[str, str]]] = {}
    for name, target in release.config.targets.items():
        if target.is_windows:
            continue
        os_block, cpu_block = target.raw["homebrew"]
        groups.setdefault(os_block, []).append((cpu_block, name))
    lines: list[str] = []
    for os_block in sorted(groups):
        lines.append(f"  {os_block} do")
        for cpu_block, name in sorted(groups[os_block]):
            lines += [
                f"    {cpu_block} do",
                f'      url "{_ruby_safe(release.url(name))}"',
                f'      sha256 "{release.sha256(name)}"',
                "    end",
            ]
        lines.append("  end")
        lines.append("")
    return "\n".join(lines).rstrip("\n")


def render_homebrew(release: Release, out: Path, *, repository: bool = False) -> Path:
    template = (HERE / "homebrew" / "guardtrellis.rb.in").read_text(encoding="utf-8")
    values = {k: _ruby_safe(v) for k, v in release.common().items()}
    values["CLASS"] = str(release.config.section("homebrew")["class"])
    values["PLATFORM_BLOCKS"] = homebrew_blocks(release)
    formula = str(release.config.section("homebrew")["formula"])
    directory = "Formula" if repository else "homebrew"
    return _write(out, out / directory / f"{formula}.rb", _fill(template, values))


# --- Scoop ------------------------------------------------------------------------------------


def render_scoop(release: Release) -> dict[str, object]:
    template = (HERE / "scoop" / "guardtrellis.json.in").read_text(encoding="utf-8")
    architectures = {
        target.raw["scoop_arch"]: {
            "url": release.url(name),
            "hash": release.sha256(name),
            "extract_dir": release.root(name),
        }
        for name, target in release.config.targets.items()
        if target.is_windows
    }
    values = {k: json.dumps(v)[1:-1] for k, v in release.common().items()}
    values["ARCHITECTURES"] = json.dumps(architectures, indent=4).replace("\n", "\n    ")
    manifest: dict[str, object] = json.loads(_fill(template, values))
    return manifest


def write_scoop(release: Release, out: Path, *, repository: bool = False) -> Path:
    name = str(release.config.section("scoop")["manifest"])
    directory = "bucket" if repository else "scoop"
    return _write(out, out / directory / name, json.dumps(render_scoop(release), indent=4) + "\n")


# --- winget -----------------------------------------------------------------------------------


def winget_dir(release: Release, out: Path) -> Path:
    identifier = str(release.config.section("winget")["package_identifier"])
    publisher, package = identifier.split(".", 1)
    return (
        out / "winget" / "manifests" / publisher[0].lower() / publisher / package / release.version
    )


def render_winget(release: Release, out: Path) -> list[Path]:
    winget = release.config.section("winget")
    identifier = str(winget["package_identifier"])
    values = release.common()
    values["PACKAGE_IDENTIFIER"] = identifier
    values["MANIFEST_VERSION"] = str(winget["manifest_version"])
    installers: list[str] = []
    for name, target in release.config.targets.items():
        if not target.is_windows:
            continue
        relative = f"{release.root(name)}\\{target.executable}"
        installers += [
            f"- Architecture: {_yaml_scalar(target.raw['winget_arch'])}",
            f"  InstallerUrl: {_yaml_scalar(release.url(name))}",
            f"  InstallerSha256: {_yaml_scalar(release.sha256(name).upper())}",
            "  NestedInstallerFiles:",
            f"  - RelativeFilePath: {_yaml_scalar(relative)}",
            "    PortableCommandAlias: guardtrellis",
        ]
    directory = winget_dir(release, out)
    written = []
    for template_name, suffix in (
        ("version.yaml.in", ""),
        ("installer.yaml.in", ".installer"),
        ("locale.en-US.yaml.in", ".locale.en-US"),
    ):
        template = (HERE / "winget" / template_name).read_text(encoding="utf-8")
        rendered_lines = []
        for line in template.splitlines():
            if line.lstrip().startswith("#"):
                rendered_lines.append(_fill(line, values))
            elif line.strip() == "@INSTALLERS@":
                rendered_lines.extend(installers)
            else:
                rendered_lines.append(_fill(line, values, _yaml_scalar))
        path = directory / f"{identifier}{suffix}.yaml"
        written.append(_write(out, path, "\n".join(rendered_lines) + "\n"))
    return written


# --- command line -----------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "kind", choices=["all", "install", "arms", "homebrew", "scoop", "winget", "repository"]
    )
    parser.add_argument("--version", required=True)
    parser.add_argument("--sha256sums", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--trusted-root",
        type=Path,
        help="Sigstore trusted root published for offline installs (needed for install, all)",
    )
    parser.add_argument(
        "--base-url", help="https:// mirror of the release assets (default: the GitHub release)"
    )
    args = parser.parse_args(argv)
    try:
        release = Release(args.version, args.sha256sums, base_url=args.base_url)
        repository = args.kind == "repository"
        if repository and "0" * 64 in release.hashes.values():
            raise ReleaseError("cannot stage repository manifests with a placeholder archive hash")
        gt_targets.ensure_dir(args.out)
        written: list[Path] = []
        if args.kind in ("all", "install", "arms"):
            if args.trusted_root is None:
                raise ReleaseError("--trusted-root is needed to render the install scripts")
            written += render_install_scripts(
                args.version, args.sha256sums, args.out / "install", args.trusted_root
            )
        if args.kind in ("all", "arms"):
            written += render_arms(release, args.out / "install" / "install.sh", args.out)
        if repository or args.kind in ("all", "homebrew"):
            written.append(render_homebrew(release, args.out, repository=repository))
        if repository or args.kind in ("all", "scoop"):
            written.append(write_scoop(release, args.out, repository=repository))
        if args.kind in ("all", "winget"):
            written += render_winget(release, args.out)
    except (ReleaseError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    for path in written:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
