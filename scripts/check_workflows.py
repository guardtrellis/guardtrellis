#!/usr/bin/env python3
"""Lint every GitHub Actions workflow with a pinned actionlint (and a pinned shellcheck).

Both tools are downloaded from their GitHub releases and checked against the SHA-256
digests pinned below before anything is extracted; a mismatch stops the check. The digests
come from actionlint's published checksums file, and both sets match the ones pinned by the
actionlint-py and shellcheck-py packages on PyPI. shellcheck is pinned too, rather than
taken from the runner image, so `run:` scripts are judged the same in CI and locally.

The archives are cached in $GT_TOOLS_DIR (default ~/.cache/guardtrellis-tools) and
re-verified on every run.

It also fails a `uses:` that names an action by tag or branch instead of a 40-hex commit
SHA (local ./ actions excepted).

Usage:  python scripts/check_workflows.py [--root DIR] [--tools-dir DIR] [FILE ...]
With no FILE, lints every .github/workflows/*.yml and *.yaml under the root, and checks the
layout: no workflow file below the top level (GitHub runs only the root's, so one there is
inert), and .github/workflows/release.yml present with the environments testpypi and pypi
(PyPI's trusted publisher names that file and those environments).
Exit codes: 0 clean, 1 actionlint found problems, 2 the check could not run.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

ACTIONLINT_VERSION = "1.7.12"
SHELLCHECK_VERSION = "0.11.0"
DOWNLOAD_TIMEOUT_SECONDS = 60


@dataclass(frozen=True)
class Asset:
    url: str
    sha256: str
    member: str  # path of the binary inside the archive


def _actionlint(arch: str, sha256: str) -> Asset:
    name = f"actionlint_{ACTIONLINT_VERSION}_{arch}.tar.gz"
    url = f"https://github.com/rhysd/actionlint/releases/download/v{ACTIONLINT_VERSION}/{name}"
    return Asset(url, sha256, "actionlint")


def _shellcheck(arch: str, sha256: str) -> Asset:
    name = f"shellcheck-v{SHELLCHECK_VERSION}.{arch}.tar.xz"
    url = f"https://github.com/koalaman/shellcheck/releases/download/v{SHELLCHECK_VERSION}/{name}"
    return Asset(url, sha256, f"shellcheck-v{SHELLCHECK_VERSION}/shellcheck")


# (platform.system(), platform.machine()) -> asset
ACTIONLINT = {
    ("Linux", "x86_64"): _actionlint(
        "linux_amd64", "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8"
    ),
    ("Linux", "aarch64"): _actionlint(
        "linux_arm64", "325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6"
    ),
    ("Darwin", "x86_64"): _actionlint(
        "darwin_amd64", "5b44c3bc2255115c9b69e30efc0fecdf498fdb63c5d58e17084fd5f16324c644"
    ),
    ("Darwin", "arm64"): _actionlint(
        "darwin_arm64", "aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f"
    ),
}
SHELLCHECK = {
    ("Linux", "x86_64"): _shellcheck(
        "linux.x86_64", "8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198"
    ),
    ("Linux", "aarch64"): _shellcheck(
        "linux.aarch64", "12b331c1d2db6b9eb13cfca64306b1b157a86eb69db83023e261eaa7e7c14588"
    ),
    ("Darwin", "x86_64"): _shellcheck(
        "darwin.x86_64", "3c89db4edcab7cf1c27bff178882e0f6f27f7afdf54e859fa041fca10febe4c6"
    ),
    ("Darwin", "arm64"): _shellcheck(
        "darwin.aarch64", "56affdd8de5527894dca6dc3d7e0a99a873b0f004d7aabc30ae407d3f48b0a79"
    ),
}


class ToolError(Exception):
    """The check cannot run; it fails closed (exit 2)."""


def tools_dir() -> Path:
    configured = os.environ.get("GT_TOOLS_DIR")
    return Path(configured) if configured else Path.home() / ".cache" / "guardtrellis-tools"


def _pinned(table: dict[tuple[str, str], Asset], tool: str) -> Asset:
    key = (platform.system(), platform.machine())
    if key not in table:
        raise ToolError(f"no pinned {tool} for {key[0]} {key[1]}; run this on Linux or macOS")
    return table[key]


def _download(asset: Asset, archive: Path) -> None:
    request = urllib.request.Request(asset.url, headers={"User-Agent": "guardtrellis-ci"})
    try:
        with urllib.request.urlopen(request, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
            data = response.read()
    except OSError as error:
        raise ToolError(f"cannot download {asset.url}: {error}") from error
    with tempfile.NamedTemporaryFile(dir=archive.parent, delete=False) as handle:
        handle.write(data)
    Path(handle.name).replace(archive)


def fetch(asset: Asset, directory: Path) -> Path:
    """The verified binary for `asset`, downloaded into `directory` if not cached."""
    directory.mkdir(parents=True, exist_ok=True)
    archive = directory / asset.url.rsplit("/", 1)[1]
    if not archive.is_file():
        _download(asset, archive)
    data = archive.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != asset.sha256:
        archive.unlink()
        raise ToolError(f"{archive.name} has SHA-256 {digest}, pinned {asset.sha256}; removed it")
    binary = directory / f"{archive.name}.bin" / Path(asset.member).name
    binary.parent.mkdir(exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as bundle:
        try:
            member = bundle.getmember(asset.member)
        except KeyError as error:
            raise ToolError(f"{archive.name} has no {asset.member}") from error
        source = bundle.extractfile(member) if member.isfile() else None
        if source is None:
            raise ToolError(f"{asset.member} in {archive.name} is not a regular file")
        # Written beside it, then swapped in, so a run that is executing the old copy is
        # never handed a half-written file (ETXTBSY).
        with source, tempfile.NamedTemporaryFile(dir=binary.parent, delete=False) as target:
            shutil.copyfileobj(source, target)
    Path(target.name).chmod(0o755)
    os.replace(target.name, binary)
    return binary


def workflow_files(root: Path) -> list[Path]:
    directory = root / ".github" / "workflows"
    files = sorted(p for p in directory.glob("*") if p.suffix in {".yml", ".yaml"} and p.is_file())
    if not files:
        raise ToolError(f"no workflow files in {directory}")
    return files


# Not run here: users commit the Copilot cloud agent's template to their own repositories.
NESTED_ALLOWED = {"arms/copilot/templates/.github/workflows/copilot-setup-steps.yml"}
RELEASE = ".github/workflows/release.yml"
RELEASE_ENVIRONMENTS = ("testpypi", "pypi")
_ENVIRONMENT = re.compile(r"^\s+environment:[ \t]*(?:\n[ \t]+name:[ \t]*)?([\w.-]+)", re.M)


def layout_problems(root: Path) -> list[str]:
    """Workflow files below the top level, and a missing or renamed PyPI release workflow."""
    problems = []
    for directory, subdirs, names in os.walk(root):
        subdirs[:] = [d for d in subdirs if d == ".github" or d[0] != "." and d != "node_modules"]
        here = Path(directory)
        if here.name != "workflows" or here.parent.name != ".github" or here.parent.parent == root:
            continue
        for name in sorted(names + subdirs):
            where = (here / name).relative_to(root).as_posix()
            if where not in NESTED_ALLOWED:
                problems.append(f"{where}: below the top level, where GitHub never runs it")
    release = root / RELEASE
    if not release.is_file():
        return [*problems, f"{RELEASE}: missing; PyPI publishes the SDK only from this file"]
    found = set(_ENVIRONMENT.findall(release.read_text(encoding="utf-8")))
    for environment in RELEASE_ENVIRONMENTS:
        if environment not in found:
            problems.append(f"{RELEASE}: no job uses the environment {environment} PyPI trusts")
    return problems


_USES = re.compile(r"^\s*(?:-\s+)?uses:\s*([^\s#]+)")
_PINNED = re.compile(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}")


def unpinned_actions(files: list[Path], root: Path) -> list[str]:
    """`uses:` lines that name an action by tag or branch instead of a commit SHA. A tag
    can be moved under the workflow; Dependabot keeps the SHA pins current."""
    problems = []
    for path in files:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            found = _USES.match(line)
            if not found:
                continue
            ref = found.group(1).strip("\"'")
            if ref.startswith("./") or _PINNED.fullmatch(ref):
                continue
            where = path.relative_to(root) if path.is_relative_to(root) else path
            problems.append(f"{where}:{number}: uses: not pinned to a 40-hex commit SHA")
    return problems


def lint(
    files: list[Path], cwd: Path, directory: Path | None = None
) -> subprocess.CompletedProcess[str]:
    directory = directory or tools_dir()
    actionlint = fetch(_pinned(ACTIONLINT, "actionlint"), directory)
    shellcheck = fetch(_pinned(SHELLCHECK, "shellcheck"), directory)
    command = [
        str(actionlint),
        "-no-color",
        f"-shellcheck={shellcheck}",
        "-pyflakes=",
        *map(str, files),
    ]
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Lint workflows with pinned actionlint and shellcheck."
    )
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument(
        "--tools-dir", type=Path, help="default: $GT_TOOLS_DIR or ~/.cache/guardtrellis-tools"
    )
    parser.add_argument("files", nargs="*", type=Path)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        files = [f.resolve() for f in args.files] or workflow_files(root)
        result = lint(files, root, args.tools_dir)
    except (ToolError, OSError, tarfile.TarError) as error:
        print(f"check_workflows: cannot run: {error}", file=sys.stderr)
        return 2
    output = (result.stdout + result.stderr).strip()
    if output:
        print(output)
    problems = unpinned_actions(files, root) + ([] if args.files else layout_problems(root))
    for problem in problems:
        print(problem)
    if result.returncode == 0 and problems:
        return 1
    if result.returncode == 0:
        print(
            f"actionlint {ACTIONLINT_VERSION} (shellcheck {SHELLCHECK_VERSION}): "
            f"{len(files)} workflow(s) clean"
        )
        return 0
    if result.returncode == 1:
        return 1
    print(f"check_workflows: actionlint exited {result.returncode}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
