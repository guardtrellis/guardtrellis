#!/usr/bin/env python3
"""Store dry runs: build every artifact a release publishes from the one VERSION, and check
each with the store's own tooling where that runs offline (WS2.7). It never publishes and
needs no token: the tools it starts get only an allowlisted environment, with no
credential in it, and none of them is asked to upload anything.

    python scripts/release/dry_run.py --out DIR [options]

    --binary-python PY     interpreter of the binary build environment (in sdk/:
                           `uv sync --frozen --no-default-groups --group binary`); default:
                           this interpreter, if it has PyInstaller
    --prebuilt DIR         binaries.yml's release archives, build manifests and SBOMs, the
                           macOS packages, their SHA256SUMS and the release's
                           trusted_root.jsonl; every target's VSIX is built here from its
                           archive
    --trusted-root FILE    the release's Sigstore trusted root (default: the one in
                           --prebuilt, else a stand-in)
    --skip STAGE           pypi, binary, vsix, arms or render; repeatable (not with --release)
    --require VALIDATOR    fail when this validator could not run; repeatable
    --release              what release-platform.yml will call: build no binary here (every target
                           comes from --prebuilt) and fail unless every artifact of every
                           target is here, every validator ran and passed, nothing is a
                           stand-in and no owner item is open

Run it with the SDK's environment (`uv run --frozen --project sdk python ...`, synced with
the `build` and `release` groups for hatchling and twine).

Binaries. A release's archives come only from binaries.yml (Linux in manylinux2014, so
they need glibc 2.17 at most), through --prebuilt: each is checked against its build
manifest, the prebuilt set's SHA256SUMS and, for Linux, the glibc floor, and the host's is
run through the conformance suite. Without --release, and when --prebuilt does not hold the
host's archive, the host's binary is built here instead: a "local build", for a dry run
only. It is labelled so in the manifest, together with everything made from it (its VSIX,
and SHA256SUMS and rendered copies listing it), and it is never what a release publishes.

DIR must be new or empty. Everything is written under it, and every tool runs with HOME,
the XDG directories, TMPDIR and npm's cache inside DIR/work, so a dry run leaves nothing
behind elsewhere (a run's own audit log included):

    release-manifest.json   every artifact a release publishes, with its path, origin,
                            version, SHA-256, stores, and each validator and its result; or
                            "not built" and why; and what each store gets ("publish")
    assets/                 exactly the GitHub release's files: SHA256SUMS lists all but
                            itself, the install scripts and trusted_root.jsonl, which are
                            pinned by hash instead
    render/                 packaging/render.py's release copies (install scripts, Homebrew,
                            Scoop, winget; with the agent arms, their pinned templates)
    arms/                   release copies of the arms' templates that carry no pin
    logs/                   every tool's output
    work/                   builds, staging, stand-ins, and the tools' home

A validator is "passed", "failed" or "not run" (its tool is missing here, or the input it
needs was not built); "not run" is never counted as passed. An artifact passes only when it
was built and all its validators passed; one made from a stand-in input (a target's
archive or the trusted root that is not here) is "stand-in" instead, and its stand-in
values read "STAND-IN:...", never a hash. The run is "failed" (exit 1) when a validator
fails, an artifact does not carry VERSION or the sources disagree on it
(scripts/check_version.py). It is "incomplete" when something could not be built or checked
here, or is a stand-in: exit 0, or 1 under --release or when a --require'd validator did
not run. Exit 2: bad arguments or an unusable --out.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import urlsplit, urlunsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "packaging"))

import gt_targets  # noqa: E402
import release_checks as checks  # noqa: E402

MANIFEST_NAME = "release-manifest.json"
MANIFEST_SCHEMA = 1

PASSED, FAILED, NOT_RUN, NOT_BUILT = "passed", "failed", "not run", "not built"
STAND_IN = "stand-in"
RESULTS = (PASSED, FAILED, NOT_RUN, NOT_BUILT, STAND_IN)
STAGES = ("pypi", "binary", "vsix", "arms", "render")
# Where an artifact comes from.
PREBUILT = "prebuilt"  # handed over by CI (binaries.yml, the macOS job) through --prebuilt
LOCAL_BUILD = "local build"  # the host's binary built by this dry run: never released
FROM_LOCAL_BUILD = "built here from a local build"  # never released either
BUILT_HERE = "built here"  # packaged by this run from the sources and the inputs above
# The newest glibc a release's Linux binaries may need: binaries.yml builds them in
# manylinux2014 (packaging/binary/build-manylinux.sh, --max-glibc).
GLIBC_FLOOR = (2, 17)
# Validator ids, for --require and for reading the manifest.
VALIDATORS = {
    "version": "the artifact carries VERSION",
    "pypi-metadata": "sdk/scripts/release_artifacts.py: distribution metadata and contents",
    "twine": "twine check --strict (PyPI's own README and metadata rules)",
    "conformance": "tests/conformance against the host's binary",
    "build-manifest": "the archive against its build manifest (guardtrellis.delivery)",
    "prebuilt-sums": "a prebuilt file against the SHA256SUMS it was handed over with",
    "glibc-floor": "no ELF file of a Linux archive needs a GLIBC_ version above 2.17",
    "sha256sums": "SHA256SUMS: sha256sum text format, sorted, every release file, hashes",
    "sbom": "CycloneDX 1.5 SBOM names its artifact by SHA-256 and version",
    "vsce-package": "pinned vsce package --target (vsce's manifest validation)",
    "vsce-ls": "what vsce would package from the staged extension (arms/vscode check-inventory)",
    "vsix-inventory": "what the VSIX holds (arms/vscode check-inventory --vsix)",
    "vsix-manifest": "extension.vsixmanifest: version, target, publisher, bundled binary",
    "open-vsx": "Open VSX's publish-time metadata rules (" + checks.OPENVSX_SOURCE + ")",
    "claude-plugin-validate": "claude plugin validate --strict (Claude Code's own validator)",
    "json-schema": "the host's schema, vendored under tests/arms/schemas",
    "bundle": "the listing bundle: marketplace entries and plugin paths resolve inside it",
    "rendered-pins": "every `# @rendered` pin is there, with this release's value; no "
    "placeholder left",
    "package-hashes": "a package manager manifest installs exactly this release's archives, "
    "each with its SHA256SUMS hash",
    "actionlint": "pinned actionlint and shellcheck (scripts/check_workflows.py)",
    "syntax": "the file parses, never run (sh -n, ruby -c, PowerShell's Parser.ParseFile, "
    "JSON, YAML)",
    "pkg": "the macOS package's Distribution names this version, identifier and CPU",
    "trusted-root": "every line a Sigstore trusted root (its mediaType), no stand-in text",
    "bundled-binary": "the release archive a VSIX bundles passed its own checks",
}
# Each store's own checks, which no offline tool can make.
STORE_ONLY = {
    "pypi": "The project name and trusted publisher (environments testpypi and pypi); upload "
    "refuses a file name or version that was ever used.",
    "github-release": "The tag v<version>; attestations and signatures are made by the release "
    "workflow and verified against it after upload.",
    "vscode-marketplace": "The publisher exists and the token may publish for it; the extension "
    "name is free; the Marketplace's content and malware scans; Marketplace signing.",
    "open-vsx": "The namespace exists and the token's owner is a member; namespace "
    "verification; Open VSX's own content scans.",
    "claude-code-marketplace": "Installs read the marketplace from the repository at the tag "
    "v<version>; the Claude plugin directory's safety scan and policy review.",
    "cursor-marketplace": "Cursor's review of the listing and the publisher.",
    "homebrew-tap": "Check the product repository formula with brew audit and brew test.",
    "scoop-bucket": "Register the product repository and test the bucket on Windows.",
    "winget-pkgs": "winget-pkgs' validation pipeline and moderator review.",
}
LATER = [
    "GitHub build-provenance attestations (*.intoto.jsonl) for every artifact, executable, "
    "build manifest and SHA256SUMS: release-platform.yml (Wave 4), with its OIDC identity",
    "Sigstore signature bundles (*.sigstore.json): release-platform.yml (Wave 4)",
    "macOS signing and notarization and Windows signing of the executables, then the build "
    "manifest written again (build.py --skip-build --no-smoke) before archiving",
    (
        "Review conformance and latency reports from binaries.yml for each target. "
        "Confirm latency on physical Macs before release. Intel CI records it without a gate."
    ),
]
PLACEHOLDER_PUBLISHER = re.compile(r"placeholder", re.I)
# Open owner items in SECURITY.md that a release must not ship with.
SECURITY_PLACEHOLDERS = ("to be set by the owner", "Draft for the owner to confirm")
STAND_IN_PREFIX = "STAND-IN:"
TRUSTED_ROOT = "trusted_root.jsonl"
INSTALL_PINS = ("version", "sha256sums", "trusted-root")
SETUP_STEPS_PINS = ("version", "install-sh", "sha256sums")
# The only variables a tool gets from the caller's environment: no credential can ride
# along (review N7). Proxy URLs lose any user name and password.
_PASSED_THROUGH = frozenset(
    {
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "SystemRoot",
        "COMSPEC",
        "WINDIR",
        "LANG",
        "LANGUAGE",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "TERM",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "NODE_OPTIONS",
        "GT_TOOLS_DIR",
        "GIT_CEILING_DIRECTORIES",
    }
)
_PROXIES = frozenset(
    {
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "npm_config_proxy",
        "npm_config_https_proxy",
        "npm_config_noproxy",
    }
)
_TAIL_CHARS = 600
# PowerShell statements its parser may act on while parsing (they load modules and
# assemblies); a script holding one is refused before pwsh sees it (review 2, N2).
_PS_LOADS = re.compile(r"^\s*using\s+(?:module|assembly)\b", re.I | re.M)


class DryRunError(Exception):
    """Bad arguments or an unusable output directory (exit 2)."""


# --- results ------------------------------------------------------------------------------------


@dataclass
class Check:
    validator: str
    result: str
    detail: str = ""

    def __post_init__(self) -> None:
        if self.validator not in VALIDATORS:
            raise ValueError(f"unknown validator {self.validator!r}")
        if self.result not in (PASSED, FAILED, NOT_RUN):
            raise ValueError(f"a check is passed, failed or not run, not {self.result!r}")


@dataclass
class Artifact:
    artifact: str
    kind: str
    stores: tuple[str, ...]
    path: str | None = None
    version: str | None = None
    sha256: str | None = None
    checks: list[Check] = field(default_factory=list)
    note: str = ""
    built: bool = False
    stand_in: bool = False
    origin: str = BUILT_HERE

    @property
    def result(self) -> str:
        """failed, then stand-in, then not run; passed only when built from real inputs and
        every validator ran and passed."""
        if not self.built:
            return NOT_BUILT
        results = {check.result for check in self.checks}
        if FAILED in results:
            return FAILED
        if self.stand_in:
            return STAND_IN
        if NOT_RUN in results or not self.checks:
            return NOT_RUN
        return PASSED

    def check(self, validator: str, result: str, detail: str = "") -> Check:
        if len(detail) > _TAIL_CHARS:
            detail = detail[:_TAIL_CHARS] + " ..."
        made = Check(validator, result, detail)
        self.checks.append(made)
        return made

    def problems(self, validator: str, problems: Sequence[str] | None, missing: str = "") -> None:
        """Record a validator from its list of problems; None means it could not run."""
        if problems is None:
            self.check(validator, NOT_RUN, missing)
        elif problems:
            self.check(validator, FAILED, "; ".join(problems))
        else:
            self.check(validator, PASSED)

    def as_json(self) -> dict[str, Any]:
        return {
            "artifact": self.artifact,
            "kind": self.kind,
            "stores": list(self.stores),
            "path": self.path,
            "version": self.version,
            "sha256": self.sha256,
            "result": self.result,
            "validators": [
                {"validator": c.validator, "result": c.result, "detail": c.detail}
                for c in self.checks
            ],
            "note": self.note,
            "stand_in": self.stand_in,
            "origin": self.origin if self.built else None,
        }


# --- tools --------------------------------------------------------------------------------------


@dataclass
class Done:
    returncode: int
    output: str

    @property
    def tail(self) -> str:
        return self.output.strip()[-_TAIL_CHARS:]


class Tools:
    """Starts every tool: never through a shell, with the isolated environment, logging its
    output under logs/. Tests replace `which` and `has_module` to take a tool away."""

    def __init__(self, env: dict[str, str], logs: Path) -> None:
        self.env = env
        self.logs = logs
        self.started: list[list[str]] = []

    def which(self, name: str) -> str | None:
        return shutil.which(name, path=self.env.get("PATH"))

    def has_module(self, python: str, module: str) -> bool:
        probe = (
            "import importlib.util, sys; "
            "sys.exit(0 if importlib.util.find_spec(sys.argv[1]) else 1)"
        )
        try:
            done = subprocess.run(
                [python, "-c", probe, module],
                env=self.env,
                capture_output=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return done.returncode == 0

    def run(
        self,
        log: str,
        argv: Sequence[Any],
        cwd: Path,
        *,
        timeout: float = 1800,
        env: dict[str, str] | None = None,
    ) -> Done:
        command = [str(part) for part in argv]
        self.started.append(command)
        try:
            done = subprocess.run(
                command,
                cwd=cwd,
                env=env or self.env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                check=False,
            )
            output = done.stdout.decode("utf-8", "replace")
            code = done.returncode
        except subprocess.TimeoutExpired as error:
            output = (error.stdout or b"").decode("utf-8", "replace") + "\n(timed out)"
            code = 124
        except OSError as error:
            output = f"could not start {Path(command[0]).name}: {error}"
            code = 127
        gt_targets.write_file(self.logs / f"{log}.log", f"$ {' '.join(command)}\n{output}")
        return Done(code, output)


def _without_userinfo(value: str) -> str:
    """A proxy URL without a user name or password (a list of hosts is left as it is)."""
    try:
        parts = urlsplit(value)
    except ValueError:
        return ""
    if not parts.scheme or "@" not in parts.netloc:
        return value
    return urlunsplit(parts._replace(netloc=parts.netloc.rsplit("@", 1)[1]))


def tool_env(work: Path, base: dict[str, str] | None = None) -> dict[str, str]:
    """The environment every tool runs in: an allowlist of the caller's variables (paths,
    locale, CA bundles, proxies without credentials), and its home, XDG directories,
    temporary directory, npm's cache and config, and git's config under ``work``."""
    source = base if base is not None else os.environ
    env = {name: source[name] for name in _PASSED_THROUGH if name in source}
    env.update({name: _without_userinfo(source[name]) for name in _PROXIES if name in source})
    home = gt_targets.ensure_dir(work, "home")
    config = gt_targets.ensure_dir(work, "config")
    empty: dict[str, Path] = {}
    for name in ("npmrc-user", "npmrc-global", "gitconfig"):  # each tool reads its own
        empty[name] = config / name
        if not empty[name].is_file():
            gt_targets.write_file(empty[name], "")
    places = {
        "HOME": home,
        "USERPROFILE": home,
        "XDG_CONFIG_HOME": gt_targets.ensure_dir(home, ".config"),
        "XDG_STATE_HOME": gt_targets.ensure_dir(home, ".local", "state"),
        "XDG_DATA_HOME": gt_targets.ensure_dir(home, ".local", "share"),
        "XDG_CACHE_HOME": gt_targets.ensure_dir(home, ".cache"),
        "APPDATA": gt_targets.ensure_dir(home, "AppData", "Roaming"),
        "LOCALAPPDATA": gt_targets.ensure_dir(home, "AppData", "Local"),
        "TMPDIR": gt_targets.ensure_dir(work, "tmp"),
        "npm_config_cache": gt_targets.ensure_dir(work, "npm-cache"),
        "npm_config_userconfig": empty["npmrc-user"],
        "npm_config_globalconfig": empty["npmrc-global"],
        "GIT_CONFIG_GLOBAL": empty["gitconfig"],
    }
    env.update({name: str(path) for name, path in places.items()})
    for name in ("TMP", "TEMP"):
        env[name] = env["TMPDIR"]
    env.update(
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONNOUSERSITE="1",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_TERMINAL_PROMPT="0",
        npm_config_update_notifier="false",
        npm_config_fund="false",
        npm_config_audit="false",
        DISABLE_AUTOUPDATER="1",
        DISABLE_TELEMETRY="1",
        DISABLE_ERROR_REPORTING="1",
        NO_COLOR="1",
    )
    return env


# --- the run ------------------------------------------------------------------------------------


@dataclass
class Options:
    out: Path
    root: Path = ROOT
    binary_python: str | None = None
    prebuilt: Path | None = None
    trusted_root: Path | None = None
    skip: frozenset[str] = frozenset()
    require: frozenset[str] = frozenset()
    release: bool = False
    epoch: str | None = None


class DryRun:
    def __init__(self, options: Options, tools: Tools | None = None) -> None:
        self.o = options
        self.root = options.root
        self.out = options.out
        self.version = gt_targets.check_version(
            (self.root / "VERSION").read_text(encoding="utf-8").strip()
        )
        self.versions = _load_module(self.root / "scripts" / "check_version.py", "gt_check_version")
        self.sdk_version: str = self.versions.sdk_version(self.root, self.version)
        self.config = gt_targets.load(self.root / "packaging" / "targets.toml")
        self.assets: Path = gt_targets.ensure_dir(self.out, "assets")
        self.work: Path = gt_targets.ensure_dir(self.out, "work")
        self.logs: Path = gt_targets.ensure_dir(self.out, "logs")
        self.tools = tools or Tools(tool_env(self.work), self.logs)
        self.artifacts: dict[str, Artifact] = {}
        self.blockers: list[str] = []
        self.version_agreement: dict[str, Any] = {}
        self.host = _host_target(self.config)
        self.epoch = options.epoch or os.environ.get("SOURCE_DATE_EPOCH") or self._commit_time()
        self.sums_used: Path | None = None
        self.vscode_ready: Path | None = None  # arm copy with node_modules, for its checks
        self.python_licenses: dict[str, Path] = {}
        self.binary_python_used: str | None = None  # the binary build environment, if any

    # bookkeeping -------------------------------------------------------------------------------

    def add(self, artifact: Artifact) -> Artifact:
        if artifact.artifact in self.artifacts:
            raise RuntimeError(f"{artifact.artifact} recorded twice")
        self.artifacts[artifact.artifact] = artifact
        return artifact

    def built(
        self, artifact: Artifact, path: Path, version: str | None, expected: str | None = None
    ) -> Artifact:
        """Mark ``artifact`` built at ``path``, with its hash and the version it carries
        (``expected``: VERSION unless given)."""
        expected = expected or self.version
        artifact.built = True
        artifact.path = path.relative_to(self.out).as_posix()
        artifact.sha256 = checks.sha256_file(path)
        artifact.version = version
        if version is None:
            artifact.check("version", FAILED, "the artifact's version could not be read")
        elif version != expected:
            artifact.check("version", FAILED, f"carries {version}, expected {expected}")
        else:
            artifact.check("version", PASSED)
        return artifact

    def not_built(self, artifact: Artifact, why: str) -> Artifact:
        artifact.built = False
        artifact.note = why
        return artifact

    def skipped(self, stage: str) -> bool:
        return stage in self.o.skip

    def _commit_time(self) -> str:
        value = _git(self.root, self.tools.env, "log", "-1", "--format=%ct")
        return value if value.isdigit() else "315532800"

    def env(self, **extra: str) -> dict[str, str]:
        return {**self.tools.env, "SOURCE_DATE_EPOCH": self.epoch, **extra}

    # names ---------------------------------------------------------------------------------

    def wheel(self) -> str:
        return f"guardtrellis-{self.sdk_version}-py3-none-any.whl"

    def sdist(self) -> str:
        return f"guardtrellis-{self.sdk_version}.tar.gz"

    def sbom(self, name: str) -> str:
        return str(self.config.sbom_name(name))

    def vscode_package(self) -> dict[str, Any] | None:
        path = self.root / "arms" / "vscode" / "package.json"
        if not path.is_file():
            return None
        data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        return data

    def vsix_name(self, target: gt_targets.Target, package: dict[str, Any]) -> str:
        return str(self.config.section("vsix")["name"]).format(
            extension=package["name"], vscode_target=target.vscode_target, version=self.version
        )

    def pkg_name(self, target: gt_targets.Target) -> str:
        return str(self.config.section("macos_pkg")["name"]).format(
            version=self.version, target=target.name
        )

    def arm(self, name: str) -> Path | None:
        path = self.root / "arms" / name
        return path if path.is_dir() else None

    # stages --------------------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        self.check_version_agreement()
        self.stage_pypi()
        self.stage_binary()
        self.stage_vsix()
        self.stage_arms()
        self.stage_checksums()
        self.stage_render()
        self.verify_checksums()
        self.check_blockers()
        return self.manifest()

    def check_version_agreement(self) -> None:
        try:
            versions = self.versions.artifact_versions(self.root)
        except (ValueError, OSError, KeyError) as error:
            self.version_agreement = {"result": FAILED, "detail": str(error), "sources": {}}
            return
        # A rehearsal accepts an SDK release candidate; a release needs VERSION everywhere.
        wrong = {
            where: v
            for where, v in versions.items()
            if v != self.version
            and (self.o.release or not self.versions.carries(where, v, self.version))
        }
        self.version_agreement = {
            "result": FAILED if wrong else PASSED,
            "detail": "; ".join(f"{w} says {v}" for w, v in wrong.items()),
            "sources": versions,
        }

    # PyPI ------------------------------------------------------------------------------------

    def stage_pypi(self) -> None:
        dists = [
            self.add(Artifact(self.wheel(), "pypi-wheel", ("pypi", "github-release"))),
            self.add(Artifact(self.sdist(), "pypi-sdist", ("pypi", "github-release"))),
        ]
        sboms = [
            self.add(Artifact(self.sbom(d.artifact), "sbom", ("github-release",))) for d in dists
        ]
        if self.skipped("pypi"):
            for item in (*dists, *sboms):
                self.not_built(item, "skipped (--skip pypi)")
            return
        python = sys.executable
        if not self.tools.has_module(python, "hatchling"):
            why = "hatchling is not installed (sync sdk/ with --group build)"
            for item in (*dists, *sboms):
                self.not_built(item, why)
            for dist in dists:
                dist.check("pypi-metadata", NOT_RUN, why)
            return
        build = (
            "import sys, hatchling.build as b; "
            "print(b.build_sdist(sys.argv[1])); print(b.build_wheel(sys.argv[1]))"
        )
        staging = gt_targets.ensure_dir(self.work, "pypi")
        done = self.tools.run(
            "pypi-build", [python, "-c", build, staging], self.root / "sdk", env=self.env()
        )
        release_artifacts = _load_module(
            self.root / "sdk" / "scripts" / "release_artifacts.py", "gt_release_artifacts"
        )
        twine = self.tools.has_module(python, "twine")
        for dist, sbom in zip(dists, sboms, strict=True):
            made = staging / dist.artifact
            if done.returncode != 0 or not made.is_file():
                dist.built = True  # the build ran and failed: a failure, not a gap
                dist.check("pypi-metadata", FAILED, f"the build failed: {done.tail}")
                self.not_built(sbom, f"{dist.artifact} was not built")
                continue
            path = gt_targets.write_file(self.assets / dist.artifact, made.read_bytes())
            self.built(dist, path, _dist_version(path), self.sdk_version)
            try:
                release_artifacts.project_version()
                release_artifacts.check_metadata(path, self.sdk_version)
            except (ValueError, KeyError, OSError) as error:
                dist.check("pypi-metadata", FAILED, str(error))
            else:
                dist.check("pypi-metadata", PASSED)
            if twine:
                checked = self.tools.run(
                    f"twine-{dist.kind}",
                    [python, "-m", "twine", "--no-color", "check", "--strict", path],
                    self.assets,
                )
                dist.check("twine", PASSED if checked.returncode == 0 else FAILED, checked.tail)
            else:
                why = "twine is not installed (sync sdk/ with --group release)"
                dist.check("twine", NOT_RUN, why)
            self.make_sbom(
                sbom,
                ["python", "--lock", self.root / "sdk" / "uv.lock"],
                path,
                dist.artifact,
                self.sdk_version,
            )

    def make_sbom(
        self,
        sbom: Artifact,
        args: list[Any],
        artifact: Path,
        label: str,
        version: str | None = None,
    ) -> Path | None:
        version = version or self.version
        out = self.assets / sbom.artifact
        done = self.tools.run(
            f"sbom-{label}",
            [
                sys.executable,
                self.root / "packaging" / "sbom" / "gt_sbom.py",
                *args,
                "--version",
                version,
                "--artifact",
                artifact,
                "--out",
                out,
            ],
            self.root,
            env=self.env(),
        )
        if done.returncode != 0 or not out.is_file():
            sbom.built = True
            sbom.check("sbom", FAILED, f"gt_sbom.py failed: {done.tail}")
            return None
        self.built(sbom, out, _sbom_version(out), version)
        sbom.problems("sbom", checks.sbom_problems(out, artifact=artifact, version=version))
        return out

    # binaries --------------------------------------------------------------------------------

    def stage_binary(self) -> None:
        self.prebuilt_sums = self._read_prebuilt_sums()
        for target in self.config.targets.values():
            archive_name = self.config.archive_name(self.version, target.name)
            archive = self.add(Artifact(archive_name, "binary-archive", ("github-release",)))
            manifest = self.add(
                Artifact(
                    self.config.manifest_asset(self.version, target.name),
                    "build-manifest",
                    ("github-release",),
                )
            )
            sbom = self.add(Artifact(self.sbom(archive_name), "sbom", ("github-release",)))
            pkg = None
            if target.os == "darwin":
                pkg = self.add(Artifact(self.pkg_name(target), "macos-pkg", ("github-release",)))
            if self._prebuilt(archive_name) is not None:
                self.take_prebuilt_binary(target, archive, manifest, sbom)
            elif self.o.release:
                why = (
                    "--release builds no binary: it must come from binaries.yml through "
                    "--prebuilt, which does not hold it"
                )
                for item in (archive, manifest, sbom):
                    self.not_built(item, why)
            elif target.name == self.host and not self.skipped("binary"):
                self.build_host_binary(target, archive, manifest, sbom)
            else:
                why = (
                    "skipped (--skip binary)"
                    if target.name == self.host
                    else f"built on {target.name}'s own runner (binaries.yml); not in --prebuilt"
                )
                for item in (archive, manifest, sbom):
                    self.not_built(item, why)
            if pkg is not None:
                self.take_prebuilt_pkg(target, pkg)

    def _read_prebuilt_sums(self) -> dict[str, str] | str | None:
        """The SHA256SUMS the prebuilt files came with: a dict, an error, or None."""
        path = self._prebuilt(self.config.checksums_name)
        if path is None:
            return None
        try:
            sums: dict[str, str] = gt_targets.parse_sha256sums(path.read_text(encoding="utf-8"))
        except (gt_targets.ReleaseError, UnicodeDecodeError) as error:
            return str(error)
        return sums

    def check_prebuilt_sums(self, artifact: Artifact, path: Path) -> None:
        sums = self.prebuilt_sums
        if sums is None:
            artifact.check("prebuilt-sums", NOT_RUN, "the prebuilt files came without a SHA256SUMS")
        elif isinstance(sums, str):
            artifact.check("prebuilt-sums", FAILED, f"the prebuilt SHA256SUMS: {sums}")
        elif artifact.artifact not in sums:
            artifact.check("prebuilt-sums", FAILED, "not listed in the prebuilt SHA256SUMS")
        elif sums[artifact.artifact] != checks.sha256_file(path):
            artifact.check("prebuilt-sums", FAILED, "differs from the prebuilt SHA256SUMS")
        else:
            artifact.check("prebuilt-sums", PASSED)

    def binary_python(self) -> tuple[str | None, str]:
        if self.o.binary_python:
            python = self.o.binary_python
            if self.tools.has_module(python, "PyInstaller"):
                return python, ""
            return None, f"{python} has no PyInstaller"
        if self.tools.has_module(sys.executable, "PyInstaller"):
            return sys.executable, ""
        return None, (
            "PyInstaller is not installed here; pass --binary-python (sdk/: "
            "uv sync --frozen --no-default-groups --group binary)"
        )

    def build_host_binary(
        self,
        target: gt_targets.Target,
        archive: Artifact,
        manifest: Artifact,
        sbom: Artifact,
    ) -> None:
        """The dry run's own smoke build of the host's binary: a local build, never what a
        release publishes (that comes from binaries.yml through --prebuilt)."""
        python, why = self.binary_python()
        if python is None:
            for item in (archive, manifest, sbom):
                self.not_built(item, why)
            return
        for item in (archive, manifest, sbom):
            item.origin = LOCAL_BUILD
        local = "local build: a dry-run smoke build on this machine, never released"
        dist = gt_targets.ensure_dir(self.work, "binary")
        done = self.tools.run(
            "binary-build",
            [
                python,
                self.root / "packaging" / "binary" / "build.py",
                "--target",
                target.name,
                "--dist",
                dist,
                "--work",
                self.work / "pyinstaller",
            ],
            self.root / "sdk",
            env=self.env(),
        )
        built_archive = dist / archive.artifact
        built_manifest = dist / manifest.artifact
        if done.returncode != 0 or not built_archive.is_file():
            archive.built = True
            archive.check("conformance", FAILED, f"packaging/binary/build.py failed: {done.tail}")
            for item in (manifest, sbom):
                self.not_built(item, f"{archive.artifact} was not built")
            return
        report = dist / f"conformance-{target.name}.json"
        path = gt_targets.write_file(self.assets / archive.artifact, built_archive.read_bytes())
        gt_targets.write_file(self.assets / manifest.artifact, built_manifest.read_bytes())
        self.check_archive(target, archive, manifest, conformance=report)
        archive.note = manifest.note = local
        self.binary_python_used = python
        version = _python_version(self.tools, python)
        self.make_sbom(
            sbom,
            [
                "binary",
                "--lock",
                self.root / "sdk" / "uv.lock",
                "--target",
                target.name,
                "--python",
                version,
                "--build",
                dist / "guardtrellis",
            ],
            path,
            target.name,
        )
        sbom.note = local

    def take_prebuilt_binary(
        self, target: gt_targets.Target, archive: Artifact, manifest: Artifact, sbom: Artifact
    ) -> None:
        for item in (archive, manifest, sbom):
            item.origin = PREBUILT
        source = self._prebuilt(archive.artifact)
        if source is None:
            return
        gt_targets.write_file(self.assets / archive.artifact, source.read_bytes())
        given = self._prebuilt(manifest.artifact)
        if given is not None:
            gt_targets.write_file(self.assets / manifest.artifact, given.read_bytes())
        self.check_archive(target, archive, manifest, conformance=None)
        self.check_prebuilt_sums(archive, self.assets / archive.artifact)
        if given is not None:
            self.check_prebuilt_sums(manifest, self.assets / manifest.artifact)
        # A prebuilt archive supplies no runner reports. Only the host runs conformance here.
        archive.note = "from --prebuilt. "
        if target.name != self.host:
            archive.note += "Check conformance on the target runner. "
        if target.name == "darwin-x64":
            archive.note += (
                "CI records latency without enforcing the budget. Confirm on a physical Intel Mac."
            )
        elif target.os == "darwin":
            archive.note += "Confirm hook latency on an Apple silicon Mac."
        else:
            archive.note += "Check the runner's hook latency report."
        given_sbom = self._prebuilt(sbom.artifact)
        if given_sbom is None:
            self.not_built(sbom, "not in --prebuilt")
            return
        path = gt_targets.write_file(self.assets / sbom.artifact, given_sbom.read_bytes())
        self.built(sbom, path, _sbom_version(path))
        archive_path = self.assets / archive.artifact
        sbom.problems(
            "sbom", checks.sbom_problems(path, artifact=archive_path, version=self.version)
        )
        self.check_prebuilt_sums(sbom, path)

    def take_prebuilt_pkg(self, target: gt_targets.Target, pkg: Artifact) -> None:
        source = self._prebuilt(pkg.artifact)
        if source is None:
            self.not_built(pkg, "built on macOS (packaging/macos/build_pkg.py); not in --prebuilt")
            return
        pkg.origin = PREBUILT
        path = gt_targets.write_file(self.assets / pkg.artifact, source.read_bytes())
        section = self.config.section("macos_pkg")
        problems, version = checks.pkg_problems(
            path,
            identifier=str(section["identifier"]),
            version=self.version,
            host_architecture=str(target.raw["pkg_arch"]),
        )
        self.built(pkg, path, version)
        pkg.problems("pkg", problems)
        self.check_prebuilt_sums(pkg, path)
        pkg.note = "from --prebuilt; its signature and notarization are checked on macOS"

    def _prebuilt(self, name: str) -> Path | None:
        if self.o.prebuilt is None:
            return None
        path = self.o.prebuilt / name
        if path.is_symlink() or not path.is_file():
            return None
        return path

    def check_archive(
        self,
        target: gt_targets.Target,
        archive: Artifact,
        manifest: Artifact,
        conformance: Path | None,
    ) -> None:
        """The archive against its build manifest; for Linux, the glibc floor; for the
        host's prebuilt archive, the conformance suite (a local build's ran in build.py)."""
        path = self.assets / archive.artifact
        manifest_path = self.assets / manifest.artifact
        delivery = _sdk_delivery()
        report = checks.ArchiveReport()
        if delivery is not None:
            report = checks.archive_problems(
                path,
                manifest_path if manifest_path.is_file() else None,
                root_name=self.config.archive_root(self.version, target.name),
                executable=target.executable,
                manifest_name=str(self.config.section("archive")["manifest"]),
                target=target.name,
                scratch=self.work / "verify" / target.name,
                verify_build=delivery.verify_build,
            )
        self.built(archive, path, report.version if delivery is not None else None)
        if delivery is None:
            archive.checks.clear()
            archive.check("version", NOT_RUN, "guardtrellis.delivery is not importable here")
            archive.check("build-manifest", NOT_RUN, "guardtrellis.delivery is not importable")
        else:
            archive.problems("build-manifest", report.problems)
            if report.root is not None and not report.problems:
                license_file = report.root / "_internal" / "licenses" / "cpython" / "LICENSE.txt"
                if license_file.is_file() and not license_file.is_symlink():
                    if license_file.read_bytes().strip():
                        self.python_licenses[target.name] = license_file
        if target.os == "linux":
            self.check_glibc(archive, report.root)
        if conformance is not None:
            archive.problems("conformance", _conformance_problems(conformance))
        elif target.name == self.host and report.root is not None:
            self.run_conformance(target, archive, report.root / target.executable)
        if manifest_path.is_file():
            self.built(manifest, manifest_path, _json_field(manifest_path, "version"))
            same = report.manifest_sha256 == manifest.sha256
            manifest.problems(
                "build-manifest",
                None if delivery is None else ([] if same else ["differs from the archive's"]),
                "guardtrellis.delivery is not importable here",
            )
        else:
            self.not_built(manifest, "not in --prebuilt")

    def check_glibc(self, archive: Artifact, root: Path | None) -> None:
        floor = ".".join(map(str, GLIBC_FLOOR))
        if root is None:
            archive.check("glibc-floor", NOT_RUN, "the archive could not be unpacked")
            return
        problems, newest = checks.glibc_problems(root, GLIBC_FLOOR)
        needs = ".".join(map(str, newest))
        if archive.origin == LOCAL_BUILD:
            archive.check(
                "glibc-floor",
                NOT_RUN,
                f"a local build needs glibc {needs}; a release's Linux archives come from "
                f"binaries.yml's manylinux2014 build, which needs {floor} at most",
            )
        else:
            archive.problems("glibc-floor", problems)

    def run_conformance(self, target: gt_targets.Target, archive: Artifact, exe: Path) -> None:
        report = self.work / f"conformance-{target.name}.json"
        done = self.tools.run(
            f"conformance-{target.name}",
            [
                sys.executable,
                self.root / "tests" / "conformance" / "run.py",
                "--binary",
                exe,
                "--report",
                report,
            ],
            self.work,
            timeout=1800,
        )
        if done.returncode == 2 or not report.is_file():
            archive.check("conformance", FAILED, f"the suite could not run: {done.tail}")
        else:
            archive.problems("conformance", _conformance_problems(report))

    # VS Code Marketplace and Open VSX ------------------------------------------------------------

    def stage_vsix(self) -> None:
        package = self.vscode_package()
        if package is None:
            return
        if PLACEHOLDER_PUBLISHER.search(str(package.get("publisher", ""))):
            self.blockers.append(
                "arms/vscode/package.json: `publisher` is still the placeholder "
                f"{package.get('publisher')!r}; the Marketplace and Open VSX need the real "
                "publisher ID (arms/vscode/README.md, release checklist)"
            )
        for target in self.config.targets.values():
            name = self.vsix_name(target, package)
            vsix = self.add(
                Artifact(name, "vsix", ("vscode-marketplace", "open-vsx", "github-release"))
            )
            sbom = self.add(Artifact(self.sbom(name), "sbom", ("github-release",)))
            archive = self.assets / self.config.archive_name(self.version, target.name)
            why = ""
            if self.skipped("vsix"):
                why = "skipped (--skip vsix)"
            elif not archive.is_file() or not self.sbom_path(archive).is_file():
                why = f"needs {archive.name} and its SBOM, which are not here"
            if why:
                self.not_built(vsix, why)
                self.not_built(sbom, why)
                continue
            if self.artifacts[archive.name].origin == LOCAL_BUILD:
                vsix.origin = sbom.origin = FROM_LOCAL_BUILD
            self.build_vsix(target, vsix, sbom)

    def prepare_extension(self) -> tuple[Path | None, str, bool]:
        """Copy arms/vscode (and the protocol schema it generates types from) into work/,
        install its locked dependencies and build it: the copy, or None, why, and whether
        a build step failed (rather than a tool being missing)."""
        if self.vscode_ready is not None:
            return self.vscode_ready, "", False
        npm, node = self.tools.which("npm"), self.tools.which("node")
        if npm is None or node is None:
            return None, "Node.js (node and npm) is not installed", False
        source = self.work / "vscode-src"
        arm = source / "arms" / "vscode"
        shutil.copytree(
            self.root / "arms" / "vscode",
            arm,
            symlinks=True,
            ignore=shutil.ignore_patterns(
                "node_modules", "out", "bin", "dist", ".vscode-test", "*.vsix"
            ),
        )
        spec = gt_targets.ensure_dir(source, "docs", "spec")
        schema = self.root / "docs" / "spec" / "protocol-v1.schema.json"
        gt_targets.write_file(spec / schema.name, schema.read_bytes())
        for log, argv in (
            ("vscode-npm-ci", [npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund"]),
            ("vscode-build", [npm, "run", "build"]),
        ):
            done = self.tools.run(log, argv, arm)
            if done.returncode != 0:
                return None, f"npm {' '.join(argv[1:3])} failed: {done.tail}", True
        self.vscode_ready = arm
        return arm, "", False

    def build_vsix(self, target: gt_targets.Target, vsix: Artifact, sbom: Artifact) -> None:
        # A host Python can supply the locked packages, but its CPython notice can
        # differ from the runtime shipped in this target's archive.
        license_file = self.python_licenses.get(target.name)
        if license_file is None:
            vsix.built = True
            vsix.check("vsce-package", FAILED, f"no verified CPython licence for {target.name}")
            self.not_built(sbom, f"{vsix.artifact} was not built")
            return
        arm, why, broke = self.prepare_extension()
        if arm is None:
            if broke:  # the extension's own build failed: a failure, not a gap
                vsix.built = True
                vsix.check("vsce-package", FAILED, why)
            else:
                self.not_built(vsix, why)
                vsix.check("vsce-package", NOT_RUN, why)
            self.not_built(sbom, f"{vsix.artifact} was not built")
            return
        node = self.tools.which("node") or "node"
        python = self.binary_python_used
        if python is None:
            python, why = self.binary_python()
        if python is None:
            self.not_built(
                vsix, f"the third-party notices need the binary build environment: {why}"
            )
            vsix.check("vsce-package", NOT_RUN, why)
            self.not_built(sbom, f"{vsix.artifact} was not built")
            return
        self.binary_python_used = python
        archive = self.assets / self.config.archive_name(self.version, target.name)
        manifest = self.assets / self.config.manifest_asset(self.version, target.name)
        notices = self.work / f"ThirdPartyNotices-{target.name}.txt"
        stage = self.work / f"extension-{target.name}"
        paths = self.tools.run(
            "vscode-python-paths",
            [python, "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
            self.work,
        )
        site = paths.output.strip()
        if paths.returncode != 0:
            vsix.built = True
            vsix.check("vsce-package", FAILED, f"cannot read {python}'s paths: {paths.tail}")
            self.not_built(sbom, f"{vsix.artifact} was not built")
            return
        steps: list[tuple[str, list[Any], Path]] = [
            (
                f"vscode-notices-{target.name}",
                [
                    node,
                    arm / "scripts" / "third-party-notices.cjs",
                    "--sbom",
                    self.sbom_path(archive),
                    "--site-packages",
                    site,
                    "--python-license",
                    license_file,
                    "--native-licenses",
                    self.root / "packaging" / "sbom" / "licenses",
                    "--out",
                    notices,
                ],
                arm,
            ),
            (
                f"vscode-stage-{target.name}",
                [
                    node,
                    arm / "scripts" / "stage.cjs",
                    "--out",
                    stage,
                    "--manifest-sha256",
                    checks.sha256_file(manifest),
                    "--binary-version",
                    self.version,
                    "--notices",
                    notices,
                ],
                arm,
            ),
        ]
        for log, argv, cwd in steps:
            done = self.tools.run(log, argv, cwd)
            if done.returncode != 0:
                vsix.built = True
                vsix.check("vsce-package", FAILED, f"{log} failed: {done.tail}")
                self.not_built(sbom, f"{vsix.artifact} was not built")
                return
        listed = self.tools.run(
            f"vscode-vsce-ls-{target.name}",
            [node, arm / "scripts" / "check-inventory.cjs", "--staged", stage],
            arm,
        )
        made = self.tools.run(
            f"vsix-{target.name}",
            [
                sys.executable,
                self.root / "packaging" / "vsix" / "build_platform_vsix.py",
                "--extension",
                stage,
                "--out",
                self.assets,
                "--version",
                self.version,
                "--no-dependencies",
                "--pre-release",
                "--sbom",
                "--binary",
                f"{target.name}={archive}",
            ],
            self.root,
            env=self.env(),
        )
        path = self.assets / vsix.artifact
        if made.returncode != 0 or not path.is_file():
            vsix.built = True
            vsix.check("vsce-package", FAILED, made.tail)
            self.not_built(sbom, f"{vsix.artifact} was not built")
            return
        self.check_vsix(target, vsix, path)
        self.inherit_archive(vsix, self.artifacts[archive.name])
        vsix.check("vsce-package", PASSED, "pinned vsce package --target --pre-release")
        vsix.check("vsce-ls", PASSED if listed.returncode == 0 else FAILED, listed.tail)
        self.vsix_sbom(sbom, path)

    @staticmethod
    def inherit_archive(vsix: Artifact, archive: Artifact) -> None:
        """A VSIX carries its archive's binary, so it is no better than the archive's own
        checks (version aside, which the VSIX checks itself)."""
        own = [c for c in archive.checks if c.validator != "version"]
        failed = [c.validator for c in own if c.result == FAILED]
        not_run = [c.validator for c in own if c.result == NOT_RUN]
        if failed:
            detail = f"{archive.artifact} failed {', '.join(failed)}"
            vsix.check("bundled-binary", FAILED, detail)
        elif not_run:
            detail = f"{archive.artifact} was not fully checked ({', '.join(not_run)})"
            vsix.check("bundled-binary", NOT_RUN, detail)
        else:
            vsix.check("bundled-binary", PASSED)

    def sbom_path(self, artifact: Path) -> Path:
        return artifact.with_name(self.sbom(artifact.name))

    def vsix_sbom(self, sbom: Artifact, vsix: Path) -> None:
        path = self.sbom_path(vsix)
        if not path.is_file():
            self.not_built(sbom, "build_platform_vsix.py wrote no SBOM")
            return
        self.built(sbom, path, _sbom_version(path))
        sbom.problems("sbom", checks.sbom_problems(path, artifact=vsix, version=self.version))

    def check_vsix(self, target: gt_targets.Target, vsix: Artifact, path: Path) -> None:
        binary_dir = str(self.config.section("vsix")["binary_dir"])
        try:
            info = checks.read_vsix(path)
        except (OSError, ValueError, KeyError) as error:
            vsix.built = True
            vsix.path = path.relative_to(self.out).as_posix()
            vsix.check("vsix-manifest", FAILED, f"cannot read the VSIX: {error}")
            return
        self.built(vsix, path, info.identity.get("Version"))
        problems = checks.vsix_problems(
            info, version=self.version, vscode_target=target.vscode_target, binary_dir=binary_dir
        )
        manifest = self.assets / self.config.manifest_asset(self.version, target.name)
        pin = info.binary_pin or {}
        if manifest.is_file() and pin.get("manifest_sha256") != checks.sha256_file(manifest):
            problems.append("the bundled binary is not the build this release publishes")
        vsix.problems("vsix-manifest", problems)
        vsix.problems("open-vsx", checks.openvsx_problems(info.package, target.vscode_target))
        if self.vscode_ready is None:
            vsix.check("vsix-inventory", NOT_RUN, "the extension's own checker is not set up")
        else:
            node = self.tools.which("node") or "node"
            done = self.tools.run(
                f"vsix-inventory-{target.name}",
                [node, self.vscode_ready / "scripts" / "check-inventory.cjs", "--vsix", path],
                self.vscode_ready,
            )
            vsix.check("vsix-inventory", PASSED if done.returncode == 0 else FAILED, done.tail)

    # agent arms ----------------------------------------------------------------------------------

    def schemas(self) -> Path | None:
        path = self.root / "tests" / "arms" / "schemas"
        return path if path.is_dir() else None

    def schema_check(self, artifact: Artifact, cases: Iterable[tuple[str, Any]]) -> None:
        """One json-schema result for every (schema name, instance) pair."""
        directory = self.schemas()
        if directory is None:
            artifact.check("json-schema", NOT_RUN, "tests/arms/schemas is not on this branch")
            return
        problems: list[str] = []
        for schema, instance in cases:
            path = directory / schema
            if not path.is_file():
                artifact.check("json-schema", NOT_RUN, f"{schema} is not vendored")
                return
            found = checks.schema_problems(path, instance)
            if found is None:
                artifact.check("json-schema", NOT_RUN, "jsonschema is not installed")
                return
            problems += [f"{schema}: {p}" for p in found]
        artifact.problems("json-schema", problems)

    def stage_arms(self) -> None:
        if self.arm("claude-code"):
            self.claude_code_bundle()
        if self.arm("cursor"):
            self.cursor_bundle()
        if self.arm("codex"):
            self.template_copy(
                "codex-requirements.toml",
                "codex",
                "arms/codex/managed/requirements.toml",
                "codex-hooks.json",
                lambda text: {"hooks": tomllib.loads(text)["hooks"]},
                ("codex-managed-config",),
            )
        if self.arm("copilot"):
            self.template_copy(
                "copilot-hooks.json",
                "copilot",
                "arms/copilot/templates/.github/hooks/guardtrellis.json",
                "copilot-hooks.schema.json",
                json.loads,
                ("copilot-repository-template",),
            )

    def _bundle(
        self, artifact: Artifact, arm: str, entries: list[str]
    ) -> tuple[Path | None, Path | None]:
        if self.skipped("arms"):
            self.not_built(artifact, "skipped (--skip arms)")
            return None, None
        try:
            data = checks.bundle_bytes(self.root / "arms" / arm, entries)
        except (OSError, ValueError) as error:
            artifact.built = True
            artifact.check("bundle", FAILED, str(error))
            return None, None
        path = gt_targets.write_file(self.assets / artifact.artifact, data)
        unpacked = checks.extract_bundle(path, self.work / "bundles" / arm)
        return path, unpacked

    def claude_code_bundle(self) -> None:
        artifact = self.add(
            Artifact(
                f"guardtrellis-claude-code-{self.version}.zip",
                "claude-code-marketplace",
                ("claude-code-marketplace", "github-release"),
                note="the marketplace installs read from the repository at the tag; this "
                "bundle is the exact tree they read",
            )
        )
        path, root = self._bundle(artifact, "claude-code", [".claude-plugin", "plugin"])
        if path is None or root is None:
            return
        market = _read_json(root / ".claude-plugin" / "marketplace.json")
        plugin = _read_json(root / "plugin" / ".claude-plugin" / "plugin.json")
        version = _one(_get(market, "metadata", "version"), _get(plugin, "version"))
        self.built(artifact, path, version)
        problems = checks.marketplace_problems(root, market or {}, ".claude-plugin")
        problems += checks.plugin_path_problems(root / "plugin", plugin or {})
        artifact.problems("bundle", problems)
        self.schema_check(
            artifact,
            [
                ("claude-code-plugin-manifest.json", plugin),
                ("claude-code-marketplace.json", market),
                ("claude-code-settings.json", _read_json(root / "plugin" / "hooks" / "hooks.json")),
            ],
        )
        claude = self.tools.which("claude")
        if claude is None:
            artifact.check("claude-plugin-validate", NOT_RUN, "Claude Code is not installed")
            return
        results = []
        for target in (root / "plugin", root):
            done = self.tools.run(
                f"claude-validate-{target.name}",
                [claude, "plugin", "validate", "--strict", target],
                self.work,
                timeout=300,
            )
            ok = done.returncode == 0 and "Validation passed" in done.output
            results.append((ok, done))
        notes = [_claude_warnings(done.output) for _, done in results]
        detail = "; ".join(note for note in notes if note)
        if all(ok for ok, _ in results):
            artifact.check("claude-plugin-validate", PASSED, detail)
        else:
            failed = next(done for ok, done in results if not ok)
            artifact.check("claude-plugin-validate", FAILED, failed.tail)

    def cursor_bundle(self) -> None:
        artifact = self.add(
            Artifact(
                f"guardtrellis-cursor-{self.version}.zip",
                "cursor-listing",
                ("cursor-marketplace", "github-release"),
            )
        )
        entries = [".cursor-plugin", "plugin"]
        if (self.root / "arms" / "cursor" / "assets").is_dir():
            entries.append("assets")
        path, root = self._bundle(artifact, "cursor", entries)
        if path is None or root is None:
            return
        market = _read_json(root / ".cursor-plugin" / "marketplace.json")
        plugin = _read_json(root / "plugin" / ".cursor-plugin" / "plugin.json")
        version = _one(_get(market, "metadata", "version"), _get(plugin, "version"))
        self.built(artifact, path, version)
        problems = checks.marketplace_problems(root, market or {}, ".cursor-plugin")
        problems += checks.plugin_path_problems(root / "plugin", plugin or {})
        artifact.problems("bundle", problems)
        self.schema_check(
            artifact,
            [
                ("cursor-plugin.schema.json", plugin),
                ("cursor-marketplace.schema.json", market),
                ("cursor-hooks.schema.json", _read_json(root / "plugin" / "hooks" / "hooks.json")),
            ],
        )

    def template_copy(
        self,
        name: str,
        arm: str,
        relative: str,
        schema: str,
        load: Callable[[str], Any],
        stores: tuple[str, ...],
    ) -> None:
        artifact = self.add(
            Artifact(name, f"{arm}-template", stores, note="carries no version or pin")
        )
        source = self.root / relative
        if self.skipped("arms"):
            self.not_built(artifact, "skipped (--skip arms)")
            return
        if source.is_symlink() or not source.is_file():
            artifact.built = True
            artifact.check("json-schema", FAILED, f"{relative} is missing")
            return
        directory = gt_targets.ensure_dir(self.out, "arms")
        path = gt_targets.write_file(directory / name, source.read_bytes())
        text = path.read_text(encoding="utf-8")
        artifact.built = True
        artifact.path = path.relative_to(self.out).as_posix()
        artifact.sha256 = checks.sha256_file(path)
        artifact.problems("rendered-pins", checks.pin_problems(text, {}))
        try:
            instance = load(text)
        except (ValueError, KeyError, tomllib.TOMLDecodeError) as error:
            artifact.check("json-schema", FAILED, f"cannot read {relative}: {error}")
            return
        self.schema_check(artifact, [(schema, instance)])

    # SHA256SUMS ----------------------------------------------------------------------------

    def stage_checksums(self) -> None:
        """SHA256SUMS over every file in assets/ so far. The trusted root and the install
        scripts join assets/ later and stay out of it: the install scripts pin both."""
        name = self.config.checksums_name
        artifact = self.add(Artifact(name, "checksums", ("github-release",)))
        listed = {
            p.name: checks.sha256_file(p)
            for p in sorted(self.assets.iterdir())
            if p.is_file() and not p.is_symlink() and p.name != name
        }
        if not listed:
            self.not_built(artifact, "nothing was built to list")
            return
        path = gt_targets.write_file(self.assets / name, checks.format_sums(listed))
        artifact.built = True
        artifact.path = path.relative_to(self.out).as_posix()
        artifact.sha256 = checks.sha256_file(path)
        artifact.note = f"{len(listed)} files"
        local = [n for n in listed if self.artifacts.get(n, artifact).origin == LOCAL_BUILD]
        if local:
            artifact.origin = FROM_LOCAL_BUILD
            artifact.note += f"; lists the local build ({', '.join(local)})"

    def verify_checksums(self) -> None:
        """SHA256SUMS against assets/ as the release will publish it."""
        artifact = self.artifacts.get(self.config.checksums_name)
        if artifact is None or not artifact.built:
            return
        required = [
            n
            for t in self.config.targets
            for n in (
                self.config.archive_name(self.version, t),
                self.config.manifest_asset(self.version, t),
            )
            if (self.assets / n).is_file()
        ]
        unlisted = [TRUSTED_ROOT, "install.sh", "install.ps1"]
        problems = checks.sums_problems(
            self.assets / self.config.checksums_name, self.assets, required, unlisted=unlisted
        )
        artifact.problems("sha256sums", problems)

    # rendered release copies ------------------------------------------------------------------

    def trusted_root_input(self, artifact: Artifact) -> tuple[Path, bool]:
        """The trusted root the install scripts pin, and whether it is a stand-in: the one
        --trusted-root or --prebuilt gives, when it is a Sigstore trusted root (every line,
        no stand-in text); only then is it copied to assets/, where the release publishes
        it. Otherwise, or when none is given, the scripts are rendered against a stand-in in
        work/, and their pin reads STAND-IN:trusted_root.jsonl, never a hash."""
        given = self.o.trusted_root or self._prebuilt(TRUSTED_ROOT)
        stand_in = self.work / f"{TRUSTED_ROOT}.stand-in"
        gt_targets.write_file(
            stand_in, '{"guardtrellis_dry_run": "STAND-IN: not a Sigstore trusted root"}\n'
        )
        artifact.built = True
        if given is None:
            artifact.stand_in = True
            artifact.note = (
                "stand-in: pass --trusted-root (release-platform.yml: gh attestation trusted-root)"
            )
            artifact.check("trusted-root", NOT_RUN, "no trusted root was given")
            self.blockers.append(
                "the install scripts pin a stand-in trusted root: pass --trusted-root "
                "(gh attestation trusted-root, in release-platform.yml)"
            )
            path = stand_in
        else:
            artifact.origin = PREBUILT if self.o.trusted_root is None else BUILT_HERE
            problems = checks.trusted_root_problems(given)
            if problems:
                path = gt_targets.write_file(
                    self.work / f"{TRUSTED_ROOT}.refused", given.read_bytes()
                )
                artifact.note = "refused: the install scripts pin a stand-in instead"
                artifact.problems("trusted-root", problems)
            else:
                path = gt_targets.write_file(self.assets / TRUSTED_ROOT, given.read_bytes())
                artifact.note = "pinned by hash in the install scripts; not in SHA256SUMS"
                artifact.check("trusted-root", PASSED)
        artifact.path = path.relative_to(self.out).as_posix()
        artifact.sha256 = checks.sha256_file(path)
        usable = path.parent == self.assets
        return (path, False) if usable else (stand_in, True)

    def stage_render(self) -> None:
        root_artifact = self.add(Artifact(TRUSTED_ROOT, "trusted-root", ("github-release",)))
        if self.skipped("render"):
            self.not_built(root_artifact, "skipped (--skip render)")
            for name, kind, stores in self.render_expected():
                self.not_built(self.add(Artifact(name, kind, stores)), "skipped (--skip render)")
            return
        trusted_root, root_stand_in = self.trusted_root_input(root_artifact)
        sums, stand_ins = self.sums_for_render()
        if stand_ins:
            self.blockers.append(
                "rendered copies are built from stand-ins for the archives not here "
                f"({', '.join(stand_ins)}): their hashes read {STAND_IN_PREFIX}..."
            )
        render_dir = self.out / "render"
        done = self.tools.run(
            "render",
            [
                sys.executable,
                self.root / "packaging" / "render.py",
                "all",
                "--version",
                self.version,
                "--sha256sums",
                sums,
                "--trusted-root",
                trusted_root,
                "--out",
                render_dir,
            ],
            self.root,
        )
        expected, hashes = self.mark_stand_ins(
            render_dir, sums, stand_ins, trusted_root, root_stand_in
        )
        for name, kind, stores in self.render_expected():
            artifact = self.add(Artifact(name, kind, stores))
            path = self.rendered_path(render_dir, name)
            if done.returncode != 0 or path is None:
                artifact.built = True
                artifact.check("rendered-pins", FAILED, f"render.py did not write it: {done.tail}")
                continue
            if kind == "install-script":
                mode = path.stat().st_mode & 0o777
                path = gt_targets.write_file(self.assets / name, path.read_bytes(), mode)
            self.check_rendered(artifact, path, expected, hashes)

    def mark_stand_ins(
        self,
        render_dir: Path,
        sums: Path,
        stand_ins: list[str],
        trusted_root: Path,
        root_stand_in: bool,
    ) -> tuple[dict[str, str], dict[str, str]]:
        """Replace every stand-in value render.py wrote (a stand-in archive's hash, the hash of
        a stand-in SHA256SUMS or trusted root, and of an install.sh that pins them) with
        "STAND-IN:<what>", which no reader can take for a hash. The pins and archive hashes
        each release copy must then hold."""
        marks: dict[str, str] = {}
        hashes: dict[str, str] = {}
        sums_hash = checks.sha256_file(sums)
        entries = gt_targets.parse_sha256sums(sums.read_text(encoding="utf-8"))
        for target in self.config.targets:
            archive = self.config.archive_name(self.version, target)
            url = self.config.download_url(self.version, target)
            if target in stand_ins:
                marks[entries[archive]] = f"{STAND_IN_PREFIX}{archive}"
                hashes[url] = marks[entries[archive]]
            else:
                hashes[url] = entries[archive]
        if stand_ins:
            marks[sums_hash] = f"{STAND_IN_PREFIX}{self.config.checksums_name}"
        root_hash = checks.sha256_file(trusted_root)
        if root_stand_in:
            marks[root_hash] = f"{STAND_IN_PREFIX}{TRUSTED_ROOT}"
        install_sh = render_dir / "install" / "install.sh"
        before = checks.sha256_file(install_sh) if install_sh.is_file() else None
        files = sorted(p for p in render_dir.rglob("*") if p.is_file() and not p.is_symlink())
        files.sort(key=lambda p: p != install_sh)  # install.sh first: others pin its hash
        for path in files:
            text = path.read_text(encoding="utf-8")
            marked = text
            for value, mark in marks.items():
                marked = re.sub(re.escape(value), mark, marked, flags=re.I)
            if marked != text:
                gt_targets.write_file(path, marked, path.stat().st_mode & 0o777)
                if path == install_sh and before is not None:
                    marks[before] = f"{STAND_IN_PREFIX}install.sh"
        expected = {
            "version": self.version,
            "sha256sums": marks.get(sums_hash, sums_hash),
            "trusted-root": marks.get(root_hash, root_hash),
        }
        if install_sh.is_file() and before is not None:
            expected["install-sh"] = marks.get(before, checks.sha256_file(install_sh))
        return expected, hashes

    def render_expected(self) -> list[tuple[str, str, tuple[str, ...]]]:
        winget = str(self.config.section("winget")["package_identifier"])
        found: list[tuple[str, str, tuple[str, ...]]] = [
            ("install.sh", "install-script", ("github-release",)),
            ("install.ps1", "install-script", ("github-release",)),
            (f"{self.config.section('homebrew')['formula']}.rb", "homebrew", ("homebrew-tap",)),
            (str(self.config.section("scoop")["manifest"]), "scoop", ("scoop-bucket",)),
            (f"{winget}.yaml", "winget", ("winget-pkgs",)),
            (f"{winget}.installer.yaml", "winget", ("winget-pkgs",)),
            (f"{winget}.locale.en-US.yaml", "winget", ("winget-pkgs",)),
        ]
        if self.arm("copilot"):
            found.append(
                ("copilot-setup-steps.yml", "copilot-template", ("copilot-repository-template",))
            )
        if self.arm("claude-code"):
            found.append(
                (
                    "claude-code-managed-settings.plugin.json",
                    "claude-code-template",
                    ("claude-code-managed-settings",),
                )
            )
        return found

    @staticmethod
    def rendered_path(render_dir: Path, name: str) -> Path | None:
        if not render_dir.is_dir():
            return None
        found = [p for p in render_dir.rglob(name) if p.is_file() and not p.is_symlink()]
        return found[0] if len(found) == 1 else None

    def sums_for_render(self) -> tuple[Path, list[str]]:
        """SHA256SUMS to render with: the release's own when every target's archive is here;
        otherwise a copy with a placeholder line for each missing one, whose values
        mark_stand_ins then replaces with "STAND-IN:<archive>"."""
        name = self.config.checksums_name
        real = self.assets / name
        entries = (
            gt_targets.parse_sha256sums(real.read_text(encoding="utf-8")) if real.is_file() else {}
        )
        missing = [
            t
            for t in self.config.targets
            if self.config.archive_name(self.version, t) not in entries
        ]
        if not missing:
            self.sums_used = real
            return real, []
        for target in missing:
            archive = self.config.archive_name(self.version, target)
            entries[archive] = _stand_in_digest(archive)
        path = gt_targets.write_file(
            self.work / f"{name}.stand-in", gt_targets.format_sha256sums(entries)
        )
        self.sums_used = path
        return path, missing

    def check_rendered(
        self, artifact: Artifact, path: Path, expected: dict[str, str], hashes: dict[str, str]
    ) -> None:
        text = path.read_text(encoding="utf-8")
        self.built(artifact, path, _rendered_version(artifact.kind, text))
        artifact.stand_in = STAND_IN_PREFIX in text
        local = any(
            a.origin == LOCAL_BUILD and a.built
            for a in self.artifacts.values()
            if a.kind == "binary-archive"
        )
        if local and artifact.kind != "claude-code-template":
            artifact.origin = FROM_LOCAL_BUILD  # it pins SHA256SUMS or the local archive
        required = {
            "install-script": INSTALL_PINS,
            "copilot-template": SETUP_STEPS_PINS,
        }.get(artifact.kind, ())
        artifact.problems("rendered-pins", checks.pin_problems(text, expected, required))
        if artifact.kind in ("homebrew", "scoop") or path.name.endswith(".installer.yaml"):
            wanted = {
                url: digest for url, digest in hashes.items() if self._installs(artifact.kind, url)
            }
            artifact.problems(
                "package-hashes", checks.package_hash_problems(artifact.kind, text, wanted)
            )
        if path.name == "install.sh":
            self.syntax(artifact, "sh", ["-n", path], "sh")
        elif path.name == "install.ps1":
            self.parse_ps1(artifact, path)
        elif artifact.kind == "homebrew":
            self.syntax(artifact, "ruby", ["-c", path], "ruby")
        elif path.suffix == ".json":
            try:
                instance = json.loads(text)
            except json.JSONDecodeError as error:
                artifact.check("syntax", FAILED, str(error))
                return
            artifact.check("syntax", PASSED)
            if artifact.kind == "claude-code-template":
                self.schema_check(artifact, [("claude-code-settings.json", instance)])
        elif path.suffix in (".yml", ".yaml"):
            instance = _yaml(text)
            if instance is None:
                artifact.check("syntax", NOT_RUN, "PyYAML is not installed")
            elif isinstance(instance, Exception):
                artifact.check("syntax", FAILED, str(instance))
            else:
                artifact.check("syntax", PASSED)
                if artifact.kind == "copilot-template":
                    if True in instance:  # YAML 1.1 reads the key `on` as true
                        instance["on"] = instance.pop(True)
                    self.schema_check(artifact, [("github-workflow.json", instance)])
                    self.actionlint(artifact, path)

    def _installs(self, kind: str, url: str) -> bool:
        """Whether a package manager manifest of ``kind`` installs the archive at ``url``:
        Homebrew every macOS and Linux target, Scoop and winget the Windows ones."""
        for name, target in self.config.targets.items():
            if self.config.download_url(self.version, name) == url:
                return bool(target.is_windows) == (kind in ("scoop", "winget"))
        return False

    def parse_ps1(self, artifact: Artifact, path: Path) -> None:
        """PowerShell's own parser on ``path``, which is never run: pwsh runs the checker
        scripts/release/parse_ps1.ps1 (-File), and the path reaches it only through the
        GT_PS1_PATH variable, so no part of it is ever command text."""
        loads = _PS_LOADS.findall(path.read_text(encoding="utf-8", errors="replace"))
        if loads:
            artifact.check(
                "syntax",
                FAILED,
                "`using module` and `using assembly` lines are refused unparsed: the parser "
                "may load what they name",
            )
            return
        pwsh = self.tools.which("pwsh")
        if pwsh is None:
            artifact.check("syntax", NOT_RUN, "PowerShell (pwsh) is not installed")
            return
        checker = HERE / "parse_ps1.ps1"
        done = self.tools.run(
            f"syntax-pwsh-{artifact.artifact}",
            [pwsh, "-NoProfile", "-NonInteractive", "-File", checker],
            self.work,
            env={**self.tools.env, "GT_PS1_PATH": str(path)},
            timeout=300,
        )
        ok = done.returncode == 0 and done.output.strip().endswith("parsed")
        artifact.check("syntax", PASSED if ok else FAILED, done.tail)

    def syntax(self, artifact: Artifact, tool: str, args: list[Any], log: str) -> None:
        found = self.tools.which(tool)
        if found is None:
            artifact.check("syntax", NOT_RUN, f"{tool} is not installed")
            return
        done = self.tools.run(f"syntax-{log}-{artifact.artifact}", [found, *args], self.work)
        artifact.check("syntax", PASSED if done.returncode == 0 else FAILED, done.tail)

    def actionlint(self, artifact: Artifact, path: Path) -> None:
        tools_dir = self.tools.env.get("GT_TOOLS_DIR") or str(self.work / "tools")
        done = self.tools.run(
            "actionlint",
            [
                sys.executable,
                self.root / "scripts" / "check_workflows.py",
                "--root",
                self.root,
                "--tools-dir",
                tools_dir,
                path,
            ],
            self.root,
            env={**self.tools.env, "GT_TOOLS_DIR": tools_dir},
        )
        if done.returncode == 2:
            artifact.check("actionlint", NOT_RUN, f"actionlint could not run: {done.tail}")
        else:
            artifact.check("actionlint", PASSED if done.returncode == 0 else FAILED, done.tail)

    # owner items and the manifest -------------------------------------------------------------

    def check_blockers(self) -> None:
        binaries = self.root / ".github" / "workflows" / "binaries.yml"
        if binaries.is_file():
            text = binaries.read_text(encoding="utf-8")
            unset = re.findall(r"^\s*(MANYLINUX2014_\w+_DIGEST):\s*\"\"", text, re.M)
            if unset:
                self.blockers.append(
                    "binaries.yml: the Linux release binaries are built in manylinux2014, "
                    f"whose image digests are not pinned yet ({', '.join(unset)})"
                )
        security = self.root / "SECURITY.md"
        if security.is_file():
            text = security.read_text(encoding="utf-8")
            open_items = [item for item in SECURITY_PLACEHOLDERS if item in text]
            if open_items:
                self.blockers.append(
                    "SECURITY.md still has owner placeholders (the security contact address, "
                    "the draft response targets)"
                )

    def publish_plan(self, artifacts: list[Artifact]) -> dict[str, Any]:
        """What each store gets: the GitHub release is assets/, whole; every other store
        gets the listed files. Nothing made from a stand-in or a local build is in it."""
        plan: dict[str, Any] = {
            "github-release": "every file in assets/ (SHA256SUMS lists all but itself, "
            f"install.sh, install.ps1 and {TRUSTED_ROOT}, which the install scripts pin)",
        }
        for item in artifacts:
            if not item.built or item.path is None:
                continue
            for store in item.stores:
                if store != "github-release":
                    plan.setdefault(store, []).append(item.path)
        plan["not publishable"] = sorted(
            a.artifact
            for a in artifacts
            if a.built and (a.stand_in or a.origin in (LOCAL_BUILD, FROM_LOCAL_BUILD))
        )
        return plan

    def manifest(self) -> dict[str, Any]:
        artifacts = list(self.artifacts.values())
        reasons: list[str] = []
        failed = [a.artifact for a in artifacts if a.result == FAILED]
        if failed:
            reasons.append(f"failed: {', '.join(failed)}")
        if self.version_agreement.get("result") == FAILED:
            reasons.append(f"the sources disagree on VERSION: {self.version_agreement['detail']}")
        gaps = [a.artifact for a in artifacts if a.result in (NOT_BUILT, NOT_RUN, STAND_IN)]
        # "passed" means every binary came from --prebuilt: a local build is a gap (N4).
        gaps += [a.artifact for a in artifacts if a.built and a.origin == LOCAL_BUILD]
        ran = {c.validator for a in artifacts for c in a.checks if c.result in (PASSED, FAILED)}
        skipped = {c.validator for a in artifacts for c in a.checks if c.result == NOT_RUN}
        required = sorted(v for v in self.o.require if v in skipped or v not in ran)
        if required:
            reasons.append(f"required validators did not run: {', '.join(required)}")
        if failed or required or self.version_agreement.get("result") == FAILED:
            result = FAILED
        elif gaps or self.blockers:
            result = "incomplete"
        else:
            result = PASSED
        if self.o.release and (gaps or self.blockers):
            result = FAILED
            reasons.append("--release: every artifact must be built and checked, with no blocker")
        missing = [a for a in artifacts if a.result == NOT_BUILT]
        if missing:
            reasons.append(f"{len(missing)} artifact(s) not built here; each one's note says why")
        stand_ins = [a.artifact for a in artifacts if a.result == STAND_IN]
        if stand_ins:
            reasons.append(f"built from stand-ins, never publishable: {', '.join(stand_ins)}")
        local = [
            a.artifact for a in artifacts if a.built and a.origin in (LOCAL_BUILD, FROM_LOCAL_BUILD)
        ]
        if local:
            reasons.append(
                "made from this run's local build of the host binary (dry run only, never "
                f"released): {', '.join(local)}"
            )
        for item in artifacts:
            if item.result == NOT_RUN:
                skipped_here = [c.validator for c in item.checks if c.result == NOT_RUN]
                reasons.append(f"{item.artifact} not fully checked: {', '.join(skipped_here)}")
        validators_not_run = sorted(
            {c.validator for a in artifacts for c in a.checks if c.result == NOT_RUN}
        )
        stores = sorted({s for a in artifacts for s in a.stores})
        return {
            "schema": MANIFEST_SCHEMA,
            "version": self.version,
            "mode": "release" if self.o.release else "dry-run",
            "published": False,
            "commit": os.environ.get("GITHUB_SHA") or _git_head(self.root, self.tools.env),
            "source_date_epoch": self.epoch,
            "host_target": self.host,
            "result": result,
            "reasons": reasons,
            "version_agreement": self.version_agreement,
            "counts": {state: sum(1 for a in artifacts if a.result == state) for state in RESULTS},
            "validators_not_run": validators_not_run,
            "artifacts": [a.as_json() for a in artifacts],
            "destinations": self.publish_plan(artifacts),
            "blockers": self.blockers,
            "store_only": {store: STORE_ONLY[store] for store in stores if store in STORE_ONLY},
            "later": LATER,
            "validators": VALIDATORS,
        }


# --- helpers ------------------------------------------------------------------------------------


def _host_target(config: gt_targets.Config) -> str | None:
    import platform

    systems = {"linux": "linux", "darwin": "darwin", "win32": "windows"}
    machines = {"x86_64": "x64", "amd64": "x64", "arm64": "arm64", "aarch64": "arm64"}
    system = systems.get(sys.platform)
    machine = machines.get(platform.machine().lower())
    name = f"{system}-{machine}"
    return name if system and machine and name in config.targets else None


def _load_module(path: Path, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise DryRunError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sdk_delivery() -> ModuleType | None:
    try:
        from guardtrellis import delivery
    except ImportError:
        return None
    return delivery


def _python_version(tools: Tools, python: str) -> str:
    done = tools.run(
        "binary-python-version",
        [python, "-c", "import platform; print(platform.python_version())"],
        Path(tools.env["TMPDIR"]),
    )
    return done.output.strip() or "3.12"


def _dist_version(path: Path) -> str | None:
    import tarfile
    import zipfile
    from email.parser import BytesParser

    try:
        if path.suffix == ".whl":
            with zipfile.ZipFile(path) as wheel:
                names = [n for n in wheel.namelist() if n.endswith(".dist-info/METADATA")]
                raw = wheel.read(names[0]) if len(names) == 1 else b""
        else:
            with tarfile.open(path, "r:gz") as sdist:
                members = [m for m in sdist.getmembers() if m.name.count("/") == 1]
                info = next(m for m in members if m.name.endswith("/PKG-INFO"))
                handle = sdist.extractfile(info)
                raw = handle.read() if handle else b""
    except (OSError, KeyError, StopIteration, tarfile.TarError, zipfile.BadZipFile):
        return None
    version = BytesParser().parsebytes(raw)["Version"]
    return str(version) if version else None


def _one(*versions: Any) -> str | None:
    """The one version several manifests of an artifact share; if they differ, all of them
    (which then fails the version check)."""
    if not versions or any(not isinstance(v, str) or not v for v in versions):
        return None  # a manifest without a version fails the version check
    distinct = sorted(set(versions))
    return distinct[0] if len(distinct) == 1 else " and ".join(distinct)


def _json_field(path: Path, key: str) -> str | None:
    data = _read_json(path)
    value = data.get(key) if isinstance(data, dict) else None
    return value if isinstance(value, str) else None


def _sbom_version(path: Path) -> str | None:
    data = _read_json(path)
    value = _get(data, "metadata", "component", "version")
    return value.removeprefix("v") if isinstance(value, str) else None


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def _get(data: Any, *keys: str) -> Any:
    for key in keys:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def _yaml(text: str) -> Any:
    try:
        import yaml
    except ImportError:
        return None
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as error:
        return ValueError(str(error))


_RENDERED_VERSION = {
    "install-script": re.compile(
        r"^(?:GT_VERSION=|\$GtVersion = )'([^']*)' # @rendered version", re.M
    ),
    "homebrew": re.compile(r'^\s*version "([^"]+)"', re.M),
    "winget": re.compile(r"^PackageVersion: '?([^'\s]+)'?", re.M),
    "copilot-template": re.compile(r'^\s*GT_VERSION: "([^"]*)" # @rendered version', re.M),
    "claude-code-template": re.compile(r'"ref":\s*"v([^"]+)"'),
}


def _rendered_version(kind: str, text: str) -> str | None:
    if kind == "scoop":
        with contextlib.suppress(json.JSONDecodeError):
            value = json.loads(text).get("version")
            return value if isinstance(value, str) else None
        return None
    pattern = _RENDERED_VERSION.get(kind)
    match = pattern.search(text) if pattern else None
    return match.group(1) if match else None


def _conformance_problems(report: Path) -> list[str]:
    data = _read_json(report)
    counts = _get(data, "counts")
    if not isinstance(counts, dict):
        return [f"{report.name} has no counts"]
    if counts.get("failed", 1) != 0 or counts.get("skipped", 1) != 0 or not counts.get("passed"):
        return [f"conformance: {counts}"]
    return []


def _claude_warnings(output: str) -> str:
    """The plugin-directory warnings `claude plugin validate` prints (they do not change
    its verdict), by code."""
    codes = sorted(set(re.findall(r"\(([A-Z][A-Z_]+)\)", output)))
    return f"plugin directory warnings: {', '.join(codes)}" if codes else ""


def _stand_in_digest(name: str) -> str:
    """A placeholder hash for an archive that is not here, which render.py accepts and
    DryRun.mark_stand_ins then replaces with "STAND-IN:<archive>" in every release copy."""
    import hashlib

    return hashlib.sha256(b"guardtrellis dry run: stand-in for " + name.encode()).hexdigest()


def _git(root: Path, env: dict[str, str], *args: str) -> str:
    """git's output in ``root``, run with the tools' environment (no caller config)."""
    git = shutil.which("git", path=env.get("PATH"))
    if git is None:
        return ""
    try:
        done = subprocess.run(
            [git, *args],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def _git_head(root: Path, env: dict[str, str]) -> str | None:
    head = _git(root, env, "rev-parse", "HEAD")
    return head if re.fullmatch(r"[0-9a-f]{40}", head) else None


def prepare_out(out: Path) -> Path:
    """``out``, new or empty, never a link: a dry run never mixes with older files."""
    out = out.absolute()
    if out.is_symlink():
        raise DryRunError(f"{out} is a symbolic link")
    if out.exists():
        if not out.is_dir():
            raise DryRunError(f"{out} is not a directory")
        if any(out.iterdir()):
            raise DryRunError(f"{out} is not empty; a dry run starts from an empty directory")
    else:
        out.mkdir(parents=True)
    return out


def summary(manifest: dict[str, Any]) -> str:
    title = "release dry run" + (" (--release)" if manifest["mode"] == "release" else "")
    lines = [f"{title} {manifest['version']}: {manifest['result']}"]
    for item in manifest["artifacts"]:
        prebuilt = item["kind"] == "binary-archive" and item["origin"] == PREBUILT
        details = [item["note"]] if item["result"] == NOT_BUILT or prebuilt else []
        bad = [v["validator"] for v in item["validators"] if v["result"] != PASSED]
        if bad:
            details.append(", ".join(f"{v} {r}" for v, r in _results(item, bad)))
        if item.get("origin") in (LOCAL_BUILD, FROM_LOCAL_BUILD):
            details.append(f"{item['origin']}: dry run only")
        suffix = f"  ({'; '.join(details)})" if details else ""
        lines.append(f"  {item['result']:<9}  {item['artifact']}{suffix}")
    for reason in manifest["reasons"]:
        lines.append(f"  - {reason}")
    for blocker in manifest["blockers"]:
        lines.append(f"  owner item: {blocker}")
    return "\n".join(lines)


def _results(item: dict[str, Any], names: list[str]) -> list[tuple[str, str]]:
    found = {v["validator"]: v["result"] for v in item["validators"]}
    return [(name, found[name]) for name in names]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n\n")[0] if __doc__ else None,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--binary-python")
    parser.add_argument("--prebuilt", type=Path)
    parser.add_argument("--trusted-root", type=Path)
    parser.add_argument("--skip", action="append", default=[], choices=STAGES)
    parser.add_argument("--require", action="append", default=[], choices=sorted(VALIDATORS))
    parser.add_argument("--release", action="store_true")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        if args.release and args.skip:
            raise DryRunError("--release builds and checks everything; --skip is refused")
        for given in (args.prebuilt, args.trusted_root):
            if given is not None and not given.exists():
                raise DryRunError(f"{given} does not exist")
        out = prepare_out(args.out)
        options = Options(
            out=out,
            root=args.root.resolve(),
            binary_python=args.binary_python,
            prebuilt=args.prebuilt.resolve() if args.prebuilt else None,
            trusted_root=args.trusted_root.resolve() if args.trusted_root else None,
            skip=frozenset(args.skip),
            require=frozenset(args.require),
            release=args.release,
        )
        manifest = DryRun(options).run()
    except (DryRunError, gt_targets.ReleaseError) as error:
        print(f"dry run: {error}", file=sys.stderr)
        return 2
    gt_targets.write_file(out / MANIFEST_NAME, json.dumps(manifest, indent=2) + "\n")
    print(summary(manifest))
    print(f"dry run: wrote {out / MANIFEST_NAME}")
    return 1 if manifest["result"] == FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
