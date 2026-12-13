"""packaging/targets.toml is the one source of release names; every copy must agree (WS1.5)."""

from __future__ import annotations

import re

import gt_targets
import pytest
from _release import CONFIG, INSTALL

SH = (INSTALL / "install.sh").read_text(encoding="utf-8")
PS1 = (INSTALL / "install.ps1").read_text(encoding="utf-8")
ATT = CONFIG.section("attestation")
ARCHIVE = CONFIG.section("archive")
INSTALL_CFG = CONFIG.section("install")
VSCODE_TARGETS = {
    "win32-x64", "win32-arm64", "linux-x64", "linux-arm64", "linux-armhf",
    "alpine-x64", "alpine-arm64", "darwin-x64", "darwin-arm64", "web",
}  # fmt: skip


def sh_value(name: str) -> str:
    match = re.search(rf"^{name}='([^']*)'", SH, re.M)
    assert match, f"install.sh has no {name}"
    return match.group(1)


def ps_value(name: str) -> str:
    match = re.search(rf"^\${name} = '([^']*)'", PS1, re.M)
    assert match, f"install.ps1 has no ${name}"
    return match.group(1)


EMBEDDED = [
    ("GT_REPO", "GtRepo", ATT["repo"]),
    ("GT_DOWNLOAD_BASE", "GtDownloadBase", CONFIG.section("project")["download_base"]),
    ("GT_SIGNER_WORKFLOW", "GtSignerWorkflow", ATT["signer_workflow"]),
    ("GT_OIDC_ISSUER", "GtOidcIssuer", ATT["oidc_issuer"]),
    ("GT_CERT_IDENTITY", "GtCertIdentity", ATT["certificate_identity"]),
    ("GT_SOURCE_REF", "GtSourceRef", ATT["source_ref"]),
    ("GT_CHECKSUMS", "GtChecksums", ARCHIVE["checksums"]),
    ("GT_ATTESTATION_SUFFIX", "GtAttestationSuffix", ATT["attestation_suffix"]),
    ("GT_SIGNATURE_SUFFIX", "GtSignatureSuffix", ATT["signature_suffix"]),
    ("GT_TRUSTED_ROOT", "GtTrustedRoot", ATT["trusted_root"]),
    ("GT_RECEIPT", "GtReceipt", INSTALL_CFG["receipt"]),
    ("GT_MANIFEST", "GtManifest", ARCHIVE["manifest"]),
]


@pytest.mark.parametrize(("sh_name", "ps_name", "expected"), EMBEDDED, ids=[e[0] for e in EMBEDDED])
def test_install_scripts_embed_the_values_in_targets_toml(
    sh_name: str, ps_name: str, expected: str
) -> None:
    assert sh_value(sh_name) == expected
    assert ps_value(ps_name) == expected


def test_install_sh_platform_table_matches() -> None:
    body = SH.split("gt_target_for() {", 1)[1].split("\n}\n", 1)[0]
    table: dict[str, str] = {}
    for patterns, target in re.findall(
        r"^\s+([A-Za-z0-9_/|]+)\) echo ([a-z0-9-]+) ;;$", body, re.M
    ):
        for pattern in patterns.split("|"):
            table[pattern] = target
    expected = {pair: name for name, t in CONFIG.targets.items() for pair in t.raw.get("uname", [])}
    assert table == expected


def test_install_sh_archive_names_match() -> None:
    posix = {t.ext for t in CONFIG.targets.values() if not t.is_windows}
    assert posix == {".tar.gz"}
    assert 'archive="guardtrellis-$version-$target.tar.gz"' in SH
    assert ARCHIVE["name"] == "guardtrellis-{version}-{target}{ext}"
    assert 'root="guardtrellis-$version-$target"' in SH
    assert ARCHIVE["root"] == "guardtrellis-{version}-{target}"
    assert ARCHIVE["manifest"] == "guardtrellis-manifest.json"
    assert (
        CONFIG.manifest_asset("0.3.0", "linux-x64") == "guardtrellis-0.3.0-linux-x64.manifest.json"
    )
    assert sh_value("GT_EXECUTABLE") == "guardtrellis"
    assert INSTALL_CFG["posix_root"] in SH
    assert INSTALL_CFG["posix_stable"] == "bin/guardtrellis"
    assert 'stable="$prefix/bin/$GT_EXECUTABLE"' in SH


def test_install_ps1_target_table_matches() -> None:
    table = dict(
        (name, (ext, exe))
        for name, ext, exe in re.findall(
            r"'([a-z0-9-]+)'\s*= @\{ Ext = '([^']+)'; Exe = '([^']+)' \}", PS1
        )
    )
    assert table == {name: (t.ext, t.executable) for name, t in CONFIG.targets.items()}
    windows = re.findall(r"'Windows/([A-Z0-9_]+)' \{ return '([a-z0-9-]+)' \}", PS1)
    expected = {
        (arch, name) for name, t in CONFIG.targets.items() for arch in t.raw.get("windows_arch", [])
    }
    assert set(windows) == expected
    assert "Join-Path $env:LOCALAPPDATA 'Programs\\GuardTrellis'" in PS1
    assert INSTALL_CFG["windows_root"] == "%LOCALAPPDATA%\\Programs\\GuardTrellis"
    assert INSTALL_CFG["windows_stable"] == "current\\guardtrellis.exe"


def test_version_patterns_agree() -> None:
    sh_pattern = re.search(r"grep -Eq '([^']+)'", SH)
    ps_pattern = ps_value("GtVersionPattern")
    assert sh_pattern and sh_pattern.group(1) == ps_pattern == gt_targets.VERSION_RE.pattern
    for good in ["0.3.0", "1.10.200", "0.3.0-rc.1", "0.3.0+local.2"]:
        assert gt_targets.check_version(good) == good
    for bad in ["0.3", "v0.3.0", "0.3.0/../x", "0.3.0 ", "0.3.0-", "0.3.0;id", "", "0.3.0\n"]:
        with pytest.raises(gt_targets.ReleaseError):
            gt_targets.check_version(bad)


def test_targets_table_is_complete() -> None:
    assert set(CONFIG.targets) == {
        "darwin-arm64",
        "darwin-x64",
        "linux-x64",
        "linux-arm64",
        "windows-x64",
    }
    seen_vscode = set()
    for t in CONFIG.targets.values():
        assert t.vscode_target in VSCODE_TARGETS
        assert t.vscode_target not in seen_vscode
        seen_vscode.add(t.vscode_target)
        assert set(t.raw["markers"]) == {
            "sys_platform",
            "platform_system",
            "platform_machine",
            "os_name",
        }
        assert t.raw["wheel_platforms"]
        if t.is_windows:
            assert t.ext == ".zip" and t.executable.endswith(".exe")
            assert {"windows_arch", "scoop_arch", "winget_arch"} <= set(t.raw)
        else:
            assert t.ext == ".tar.gz" and t.executable == "guardtrellis"
            assert t.raw["uname"] and len(t.raw["homebrew"]) == 2
        if t.os == "darwin":
            assert t.raw["pkg_arch"] in {"arm64", "x86_64"}
    names = CONFIG.all_archive_names("0.3.0")
    assert names["windows-x64"] == "guardtrellis-0.3.0-windows-x64.zip"
    assert names["darwin-arm64"] == "guardtrellis-0.3.0-darwin-arm64.tar.gz"
    assert len(set(names.values())) == len(names)
    assert CONFIG.download_url("0.3.0", "linux-x64") == (
        "https://github.com/guardtrellis/guardtrellis/releases/download/v0.3.0/guardtrellis-0.3.0-linux-x64.tar.gz"
    )
    identity = ATT["certificate_identity"].format(version="0.3.0")
    assert identity == (
        "https://github.com/guardtrellis/guardtrellis/.github/workflows/release-platform.yml@refs/tags/v0.3.0"
    )
    assert ATT["source_ref"].format(version="0.3.0") == "refs/tags/v0.3.0"


def test_unknown_target_is_an_error() -> None:
    with pytest.raises(gt_targets.ReleaseError, match="unknown target"):
        CONFIG.archive_name("0.3.0", "plan9-x64")


# --- SHA256SUMS parsing -------------------------------------------------------------------------

HEX = "ab" * 32


def test_parses_text_and_binary_mode() -> None:
    text = f"{HEX}  a.tar.gz\n{HEX.upper()} *b.zip\r\n\n"
    assert gt_targets.parse_sha256sums(text) == {"a.tar.gz": HEX, "b.zip": HEX}


@pytest.mark.parametrize(
    "text",
    [
        "",
        "\n\n",
        f"{HEX} a.tar.gz\n",
        f"{HEX}\ta.tar.gz\n",
        f"{HEX[:-1]}  a.tar.gz\n",
        f"{HEX}  a b.tar.gz\n",
        f"{HEX}  a.tar.gz \n",
        f"{'zz' * 32}  a.tar.gz\n",
        f"{HEX}  a.tar.gz\n{'cd' * 32}  a.tar.gz\n",
    ],
    ids=[
        "empty",
        "blank",
        "one-space",
        "tab",
        "short",
        "space-in-name",
        "trailing-space",
        "not-hex",
        "conflict",
    ],
)
def test_rejects_malformed_sums(text: str) -> None:
    with pytest.raises(gt_targets.ReleaseError):
        gt_targets.parse_sha256sums(text)


def test_round_trip_and_require() -> None:
    entries = {"b.zip": HEX, "a.tar.gz": "cd" * 32}
    text = gt_targets.format_sha256sums(entries)
    assert text.splitlines()[0].endswith("  a.tar.gz")
    assert gt_targets.parse_sha256sums(text) == entries
    assert gt_targets.require_hashes(entries, ["a.tar.gz"]) == {"a.tar.gz": "cd" * 32}
    with pytest.raises(gt_targets.ReleaseError, match="no entry for c.zip, d.zip"):
        gt_targets.require_hashes(entries, ["c.zip", "a.tar.gz", "d.zip"])
    with pytest.raises(gt_targets.ReleaseError):
        gt_targets.format_sha256sums({"x": "nothex"})
