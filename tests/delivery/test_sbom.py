"""packaging/sbom/gt_sbom.py: CycloneDX SBOMs from uv.lock and npm (WS1.5)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import _schemas
import gt_targets
import pytest
from _release import CONFIG, PACKAGING, ROOT, build_release

sys.path.insert(0, str(PACKAGING / "sbom"))
import gt_sbom  # noqa: E402

LOCK = ROOT / "sdk" / "uv.lock"
VERSION = "0.3.0"
RUNTIME = {
    "attrs",
    "jsonschema",
    "jsonschema-specifications",
    "referencing",
    "rpds-py",
    "typing-extensions",
}
ENV = gt_sbom.marker_env("linux-x64", "3.12.8")
assert ENV is not None


# --- markers -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("marker", "expected"),
    [
        ("python_full_version < '3.13'", True),
        ("python_full_version >= '3.13'", False),
        ("python_version == '3.12'", True),
        ("python_version ~= '3.10'", True),
        ("python_full_version ~= '3.12.1'", True),
        ("python_full_version ~= '3.11.1'", False),
        ("'3.12' == python_version", True),
        ("sys_platform == 'linux'", True),
        ("sys_platform == 'win32' or sys_platform == 'darwin'", False),
        ("sys_platform != 'win32' and platform_machine == 'x86_64'", True),
        (
            "(sys_platform == 'win32' or platform_machine == 'x86_64') and python_version < '3.13'",
            True,
        ),
        ("sys_platform == 'emscripten' and python_full_version >= '3.14'", False),
        ("platform_python_implementation != 'PyPy'", True),
        ("implementation_name == 'cpython'", True),
        ("'linux' in sys_platform", True),
        ("'win' not in sys_platform", True),
        ("extra == 'fastapi'", False),
        ('os_name == "posix"', True),
    ],
)
def test_marker_evaluation(marker: str, expected: bool) -> None:
    assert gt_sbom.evaluate_marker(marker, ENV) is expected


@pytest.mark.parametrize(
    "marker",
    [
        "platform_release >= '5.0'",
        "sys_platform ==",
        "sys_platform = 'linux'",
        "(sys_platform == 'linux'",
        "python_version < 'abc'",
    ],
)
def test_undecidable_markers_raise(marker: str) -> None:
    with pytest.raises(gt_sbom.MarkerError):
        gt_sbom.evaluate_marker(marker, ENV)


# --- the lock closure ----------------------------------------------------------------------------


@pytest.mark.parametrize("target", list(CONFIG.targets))
def test_runtime_closure_per_target(target: str) -> None:
    top, nodes = gt_sbom.lock_closure(LOCK, "guardtrellis", target, "3.12.8")
    assert top.name == "guardtrellis"
    assert {n.name for n in nodes} == RUNTIME
    assert all(n.marker is None for n in nodes), "every marker is decided for a known target"
    assert sorted(top.depends_on) == [
        "pkg:pypi/jsonschema@" + _v("jsonschema"),
        "pkg:pypi/referencing@" + _v("referencing"),
    ]


def _v(name: str) -> str:
    import tomllib

    with LOCK.open("rb") as handle:
        return next(p["version"] for p in tomllib.load(handle)["package"] if p["name"] == name)


def test_marker_drops_typing_extensions_on_313() -> None:
    _, nodes = gt_sbom.lock_closure(LOCK, "guardtrellis", "linux-x64", "3.13.1")
    assert {n.name for n in nodes} == RUNTIME - {"typing-extensions"}


def test_any_platform_keeps_markers_as_properties() -> None:
    _, nodes = gt_sbom.lock_closure(LOCK, "guardtrellis", None, "3.12")
    typing = next(n for n in nodes if n.name == "typing-extensions")
    assert typing.marker == "python_full_version < '3.13'"
    rpds = next(n for n in nodes if n.name == "rpds-py")
    assert rpds.wheel is None and "platform-dependent" in (rpds.wheel_note or "")


@pytest.mark.parametrize(
    ("target", "fragment"),
    [
        ("linux-x64", "manylinux_2_17_x86_64"),
        ("linux-arm64", "manylinux_2_17_aarch64"),
        ("darwin-arm64", "macosx_11_0_arm64"),
        ("darwin-x64", "macosx_10_12_x86_64"),
        ("windows-x64", "win_amd64"),
    ],
)
def test_picks_the_platform_wheel(target: str, fragment: str) -> None:
    _, nodes = gt_sbom.lock_closure(LOCK, "guardtrellis", target, "3.12.8")
    rpds = next(n for n in nodes if n.name == "rpds-py")
    assert rpds.wheel is not None
    filename = rpds.wheel["url"].rsplit("/", 1)[1]
    assert "-cp312-cp312-" in filename and fragment in filename
    pure = next(n for n in nodes if n.name == "jsonschema")
    assert pure.wheel is not None and pure.wheel["url"].endswith("-py3-none-any.whl")


def _lock(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "uv.lock"
    path.write_text("version = 1\nrevision = 3\n" + text)
    return path


def test_undecidable_marker_keeps_the_package(tmp_path: Path) -> None:
    lock = _lock(
        tmp_path,
        """
[[package]]
name = "app"
version = "1.0.0"
source = { editable = "." }
dependencies = [{ name = "odd", marker = "platform_release >= '5'" }]

[[package]]
name = "odd"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }
""",
    )
    _, nodes = gt_sbom.lock_closure(lock, "app", "linux-x64", "3.12")
    assert [(n.name, n.marker) for n in nodes] == [("odd", "platform_release >= '5'")]


def test_ambiguous_lock_fails_closed(tmp_path: Path) -> None:
    lock = _lock(
        tmp_path,
        """
[[package]]
name = "app"
version = "1.0.0"
source = { editable = "." }
dependencies = [{ name = "dup" }]

[[package]]
name = "dup"
version = "1.0.0"

[[package]]
name = "dup"
version = "2.0.0"
""",
    )
    with pytest.raises(gt_targets.ReleaseError, match="2 matches for dup"):
        gt_sbom.lock_closure(lock, "app", "linux-x64", "3.12")


# --- documents -----------------------------------------------------------------------------------


@pytest.fixture
def archive(tmp_path: Path) -> Path:
    return build_release(tmp_path / "rel", VERSION, ["linux-x64"]).archive("linux-x64")


def test_binary_sbom(archive: Path, monkeypatch: pytest.MonkeyPatch, schema_dir: Path) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1796230000")
    doc = gt_sbom.python_sbom(
        LOCK, archive, VERSION, target="linux-x64", python="3.12.8", pyinstaller=True
    )
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5"
    main = doc["metadata"]["component"]
    assert main["name"] == "guardtrellis" and main["version"] == VERSION
    assert main["hashes"] == [{"alg": "SHA-256", "content": gt_targets.sha256_file(archive)}]
    assert {"name": "guardtrellis:target", "value": "linux-x64"} in main["properties"]
    names = {c["name"] for c in doc["components"]}
    # CPython's extension modules link these into every build (review 2, N10).
    in_cpython = {item.name for item in gt_sbom.NATIVE if item.in_cpython}
    assert in_cpython == {"openssl", "libffi", "zlib", "expat", "mpdecimal", "bzip2", "xz"}
    assert names == RUNTIME | {"cpython", "pyinstaller"} | in_cpython
    for component in doc["components"]:
        if component["name"] in RUNTIME:
            assert component["purl"].startswith("pkg:pypi/")
            assert len(component["hashes"][0]["content"]) == 64
    refs = {c["bom-ref"] for c in doc["components"]} | {main["bom-ref"]}
    for entry in doc["dependencies"]:
        assert entry["ref"] in refs and set(entry["dependsOn"]) <= refs
    assert doc["metadata"]["timestamp"] == "2026-12-02T16:46:40Z"
    again = gt_sbom.python_sbom(
        LOCK, archive, VERSION, target="linux-x64", python="3.12.8", pyinstaller=True
    )
    assert again == doc, "same inputs, same SBOM"
    errors = sorted(_schemas.cyclonedx_validator(schema_dir).iter_errors(doc), key=str)
    assert errors == []


def make_build(root: Path, *natives: str) -> Path:
    """A one-folder build's _internal/ with the given top-level native files."""
    internal = root / "_internal"
    (internal / "rpds").mkdir(parents=True)
    (internal / "lib-dynload").mkdir()
    (internal / "rpds" / "rpds.cpython-312-x86_64-linux-gnu.so").write_bytes(b"\x7fELF")
    (internal / "lib-dynload" / "_ssl.cpython-312-x86_64-linux-gnu.so").write_bytes(b"\x7fELF")
    (internal / "libpython3.12.so.1.0").write_bytes(b"\x7fELF")
    (internal / "_hashlib.pyd").write_bytes(b"MZ")
    (root / "guardtrellis").write_bytes(b"\x7fELF")
    for name in natives:
        (internal / name).write_bytes(b"\x7fELF")
    return root


def test_native_libraries_a_build_carries_are_components_with_licences(
    archive: Path, tmp_path: Path, schema_dir: Path
) -> None:
    """Review 2, N10: native libraries PyInstaller collects next to CPython (OpenSSL,
    libffi, libgcc_s, the MSVC runtime...) are listed, each with a licence the notices use."""
    build = make_build(tmp_path / "build", "libgcc_s.so.1", "libcrypto.so.3", "libzstd.so.1", "VCRUNTIME140.dll")
    assert gt_sbom.native_libraries(build) == {
        "libgcc": ["libgcc_s.so.1"],
        "msvc-runtime": ["VCRUNTIME140.dll"],
        "openssl": ["libcrypto.so.3"],
        "zstd": ["libzstd.so.1"],
    }
    doc = gt_sbom.python_sbom(
        LOCK, archive, VERSION, target="linux-x64", python="3.12.8", pyinstaller=True,
        build=build,
    )  # fmt: skip
    native = {c["name"]: c for c in doc["components"] if c["purl"].startswith("pkg:generic/")}
    assert {"libgcc", "msvc-runtime", "openssl", "cpython"} <= set(native)
    assert native["libgcc"]["licenses"] == [
        {"expression": "GPL-3.0-or-later WITH GCC-exception-3.1"}
    ]
    assert {"name": "guardtrellis:files", "value": "libgcc_s.so.1"} in native["libgcc"][
        "properties"
    ]
    assert sorted(_schemas.cyclonedx_validator(schema_dir).iter_errors(doc), key=str) == []
    licences = PACKAGING / "sbom" / "licenses"
    for item in gt_sbom.NATIVE:
        assert (licences / f"{item.name}.txt").stat().st_size > 100, item.name


@pytest.mark.parametrize("unknown", ["libstdc++.so.6", "libuuid.so.1", "mystery.dll"])
def test_a_native_library_without_a_licence_entry_fails_the_sbom(
    tmp_path: Path, unknown: str
) -> None:
    build = make_build(tmp_path / "build", unknown)
    with pytest.raises(gt_sbom.ReleaseError, match="licence"):
        gt_sbom.native_libraries(build)


def test_wheel_sbom_validates(tmp_path: Path, schema_dir: Path) -> None:
    wheel = tmp_path / f"guardtrellis-{VERSION}-py3-none-any.whl"
    wheel.write_bytes(b"pretend wheel")
    doc = gt_sbom.python_sbom(LOCK, wheel, VERSION)
    assert doc["metadata"]["component"]["purl"] == f"pkg:pypi/guardtrellis@{VERSION}"
    typing = next(c for c in doc["components"] if c["name"] == "typing-extensions")
    assert {"name": "guardtrellis:marker", "value": "python_full_version < '3.13'"} in typing[
        "properties"
    ]
    assert not any(c["name"] in ("cpython", "pyinstaller") for c in doc["components"])
    assert sorted(_schemas.cyclonedx_validator(schema_dir).iter_errors(doc), key=str) == []


def test_schema_check_catches_a_broken_sbom(archive: Path, schema_dir: Path) -> None:
    doc = gt_sbom.python_sbom(
        LOCK, archive, VERSION, target="linux-x64", python="3.12.8", pyinstaller=True
    )
    doc["components"][0]["hashes"] = [{"alg": "SHA-999", "content": "x"}]
    assert list(_schemas.cyclonedx_validator(schema_dir).iter_errors(doc))


def test_vsix_sbom_nests_the_binary(archive: Path, tmp_path: Path, schema_dir: Path) -> None:
    binary_doc = gt_sbom.python_sbom(
        LOCK, archive, VERSION, target="linux-x64", python="3.12.8", pyinstaller=True
    )
    npm = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {
                "bom-ref": "ext@0.3.0",
                "type": "library",
                "name": "ext",
                "version": "0.3.0",
            }
        },
        "components": [
            {"bom-ref": "left-pad@1.3.0", "type": "library", "name": "left-pad", "version": "1.3.0"}
        ],
        "dependencies": [
            {"ref": "ext@0.3.0", "dependsOn": ["left-pad@1.3.0"]},
            {"ref": "left-pad@1.3.0", "dependsOn": []},
        ],
    }
    vsix = tmp_path / "ext-linux-x64-0.3.0.vsix"
    vsix.write_bytes(b"pretend vsix")
    doc = gt_sbom.vsix_sbom(npm, vsix, VERSION, "linux-x64", "ab" * 32, binary_doc)
    assert doc["metadata"]["component"]["hashes"][0]["content"] == gt_targets.sha256_file(vsix)
    binary = next(c for c in doc["components"] if c["bom-ref"] == "guardtrellis-binary@0.3.0")
    assert binary["hashes"][0]["content"] == "ab" * 32
    in_cpython = {item.name for item in gt_sbom.NATIVE if item.in_cpython}
    assert {c["name"] for c in binary["components"]} == RUNTIME | {
        "cpython",
        "pyinstaller",
    } | in_cpython
    root = next(d for d in doc["dependencies"] if d["ref"] == "ext@0.3.0")
    assert root["dependsOn"] == ["left-pad@1.3.0", "guardtrellis-binary@0.3.0"]
    assert sorted(_schemas.cyclonedx_validator(schema_dir).iter_errors(doc), key=str) == []
    with pytest.raises(gt_targets.ReleaseError):
        gt_sbom.vsix_sbom(npm, vsix, VERSION, "linux-x64", "not-hex")


def test_cli_writes_next_to_the_artifact(archive: Path) -> None:
    code = gt_sbom.main(
        ["binary", "--lock", str(LOCK), "--target", "linux-x64", "--python", "3.12.8",
         "--version", VERSION, "--artifact", str(archive)]
    )  # fmt: skip
    assert code == 0
    out = archive.with_name(archive.name + CONFIG.section("archive")["sbom_suffix"])
    assert json.loads(out.read_text())["metadata"]["component"]["version"] == VERSION
    assert (
        gt_sbom.main(
            [
                "binary",
                "--lock",
                str(LOCK),
                "--target",
                "plan9-x64",
                "--version",
                VERSION,
                "--artifact",
                str(archive),
            ]
        )
        == 1
    )


def test_extras_reached_after_a_plain_visit_are_added(tmp_path: Path) -> None:
    """Review 1: B reached first plainly, then as B[x], must still bring x's dependencies."""
    lock = _lock(
        tmp_path,
        """
[[package]]
name = "app"
version = "1.0.0"
source = { editable = "." }
dependencies = [{ name = "a" }, { name = "b", extra = ["x"] }]

[package.optional-dependencies]
cli = [{ name = "c" }]

[[package]]
name = "a"
version = "1.0.0"
dependencies = [{ name = "b" }]

[[package]]
name = "b"
version = "1.0.0"

[package.optional-dependencies]
x = [{ name = "d" }]

[[package]]
name = "c"
version = "1.0.0"

[[package]]
name = "d"
version = "1.0.0"
""",
    )
    top, nodes = gt_sbom.lock_closure(lock, "app", "linux-x64", "3.12")
    assert {n.name for n in nodes} == {"a", "b", "d"}
    b = next(n for n in nodes if n.name == "b")
    assert b.depends_on == ["pkg:pypi/d@1.0.0"]
    _, with_cli = gt_sbom.lock_closure(lock, "app", "linux-x64", "3.12", extras=["cli"])
    assert {n.name for n in with_cli} == {"a", "b", "c", "d"}


def test_cli_extra_flag(tmp_path: Path, archive: Path) -> None:
    out = tmp_path / "sbom.json"
    args = ["--version", VERSION, "--artifact", str(archive), "--out", str(out)]
    assert gt_sbom.main(["python", "--lock", str(LOCK), "--extra", "openai", *args]) == 0
    names = {c["name"] for c in json.loads(out.read_text())["components"]}
    assert "openai" in names


def test_only_the_python_package_may_be_a_release_candidate(tmp_path):
    artifact = tmp_path / f"guardtrellis-{VERSION}rc1-py3-none-any.whl"
    artifact.write_bytes(b"wheel")
    made = gt_sbom.python_sbom(LOCK, artifact, f"{VERSION}rc1")
    assert made["metadata"]["component"]["version"] == f"{VERSION}rc1"
    with pytest.raises(gt_sbom.ReleaseError, match="not a release version"):
        gt_sbom.python_sbom(LOCK, artifact, f"{VERSION}rc1", target="linux-x64", python="3.12.8")
