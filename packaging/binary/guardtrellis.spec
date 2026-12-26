# PyInstaller spec for the standalone `guardtrellis` CLI (WS1.4b).
#
# One-folder mode: nothing unpacks itself on start, which matters when a host starts the
# binary once per hook event. Signing comes in Wave 4. Build from sdk/:
#
#     pyinstaller ../packaging/binary/guardtrellis.spec --distpath ../dist --workpath ../build --noconfirm
#
# The result is dist/guardtrellis/ (the executable next to _internal/). packaging/binary/
# build.py builds, smoke-tests and archives it under the names in packaging/targets.toml.
# ruff: noqa

import os
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

sdk_src = os.path.abspath(os.path.join(SPECPATH, "..", "..", "sdk", "src"))

# Keep the runtime's own notice in the manifest-checked archive. The cross-platform
# editor build may run elsewhere (the Windows distribution has additional terms).
prefix = Path(sys.base_prefix)
python_license = prefix / "lib" / ("python%d.%d" % sys.version_info[:2]) / "LICENSE.txt"
if not python_license.is_file():
    python_license = prefix / "LICENSE.txt"
if not python_license.is_file() or not python_license.read_bytes().strip():
    raise SystemExit("Cannot bundle the CPython licence from the build interpreter")

a = Analysis(
    [os.path.join(SPECPATH, "entry.py")],
    pathex=[sdk_src],
    # Host contracts and the package's public names are imported by name at run time
    # (guardtrellis.hooks.contract, PEP 562 in guardtrellis/__init__.py), so analysis
    # cannot see them; every submodule goes in.
    hiddenimports=collect_submodules("guardtrellis"),
    # decision-table.json, read by guardtrellis.policies next to its module.
    datas=collect_data_files("guardtrellis") + [(str(python_license), "licenses/cpython")],
    # readline: nothing here reads a terminal line by line, and on a runner whose Python links
    # GNU readline (GPL) it would bring libreadline.so into the binary (vscode.yml's SBOM check).
    # _uuid: the same for the runner's libuuid.so. Only the uuid module uses it, for host-based
    # identifiers nothing here makes, and uuid works without it.
    excludes=["tkinter", "unittest", "pydoc", "test", "readline", "_uuid"],
    # Modules as .pyc files under _internal/, loaded by Python's own path finder: about
    # 8 ms faster per start than PyInstaller's archive importer (docs/spec/latency.md).
    noarchive=True,
)
# PyInstaller adds run-time hooks for modules that are merely in the import graph, and runs
# them on every start, before any GuardTrellis code. None applies here, and together they
# cost a hook event about 35 ms (measured on Linux, docs/spec/latency.md):
# - pyi_rth_inspect fixes inspect.getsourcefile() for frozen code by opening
#   base_library.zip; nothing here reads source files;
# - pyi_rth_pkgutil teaches pkgutil.iter_modules() the frozen importer; nothing here lists
#   modules (hooks are imported by name);
# - pyi_rth_multiprocessing handles worker processes started by multiprocessing; nothing
#   here starts one (Guard's async path uses threads).
UNUSED_RUNTIME_HOOKS = {"pyi_rth_inspect", "pyi_rth_pkgutil", "pyi_rth_multiprocessing"}
scripts = [entry for entry in a.scripts if entry[0] not in UNUSED_RUNTIME_HOOKS]

# Windows' Universal C Runtime (ucrtbase.dll and its api-ms-win-* forwarders) is part of the OS
# from Windows 10 on, which every supported host needs, and Windows uses its own copy even when
# an app ships one. PyInstaller bundles them when it finds them on PATH; GuardTrellis has no
# right to redistribute System32's files, so they stay out (vscode.yml's licence check).
UCRT = ("api-ms-win-", "ucrtbase")
a.binaries = [b for b in a.binaries if not os.path.basename(b[0]).lower().startswith(UCRT)]

pyz = PYZ(a.pure, a.zipped_data)
exe = EXE(pyz, scripts, [], exclude_binaries=True, name="guardtrellis", console=True, upx=False)
coll = COLLECT(exe, a.binaries, a.zipfiles, a.datas, strip=False, upx=False, name="guardtrellis")
