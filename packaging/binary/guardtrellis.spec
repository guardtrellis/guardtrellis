# PyInstaller spec for the standalone `guardtrellis` CLI (WS1.0a measurement build).
# One-folder mode: no self-extraction on each start, which matters when a host starts the
# binary once per hook event. WS1.4b owns the production build, signing comes in Wave 4.
# Build from sdk/:  pyinstaller ../packaging/binary/guardtrellis.spec --distpath ../dist
# ruff: noqa

import os

block_cipher = None
sdk_src = os.path.abspath(os.path.join(SPECPATH, "..", "..", "sdk", "src"))

a = Analysis(
    [os.path.join(SPECPATH, "entry.py")],
    pathex=[sdk_src],
    hiddenimports=[],
    excludes=["tkinter", "unittest", "pydoc", "test"],
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="guardtrellis", console=True, upx=False)
coll = COLLECT(exe, a.binaries, a.zipfiles, a.datas, strip=False, upx=False, name="guardtrellis")
