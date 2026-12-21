# -*- mode: python ; coding: utf-8 -*-
"""Deterministic PyInstaller spec for the GHOST backend runner (ghost-backend.exe).

IMPORTANT: Keep console=True. Windows --noconsole/--windowed builds set
sys.stdin/stdout/stderr to None, which breaks the --shutdown-on-stdin protocol.
The Rust parent process spawns ghost-backend.exe with CREATE_NO_WINDOW and
explicit standard handles so no console window appears at runtime.
"""

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

datas = []
binaries = []
hiddenimports = []

# Application package modules (imported cleanly from run_server.py).
hiddenimports += collect_submodules("app")

# Dynamic runtime imports used by FastAPI/Starlette/Uvicorn/Pydantic/HTTPX/OpenAI.
for pkg in (
    "uvicorn",
    "fastapi",
    "starlette",
    "pydantic_settings",
    "httpx",
    "httpcore",
    "anyio",
    "openai",
):
    hiddenimports += collect_submodules(pkg)

for pkg in ("certifi", "pydantic_settings", "uvicorn", "fastapi"):
    datas += collect_data_files(pkg)

a = Analysis(
    ["run_server.py"],
    pathex=["."],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="ghost-backend",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
