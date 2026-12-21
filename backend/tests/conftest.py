"""Pytest configuration ensuring tests never touch the user's real SQLite database."""

import gc
import os
import shutil
import sys
import tempfile
from pathlib import Path

_TEMP_DIR: str | None = None
_PREV_DATABASE_PATH: str | None = None
_PREV_HAD_DATABASE_PATH: bool = False


def pytest_configure(config) -> None:
    """Point DATABASE_PATH at a unique temporary file before test modules import app."""
    global _TEMP_DIR, _PREV_DATABASE_PATH, _PREV_HAD_DATABASE_PATH

    _PREV_HAD_DATABASE_PATH = "DATABASE_PATH" in os.environ
    _PREV_DATABASE_PATH = os.environ.get("DATABASE_PATH")
    _TEMP_DIR = tempfile.mkdtemp(prefix="ghost-pytest-")
    temp_db = str(Path(_TEMP_DIR) / "ghost-test.db")
    os.environ["DATABASE_PATH"] = temp_db

    # Defensively clear cached Settings if app.core.config was already imported.
    config_module = sys.modules.get("app.core.config")
    if config_module is not None and hasattr(config_module, "get_settings"):
        config_module.get_settings.cache_clear()


def pytest_unconfigure(config) -> None:
    """Restore environment and safely remove temporary test data on Windows."""
    global _TEMP_DIR, _PREV_DATABASE_PATH, _PREV_HAD_DATABASE_PATH

    config_module = sys.modules.get("app.core.config")
    if config_module is not None and hasattr(config_module, "get_settings"):
        config_module.get_settings.cache_clear()

    if _PREV_HAD_DATABASE_PATH and _PREV_DATABASE_PATH is not None:
        os.environ["DATABASE_PATH"] = _PREV_DATABASE_PATH
    else:
        os.environ.pop("DATABASE_PATH", None)

    gc.collect()
    if _TEMP_DIR is not None:
        shutil.rmtree(_TEMP_DIR, ignore_errors=True)
        _TEMP_DIR = None
