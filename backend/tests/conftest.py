"""Pytest configuration ensuring tests never touch real GHOST database or logs."""

import gc
import logging
import os
import secrets
import shutil
import sys
import tempfile
from pathlib import Path

_TEMP_DIR: str | None = None
_PREV_DATABASE_PATH: str | None = None
_PREV_HAD_DATABASE_PATH: bool = False
_PREV_LOG_DIR: str | None = None
_PREV_HAD_LOG_DIR: bool = False
_PREV_API_TOKEN: str | None = None
_PREV_HAD_API_TOKEN: bool = False


def _close_ghost_log_handlers() -> None:
    logger = logging.getLogger("ghost")
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass


def _clear_settings_cache() -> None:
    config_module = sys.modules.get("app.core.config")
    if config_module is not None and hasattr(config_module, "get_settings"):
        config_module.get_settings.cache_clear()


def pytest_configure(config) -> None:
    """Redirect DATABASE_PATH, LOG_DIR, and set ephemeral GHOST_API_TOKEN before imports."""
    global _TEMP_DIR
    global _PREV_DATABASE_PATH, _PREV_HAD_DATABASE_PATH
    global _PREV_LOG_DIR, _PREV_HAD_LOG_DIR
    global _PREV_API_TOKEN, _PREV_HAD_API_TOKEN

    _PREV_HAD_DATABASE_PATH = "DATABASE_PATH" in os.environ
    _PREV_DATABASE_PATH = os.environ.get("DATABASE_PATH")
    _PREV_HAD_LOG_DIR = "LOG_DIR" in os.environ
    _PREV_LOG_DIR = os.environ.get("LOG_DIR")
    _PREV_HAD_API_TOKEN = "GHOST_API_TOKEN" in os.environ
    _PREV_API_TOKEN = os.environ.get("GHOST_API_TOKEN")

    _TEMP_DIR = tempfile.mkdtemp(prefix="ghost-pytest-")
    temp_root = Path(_TEMP_DIR)
    os.environ["DATABASE_PATH"] = str(temp_root / "ghost-test.db")
    os.environ["LOG_DIR"] = str(temp_root / "logs")
    os.environ["GHOST_API_TOKEN"] = secrets.token_hex(32)

    _clear_settings_cache()


def pytest_unconfigure(config) -> None:
    """Restore environment, close log handles, and safely remove temp data on Windows."""
    global _TEMP_DIR
    global _PREV_DATABASE_PATH, _PREV_HAD_DATABASE_PATH
    global _PREV_LOG_DIR, _PREV_HAD_LOG_DIR
    global _PREV_API_TOKEN, _PREV_HAD_API_TOKEN

    _close_ghost_log_handlers()
    _clear_settings_cache()

    if _PREV_HAD_DATABASE_PATH and _PREV_DATABASE_PATH is not None:
        os.environ["DATABASE_PATH"] = _PREV_DATABASE_PATH
    else:
        os.environ.pop("DATABASE_PATH", None)

    if _PREV_HAD_LOG_DIR and _PREV_LOG_DIR is not None:
        os.environ["LOG_DIR"] = _PREV_LOG_DIR
    else:
        os.environ.pop("LOG_DIR", None)

    if _PREV_HAD_API_TOKEN and _PREV_API_TOKEN is not None:
        os.environ["GHOST_API_TOKEN"] = _PREV_API_TOKEN
    else:
        os.environ.pop("GHOST_API_TOKEN", None)

    gc.collect()
    if _TEMP_DIR is not None:
        shutil.rmtree(_TEMP_DIR, ignore_errors=True)
        _TEMP_DIR = None
