"""Runtime configuration and path resolution for GHOST backend."""

from dataclasses import dataclass
from functools import lru_cache
import os
from pathlib import Path
import sys
from typing import Mapping

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]
APP_DATA_DIR_NAME = "GHOST"


@dataclass(frozen=True)
class RuntimePaths:
    """Resolved filesystem paths for runtime config, persistence, and logs."""

    env_file: Path
    database_path: Path
    log_dir: Path


def _resolve_app_data_root(
    env: Mapping[str, str],
    home: Path | None = None,
) -> Path:
    """Resolve the persistent per-user GHOST directory without side effects.

    Uses ``LOCALAPPDATA`` when set and non-blank. When ``LOCALAPPDATA`` is
    missing or blank, falls back to ``<home>/AppData/Local/GHOST`` on Windows
    (or ``<home>/.local/share/GHOST`` on POSIX).
    """
    local_app_data = (env.get("LOCALAPPDATA") or "").strip()
    if local_app_data:
        return Path(local_app_data) / APP_DATA_DIR_NAME

    base_home = home if home is not None else Path.home()
    if os.name == "nt":
        return base_home / "AppData" / "Local" / APP_DATA_DIR_NAME
    return base_home / ".local" / "share" / APP_DATA_DIR_NAME


def resolve_runtime_paths(
    *,
    frozen: bool | None = None,
    env: Mapping[str, str] | None = None,
    root: Path | None = None,
    home: Path | None = None,
) -> RuntimePaths:
    """Resolve backend runtime paths purely, without creating directories.

    Development mode:
        - ``.env``: ``backend/.env``
        - database: ``backend/data/ghost.db``
        - logs: ``%LOCALAPPDATA%\\GHOST\\logs\\``

    Frozen (PyInstaller) mode:
        - ``.env``: ``%LOCALAPPDATA%\\GHOST\\.env``
        - database: ``%LOCALAPPDATA%\\GHOST\\data\\ghost.db``
        - logs: ``%LOCALAPPDATA%\\GHOST\\logs\\``

    Explicit ``DATABASE_PATH`` and ``LOG_DIR`` environment variables override
    the default database and log paths in both modes.
    """
    active_env = os.environ if env is None else env
    is_frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
    project_root = ROOT if root is None else root
    app_data_root = _resolve_app_data_root(active_env, home=home)

    if is_frozen:
        env_file = app_data_root / ".env"
        default_database_path = app_data_root / "data" / "ghost.db"
    else:
        env_file = project_root / ".env"
        default_database_path = project_root / "data" / "ghost.db"

    default_log_dir = app_data_root / "logs"

    db_override = (active_env.get("DATABASE_PATH") or "").strip()
    log_override = (active_env.get("LOG_DIR") or "").strip()

    return RuntimePaths(
        env_file=env_file,
        database_path=Path(db_override) if db_override else default_database_path,
        log_dir=Path(log_override) if log_override else default_log_dir,
    )


class Settings(BaseSettings):
    app_name: str = "GHOST Engine"
    app_env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    database_path: str = Field(
        default_factory=lambda: str(resolve_runtime_paths().database_path)
    )
    log_dir: str = Field(
        default_factory=lambda: str(resolve_runtime_paths().log_dir)
    )
    log_level: str = "INFO"
    ghost_instance_id: str | None = None
    ghost_api_token: str | None = None
    allowed_hosts_config: str = "127.0.0.1,localhost"
    cors_origins: str = (
        "http://localhost:1420,http://127.0.0.1:1420,"
        "tauri://localhost,http://tauri.localhost"
    )
    ghost_default_provider: str = "local"
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    openai_model: str = "gpt-4.1-mini"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:3b"
    connect_timeout_seconds: float = Field(default=10.0, gt=0.0, le=60.0)
    request_timeout_seconds: float = Field(default=90.0, gt=0.0, le=600.0)

    model_config = SettingsConfigDict(
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @field_validator("ghost_instance_id", "ghost_api_token", mode="before")
    @classmethod
    def _normalize_optional_text(cls, value: object) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        return text if text else None

    @property
    def allowed_hosts(self) -> list[str]:
        return [
            host.strip()
            for host in self.allowed_hosts_config.split(",")
            if host.strip()
        ]

    @property
    def allowed_origins(self) -> list[str]:
        return [
            origin.strip()
            for origin in self.cors_origins.split(",")
            if origin.strip()
        ]


@lru_cache
def get_settings() -> Settings:
    paths = resolve_runtime_paths()
    return Settings(_env_file=paths.env_file)
