from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]

class Settings(BaseSettings):
    app_name: str = "GHOST Engine"
    app_env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    database_path: str = str(
        Path(__import__("os").environ.get("LOCALAPPDATA", str(ROOT))) / "GHOST" / "data" / "ghost.db"
        if getattr(__import__("sys"), "frozen", False)
        else ROOT / "data" / "ghost.db"
    )
    cors_origins: str = "http://localhost:1420,http://127.0.0.1:1420,tauri://localhost,http://tauri.localhost"
    ghost_default_provider: str = "local"
    openai_api_key: str = ""
    openai_model: str = "gpt-4.1-mini"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:3b"
    request_timeout_seconds: float = 90.0

    model_config = SettingsConfigDict(env_file=ROOT / ".env", env_file_encoding="utf-8", extra="ignore")

    @property
    def allowed_origins(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

@lru_cache
def get_settings() -> Settings:
    return Settings()
