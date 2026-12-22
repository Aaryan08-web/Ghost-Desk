"""Validation, persistence, and runtime resolution for non-secret app settings."""

from pathlib import Path
import re
from urllib.parse import urlparse

from app.core.config import (
    MAX_OLLAMA_NUM_CTX,
    MIN_OLLAMA_NUM_CTX,
    Settings,
    get_settings,
    validate_ollama_keep_alive,
)
from app.core.credentials import (
    CredentialStore,
    CredentialStoreError,
    OPENAI_API_KEY_TARGET,
    get_credential_store,
)
from app.core.database import connect

ALLOWED_PROVIDERS = ("local", "cloud")
MAX_MODEL_NAME_LENGTH = 128
MAX_API_KEY_LENGTH = 512
_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")

SETTING_DEFAULT_PROVIDER = "default_provider"
SETTING_OLLAMA_BASE_URL = "ollama_base_url"
SETTING_OLLAMA_MODEL = "ollama_model"
SETTING_OLLAMA_NUM_CTX = "ollama_num_ctx"
SETTING_OLLAMA_KEEP_ALIVE = "ollama_keep_alive"
SETTING_OPENAI_BASE_URL = "openai_base_url"
SETTING_OPENAI_MODEL = "openai_model"

ALLOWED_SETTING_KEYS = frozenset(
    {
        SETTING_DEFAULT_PROVIDER,
        SETTING_OLLAMA_BASE_URL,
        SETTING_OLLAMA_MODEL,
        SETTING_OLLAMA_NUM_CTX,
        SETTING_OLLAMA_KEEP_ALIVE,
        SETTING_OPENAI_BASE_URL,
        SETTING_OPENAI_MODEL,
    }
)


def validate_provider(value: str) -> str:
    cleaned = value.strip().lower()
    if cleaned not in ALLOWED_PROVIDERS:
        raise ValueError("Default provider must be 'local' or 'cloud'.")
    return cleaned


def _validate_http_base_url(value: str, label: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{label} must not be empty.")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"{label} must start with http:// or https://.")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError(f"{label} must include a valid host.")
    if parsed.username or parsed.password:
        raise ValueError(f"{label} must not contain embedded credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError(f"{label} must not contain query parameters or fragments.")
    return cleaned.rstrip("/")


def validate_ollama_base_url(value: str) -> str:
    return _validate_http_base_url(value, "Ollama base URL")


def validate_openai_base_url(value: str) -> str:
    return _validate_http_base_url(value, "OpenAI-compatible base URL")


def validate_ollama_num_ctx(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("Context window must be an integer.")
    if value < MIN_OLLAMA_NUM_CTX or value > MAX_OLLAMA_NUM_CTX:
        raise ValueError(
            f"Context window must be between {MIN_OLLAMA_NUM_CTX} and {MAX_OLLAMA_NUM_CTX} tokens."
        )
    return value


def validate_model_name(value: str, field_label: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_label} must not be empty.")
    if len(cleaned) > MAX_MODEL_NAME_LENGTH:
        raise ValueError(f"{field_label} must be at most {MAX_MODEL_NAME_LENGTH} characters.")
    if not _MODEL_NAME_RE.match(cleaned):
        raise ValueError(
            f"{field_label} may only contain letters, digits, '.', '_', '-', ':', and '/'."
        )
    return cleaned


def validate_api_key(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("API key must not be empty.")
    if len(cleaned) > MAX_API_KEY_LENGTH:
        raise ValueError(f"API key must be at most {MAX_API_KEY_LENGTH} characters.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("API key must not contain whitespace.")
    return cleaned


def get_saved_preferences(db_path: Path | str | None = None) -> dict[str, str]:
    with connect(db_path) as db:
        table = db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='app_settings'"
        ).fetchone()
        if table is None:
            return {}
        rows = db.execute("SELECT key, value FROM app_settings").fetchall()
    return {
        str(row["key"]): str(row["value"])
        for row in rows
        if str(row["key"]) in ALLOWED_SETTING_KEYS
    }


def update_saved_preferences(
    updates: dict[str, str],
    db_path: Path | str | None = None,
) -> dict[str, str]:
    filtered = {k: v for k, v in updates.items() if k in ALLOWED_SETTING_KEYS}
    if not filtered:
        return get_saved_preferences(db_path)
    with connect(db_path) as db:
        for key, value in filtered.items():
            db.execute(
                """INSERT INTO app_settings (key, value, updated_at)
                VALUES (?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = CURRENT_TIMESTAMP""",
                (key, value),
            )
        db.commit()
    return get_saved_preferences(db_path)


def reset_saved_preferences(db_path: Path | str | None = None) -> None:
    with connect(db_path) as db:
        db.execute("DELETE FROM app_settings")
        db.commit()


def resolve_openai_credential_state(
    base_settings: Settings,
    credential_store: CredentialStore | None = None,
) -> tuple[str, str, bool]:
    """Return ``(effective_key, source, storage_available)``.

    ``source`` is one of ``'credential_manager'``, ``'env'``, or ``'none'``.
    """
    store = get_credential_store() if credential_store is None else credential_store
    available = store.is_available()
    if available:
        try:
            stored = store.get_secret(OPENAI_API_KEY_TARGET)
            if stored:
                return stored, "credential_manager", True
        except CredentialStoreError:
            available = False
    if base_settings.openai_api_key:
        return base_settings.openai_api_key, "env", available
    return "", "none", available


def load_effective_settings(
    base: Settings | None = None,
    *,
    db_path: Path | str | None = None,
    credential_store: CredentialStore | None = None,
) -> Settings:
    """Merge environment defaults, SQLite non-secret preferences, and OS-stored API key."""
    base_settings = get_settings() if base is None else base
    prefs = get_saved_preferences(db_path)
    api_key, _, _ = resolve_openai_credential_state(
        base_settings,
        credential_store=credential_store,
    )

    updates: dict[str, object] = {"openai_api_key": api_key}
    if SETTING_DEFAULT_PROVIDER in prefs:
        updates["ghost_default_provider"] = prefs[SETTING_DEFAULT_PROVIDER]
    if SETTING_OLLAMA_BASE_URL in prefs:
        updates["ollama_base_url"] = prefs[SETTING_OLLAMA_BASE_URL]
    if SETTING_OLLAMA_MODEL in prefs:
        updates["ollama_model"] = prefs[SETTING_OLLAMA_MODEL]
    if SETTING_OLLAMA_NUM_CTX in prefs:
        try:
            updates["ollama_num_ctx"] = validate_ollama_num_ctx(int(prefs[SETTING_OLLAMA_NUM_CTX]))
        except ValueError:
            pass
    if SETTING_OLLAMA_KEEP_ALIVE in prefs:
        try:
            updates["ollama_keep_alive"] = validate_ollama_keep_alive(prefs[SETTING_OLLAMA_KEEP_ALIVE])
        except ValueError:
            pass
    if SETTING_OPENAI_BASE_URL in prefs:
        updates["openai_base_url"] = prefs[SETTING_OPENAI_BASE_URL]
    if SETTING_OPENAI_MODEL in prefs:
        updates["openai_model"] = prefs[SETTING_OPENAI_MODEL]
    return base_settings.model_copy(update=updates)


def build_public_settings_snapshot(
    base: Settings | None = None,
    *,
    db_path: Path | str | None = None,
    credential_store: CredentialStore | None = None,
) -> dict:
    """Return safe, non-secret settings metadata suitable for the frontend."""
    base_settings = get_settings() if base is None else base
    effective = load_effective_settings(
        base_settings,
        db_path=db_path,
        credential_store=credential_store,
    )
    _, key_source, storage_available = resolve_openai_credential_state(
        base_settings,
        credential_store=credential_store,
    )
    return {
        "default_provider": effective.ghost_default_provider,
        "ollama_base_url": effective.ollama_base_url,
        "ollama_model": effective.ollama_model,
        "ollama_num_ctx": effective.ollama_num_ctx,
        "ollama_keep_alive": effective.ollama_keep_alive,
        "openai_base_url": effective.openai_base_url,
        "openai_model": effective.openai_model,
        "cloud_configured": bool(effective.openai_api_key),
        "cloud_key_source": key_source,
        "credential_storage_available": storage_available,
        "available_providers": list(ALLOWED_PROVIDERS),
        "defaults": {
            "default_provider": base_settings.ghost_default_provider,
            "ollama_base_url": base_settings.ollama_base_url,
            "ollama_model": base_settings.ollama_model,
            "ollama_num_ctx": base_settings.ollama_num_ctx,
            "ollama_keep_alive": base_settings.ollama_keep_alive,
            "openai_base_url": base_settings.openai_base_url,
            "openai_model": base_settings.openai_model,
        },
    }
