"""Structured rotating file logging with secret redaction for GHOST backend."""

import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re

LOG_FILENAME = "backend.log"
LOGGER_NAME = "ghost"
DEFAULT_MAX_BYTES = 5 * 1024 * 1024  # 5 MB
DEFAULT_BACKUP_COUNT = 3
REDACTED = "[REDACTED]"

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # OpenAI-style API keys (including sk-proj-..., sk-svcacct-..., etc.)
    (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"), REDACTED),
    # Authorization header with optional Bearer prefix
    (
        re.compile(
            r"(?i)(\bauthorization\b\s*[:=]\s*)"
            r"(?:bearer\s+)?['\"]?[^\s'\",;}\]]+['\"]?"
        ),
        rf"\1{REDACTED}",
    ),
    # Standalone Bearer tokens
    (re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{6,}"), rf"\1{REDACTED}"),
    # Explicit OPENAI_API_KEY and GHOST_API_TOKEN env-style assignments
    (
        re.compile(
            r"(?i)(\b(?:OPENAI_API_KEY|GHOST_API_TOKEN)\b\s*[:=]\s*)"
            r"['\"]?[^\s'\",;}\]]*['\"]?"
        ),
        rf"\1{REDACTED}",
    ),
    # Common secret keys in key=value, key: value, or JSON "key": "value" form
    (
        re.compile(
            r"(?i)(['\"]?\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|"
            r"id[_-]?token|client[_-]?secret|token|secret|password)\b['\"]?"
            r"\s*[:=]\s*)(?:['\"])?(?!\[REDACTED\])([^\s'\",;}\]]+)(?:['\"])?"
        ),
        rf"\1{REDACTED}",
    ),
)


def redact_secrets(text: str) -> str:
    """Redact API keys, Bearer tokens, credentials, and auth values from text."""
    result = text
    for pattern, replacement in _REDACTION_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


class SecretRedactingFilter(logging.Filter):
    """Sanitize log record messages before handlers emit them."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = redact_secrets(rendered)
        record.args = ()
        return True


class SecretRedactingFormatter(logging.Formatter):
    """Format log records (including exceptions) and redact any secrets."""

    def format(self, record: logging.LogRecord) -> str:
        formatted = super().format(record)
        return redact_secrets(formatted)


def _parse_level(level: str | int) -> int:
    if isinstance(level, int):
        return level
    candidate = str(level).strip().upper()
    resolved = logging.getLevelName(candidate)
    if isinstance(resolved, int):
        return resolved
    return logging.INFO


def configure_logging(
    log_dir: str | Path,
    level: str | int = "INFO",
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    backup_count: int = DEFAULT_BACKUP_COUNT,
    stream_stderr: bool | None = None,
) -> logging.Logger:
    """Configure the GHOST rotating file logger idempotently.

    Creates ``log_dir`` if missing and writes UTF-8 logs to ``backend.log``
    with size-based rotation. Repeated calls with the same configuration do
    not attach duplicate handlers. Passing ``stream_stderr=None`` preserves
    any existing managed stderr handler state.
    """
    target_dir = Path(log_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    log_file = (target_dir / LOG_FILENAME).resolve()
    normalized_log_file = os.path.normcase(str(log_file))
    numeric_level = _parse_level(level)

    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(numeric_level)
    logger.propagate = False

    formatter = SecretRedactingFormatter(
        fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )
    redaction_filter = SecretRedactingFilter()

    existing_file_match = False
    existing_stderr_match = False
    stale_handlers: list[logging.Handler] = []

    for handler in list(logger.handlers):
        if not getattr(handler, "_ghost_managed", False):
            continue
        if isinstance(handler, RotatingFileHandler):
            current_path = os.path.normcase(str(Path(handler.baseFilename).resolve()))
            same_config = (
                current_path == normalized_log_file
                and handler.maxBytes == max_bytes
                and handler.backupCount == backup_count
            )
            if same_config and not existing_file_match:
                handler.setLevel(numeric_level)
                handler.setFormatter(formatter)
                existing_file_match = True
            else:
                stale_handlers.append(handler)
        elif getattr(handler, "_ghost_stderr", False):
            if stream_stderr is not False and not existing_stderr_match:
                handler.setLevel(numeric_level)
                handler.setFormatter(formatter)
                existing_stderr_match = True
            else:
                stale_handlers.append(handler)

    for handler in stale_handlers:
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    if not existing_file_match:
        file_handler = RotatingFileHandler(
            filename=log_file,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
        file_handler.setLevel(numeric_level)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(redaction_filter)
        file_handler._ghost_managed = True  # type: ignore[attr-defined]
        logger.addHandler(file_handler)

    if stream_stderr is True and not existing_stderr_match:
        stream_handler = logging.StreamHandler()
        stream_handler.setLevel(numeric_level)
        stream_handler.setFormatter(formatter)
        stream_handler.addFilter(redaction_filter)
        stream_handler._ghost_managed = True  # type: ignore[attr-defined]
        stream_handler._ghost_stderr = True  # type: ignore[attr-defined]
        logger.addHandler(stream_handler)

    return logger


def get_logger(name: str = LOGGER_NAME) -> logging.Logger:
    """Return a child logger under the ``ghost`` namespace."""
    if name == LOGGER_NAME or name.startswith(f"{LOGGER_NAME}."):
        return logging.getLogger(name)
    return logging.getLogger(f"{LOGGER_NAME}.{name}")
