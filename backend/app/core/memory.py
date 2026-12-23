"""User-controlled local persistent memory foundation (GHOST M8.1).

Design guarantees:
- Strictly local SQLite persistence scoped by authenticated ``principal_id``.
- Explicit user-initiated CRUD only (``source = 'user_manual'``).
- Rejects obvious credentials, API keys, access tokens, and private keys
  without rejecting ordinary technical notes.
- Never logs memory content and never writes raw memory content to audit events.
- Integrates atomically with GHOST's append-only hash-chained audit trail inside
  the same SQLite ``BEGIN IMMEDIATE`` transaction.
- Memory is context, never authority: it cannot grant permissions, bypass
  approvals, or override emergency stop.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import hashlib
from pathlib import Path
import re
import secrets
import sqlite3
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.core.database import (
    DEFAULT_BUSY_TIMEOUT_MS,
    DEFAULT_CONNECT_TIMEOUT_SECONDS,
    _open_connection,
    _resolve_db_path,
)
from app.tools.audit import AuditEventType, append_audit_event_in_tx

MEMORY_ID_BYTES = 16
MAX_MEMORY_KEY_LENGTH = 120
MAX_MEMORY_CONTENT_LENGTH = 4000
MAX_SEARCH_QUERY_LENGTH = 200
MAX_LIST_LIMIT = 500


class MemoryCategory(str, Enum):
    """Allowed user-controlled memory categories."""

    USER_PREFERENCE = "user_preference"
    PERSONAL_CONTEXT = "personal_context"
    PROJECT_CONTEXT = "project_context"
    WORKFLOW_PREFERENCE = "workflow_preference"
    TECHNICAL_CONTEXT = "technical_context"


class MemoryError(Exception):
    """Base error for memory operations with sanitized messages."""


class MemoryNotFoundError(MemoryError):
    """Raised when a memory does not exist for the authenticated principal."""


class MemoryDuplicateError(MemoryError):
    """Raised when a memory with the same (principal, category, key) exists."""


class MemoryValidationError(MemoryError):
    """Raised when memory input fails validation or contains credential material."""


# Targeted secret patterns designed to avoid false positives on normal technical prose.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(r"-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----", re.IGNORECASE),
    ),
    (
        "openai_key",
        re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    (
        "anthropic_key",
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b"),
    ),
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "bearer_token",
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*", re.IGNORECASE),
    ),
    (
        "credential_assignment",
        re.compile(
            r"(?i)\b(?:api[_-]?key|access[_-]?token|secret[_-]?key|password|passwd|client[_-]?secret)\s*[:=]\s*['\"]?[^\s'\"]{8,}"
        ),
    ),
)


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _normalize_key(raw: str) -> str:
    cleaned = " ".join(raw.split())
    if not cleaned:
        raise MemoryValidationError("Memory key cannot be empty.")
    if len(cleaned) > MAX_MEMORY_KEY_LENGTH:
        raise MemoryValidationError(
            f"Memory key must be at most {MAX_MEMORY_KEY_LENGTH} characters."
        )
    return cleaned


def _normalize_content(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        raise MemoryValidationError("Memory content cannot be empty.")
    if len(cleaned) > MAX_MEMORY_CONTENT_LENGTH:
        raise MemoryValidationError(
            f"Memory content must be at most {MAX_MEMORY_CONTENT_LENGTH} characters."
        )
    return cleaned


def _reject_obvious_secrets(text: str, *, field_name: str) -> None:
    for _label, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            raise MemoryValidationError(
                f"Memory {field_name} appears to contain a credential, API key, token, or private key. "
                "Store credentials in Windows Credential Manager instead."
            )


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _audit_memory_digest(memory_id: str, category: str, operation: str) -> str:
    payload = f"memory:{memory_id}:{category}:{operation}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class MemoryRecord(BaseModel):
    """Immutable view of a persisted user-controlled memory item."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    memory_id: str
    principal_id: str
    category: MemoryCategory
    memory_key: str
    content: str
    source: str
    created_at: str
    updated_at: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "memory_id": self.memory_id,
            "category": self.category.value,
            "memory_key": self.memory_key,
            "content": self.content,
            "source": self.source,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


def _row_to_memory(row: sqlite3.Row) -> MemoryRecord:
    return MemoryRecord(
        memory_id=str(row["memory_id"]),
        principal_id=str(row["principal_id"]),
        category=MemoryCategory(str(row["category"])),
        memory_key=str(row["memory_key"]),
        content=str(row["content"]),
        source=str(row["source"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
    )


class MemoryService:
    """Principal-isolated, audited CRUD service for user-controlled memory."""

    def __init__(
        self,
        *,
        db_path: Path | str | None = None,
        timeout: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    ) -> None:
        self._db_path = db_path
        self._timeout = timeout
        self._busy_timeout_ms = busy_timeout_ms

    def _open_tx(self) -> sqlite3.Connection:
        path = _resolve_db_path(self._db_path)
        return _open_connection(
            path,
            timeout=self._timeout,
            busy_timeout_ms=self._busy_timeout_ms,
            isolation_level=None,
        )

    def create_memory(
        self,
        *,
        principal_id: str,
        session_id: str,
        category: MemoryCategory,
        memory_key: str,
        content: str,
    ) -> MemoryRecord:
        if not principal_id or not principal_id.strip():
            raise MemoryValidationError("Authenticated principal is required.")
        key = _normalize_key(memory_key)
        body = _normalize_content(content)
        _reject_obvious_secrets(key, field_name="key")
        _reject_obvious_secrets(body, field_name="content")

        memory_id = f"mem_{secrets.token_urlsafe(MEMORY_ID_BYTES)}"
        now_str = _utc_now_str()
        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                """SELECT 1 FROM memory_items
                   WHERE principal_id = ? AND category = ? AND memory_key = ?""",
                (principal_id, category.value, key),
            ).fetchone()
            if existing is not None:
                db.execute("ROLLBACK")
                raise MemoryDuplicateError(
                    "A memory with this category and key already exists."
                )
            db.execute(
                """INSERT INTO memory_items (
                    memory_id, principal_id, category, memory_key, content,
                    source, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'user_manual', ?, ?)""",
                (memory_id, principal_id, category.value, key, body, now_str, now_str),
            )
            append_audit_event_in_tx(
                db,
                event_type=AuditEventType.MEMORY_CREATED,
                occurred_at=now_str,
                principal_id=principal_id,
                session_id=session_id,
                approval_id=memory_id,
                tool_name=f"memory.{category.value}",
                tool_version="create",
                action_digest=_audit_memory_digest(memory_id, category.value, "create"),
            )
            row = db.execute(
                "SELECT * FROM memory_items WHERE memory_id = ? AND principal_id = ?",
                (memory_id, principal_id),
            ).fetchone()
            db.execute("COMMIT")
            assert row is not None
            return _row_to_memory(row)
        except sqlite3.IntegrityError as exc:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise MemoryDuplicateError(
                "A memory with this category and key already exists."
            ) from exc
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    def list_memories(
        self,
        *,
        principal_id: str,
        category: MemoryCategory | None = None,
        query: str | None = None,
        limit: int = 100,
    ) -> tuple[MemoryRecord, ...]:
        bounded_limit = max(1, min(int(limit), MAX_LIST_LIMIT))
        clauses = ["principal_id = ?"]
        params: list[Any] = [principal_id]

        if category is not None:
            clauses.append("category = ?")
            params.append(category.value)

        if query is not None:
            cleaned = query.strip()
            if len(cleaned) > MAX_SEARCH_QUERY_LENGTH:
                raise MemoryValidationError(
                    f"Search query must be at most {MAX_SEARCH_QUERY_LENGTH} characters."
                )
            if cleaned:
                escaped = f"%{_escape_like(cleaned)}%"
                clauses.append("(memory_key LIKE ? ESCAPE '\\' OR content LIKE ? ESCAPE '\\')")
                params.extend([escaped, escaped])

        sql = (
            f"SELECT * FROM memory_items WHERE {' AND '.join(clauses)} "
            "ORDER BY updated_at DESC, memory_id ASC LIMIT ?"
        )
        params.append(bounded_limit)

        db = self._open_tx()
        try:
            rows = db.execute(sql, tuple(params)).fetchall()
        finally:
            db.close()
        return tuple(_row_to_memory(row) for row in rows)

    def get_memory(self, *, principal_id: str, memory_id: str) -> MemoryRecord:
        db = self._open_tx()
        try:
            row = db.execute(
                "SELECT * FROM memory_items WHERE memory_id = ? AND principal_id = ?",
                (memory_id, principal_id),
            ).fetchone()
        finally:
            db.close()
        if row is None:
            raise MemoryNotFoundError("Memory item not found.")
        return _row_to_memory(row)

    def update_memory(
        self,
        *,
        principal_id: str,
        session_id: str,
        memory_id: str,
        category: MemoryCategory | None = None,
        memory_key: str | None = None,
        content: str | None = None,
    ) -> MemoryRecord:
        if category is None and memory_key is None and content is None:
            raise MemoryValidationError("At least one field must be provided to update memory.")

        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT * FROM memory_items WHERE memory_id = ? AND principal_id = ?",
                (memory_id, principal_id),
            ).fetchone()
            if row is None:
                db.execute("ROLLBACK")
                raise MemoryNotFoundError("Memory item not found.")

            new_category = category if category is not None else MemoryCategory(str(row["category"]))
            new_key = _normalize_key(memory_key) if memory_key is not None else str(row["memory_key"])
            new_content = _normalize_content(content) if content is not None else str(row["content"])
            _reject_obvious_secrets(new_key, field_name="key")
            _reject_obvious_secrets(new_content, field_name="content")

            dup = db.execute(
                """SELECT 1 FROM memory_items
                   WHERE principal_id = ? AND category = ? AND memory_key = ?
                     AND memory_id != ?""",
                (principal_id, new_category.value, new_key, memory_id),
            ).fetchone()
            if dup is not None:
                db.execute("ROLLBACK")
                raise MemoryDuplicateError(
                    "Another memory with this category and key already exists."
                )

            now_str = _utc_now_str()
            db.execute(
                """UPDATE memory_items
                   SET category = ?, memory_key = ?, content = ?, updated_at = ?
                   WHERE memory_id = ? AND principal_id = ?""",
                (new_category.value, new_key, new_content, now_str, memory_id, principal_id),
            )
            append_audit_event_in_tx(
                db,
                event_type=AuditEventType.MEMORY_UPDATED,
                occurred_at=now_str,
                principal_id=principal_id,
                session_id=session_id,
                approval_id=memory_id,
                tool_name=f"memory.{new_category.value}",
                tool_version="update",
                action_digest=_audit_memory_digest(memory_id, new_category.value, "update"),
            )
            updated = db.execute(
                "SELECT * FROM memory_items WHERE memory_id = ? AND principal_id = ?",
                (memory_id, principal_id),
            ).fetchone()
            db.execute("COMMIT")
            assert updated is not None
            return _row_to_memory(updated)
        except sqlite3.IntegrityError as exc:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise MemoryDuplicateError(
                "Another memory with this category and key already exists."
            ) from exc
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    def delete_memory(
        self,
        *,
        principal_id: str,
        session_id: str,
        memory_id: str,
    ) -> bool:
        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT category FROM memory_items WHERE memory_id = ? AND principal_id = ?",
                (memory_id, principal_id),
            ).fetchone()
            if row is None:
                db.execute("ROLLBACK")
                raise MemoryNotFoundError("Memory item not found.")

            category = str(row["category"])
            db.execute(
                "DELETE FROM memory_items WHERE memory_id = ? AND principal_id = ?",
                (memory_id, principal_id),
            )
            now_str = _utc_now_str()
            append_audit_event_in_tx(
                db,
                event_type=AuditEventType.MEMORY_DELETED,
                occurred_at=now_str,
                principal_id=principal_id,
                session_id=session_id,
                approval_id=memory_id,
                tool_name=f"memory.{category}",
                tool_version="delete",
                action_digest=_audit_memory_digest(memory_id, category, "delete"),
            )
            db.execute("COMMIT")
            return True
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    def delete_all_memories(
        self,
        *,
        principal_id: str,
        session_id: str,
    ) -> int:
        """Permanently delete all memories for ``principal_id`` and audit each."""
        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute(
                "SELECT memory_id, category FROM memory_items WHERE principal_id = ? ORDER BY created_at ASC",
                (principal_id,),
            ).fetchall()
            if not rows:
                db.execute("COMMIT")
                return 0
            now_str = _utc_now_str()
            db.execute(
                "DELETE FROM memory_items WHERE principal_id = ?",
                (principal_id,),
            )
            for row in rows:
                mid = str(row["memory_id"])
                cat = str(row["category"])
                append_audit_event_in_tx(
                    db,
                    event_type=AuditEventType.MEMORY_DELETED,
                    occurred_at=now_str,
                    principal_id=principal_id,
                    session_id=session_id,
                    approval_id=mid,
                    tool_name=f"memory.{cat}",
                    tool_version="delete_all",
                    action_digest=_audit_memory_digest(mid, cat, "delete_all"),
                )
            db.execute("COMMIT")
            return len(rows)
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()
