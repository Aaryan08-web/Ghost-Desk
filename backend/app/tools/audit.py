"""Append-only, hash-chained safety audit trail for GHOST (M6.4.1).

Records security-relevant approval lifecycle events inside the same SQLite
transaction as each state change. Never stores raw tool arguments, user prompts,
conversation contents, API keys, tokens, or authorization headers.

HONEST LIMITATION: The SHA-256 hash chain and SQLite UPDATE/DELETE triggers
detect accidental corruption and naive tampering through application APIs.
They cannot prevent a sufficiently privileged local attacker with direct write
access to the SQLite file from dropping triggers, rewriting rows, and
recomputing the chain.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
from typing import Any

from pydantic import BaseModel, ConfigDict, field_validator

from app.core.database import (
    DEFAULT_BUSY_TIMEOUT_MS,
    DEFAULT_CONNECT_TIMEOUT_SECONDS,
    _open_connection,
    _resolve_db_path,
)
from app.tools.contracts import PermissionScope, ToolRiskLevel

AUDIT_HASH_VERSION = 1
GENESIS_PREV_HASH = "0" * 64
AUDIT_EVENT_ID_BYTES = 18


class AuditEventType(str, Enum):
    """Allowlisted audit event types for safety, approval, and workspace execution."""

    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_APPROVED = "approval_approved"
    APPROVAL_DENIED = "approval_denied"
    APPROVAL_EXPIRED = "approval_expired"
    APPROVAL_REVOKED = "approval_revoked"
    APPROVAL_CONSUMED = "approval_consumed"
    EMERGENCY_STOP_ACTIVATED = "emergency_stop_activated"
    EMERGENCY_STOP_CLEARED = "emergency_stop_cleared"
    WORKSPACE_CHANGE_APPLIED = "workspace_change_applied"
    WORKSPACE_CHANGE_RECOVERED = "workspace_change_recovered"
    WORKSPACE_CHANGE_INTERRUPTED = "workspace_change_interrupted"
    WORKSPACE_CHANGE_FAILED = "workspace_change_failed"
    MEMORY_CREATED = "memory_created"
    MEMORY_UPDATED = "memory_updated"
    MEMORY_DELETED = "memory_deleted"


def _require_utc_aware(value: datetime, *, field_name: str = "timestamp") -> datetime:
    if not isinstance(value, datetime):
        raise ValueError(f"{field_name} must be a datetime.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware.")
    return value.astimezone(timezone.utc)


def _format_utc(value: datetime) -> str:
    return _require_utc_aware(value).isoformat().replace("+00:00", "Z")


def _parse_utc(raw: str) -> datetime:
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = f"{cleaned[:-1]}+00:00"
    return _require_utc_aware(datetime.fromisoformat(cleaned), field_name="stored timestamp")


def build_canonical_audit_payload(
    *,
    event_id: str,
    event_type: AuditEventType,
    occurred_at: str,
    principal_id: str,
    session_id: str,
    approval_id: str | None,
    tool_name: str | None,
    tool_version: str | None,
    risk_level: ToolRiskLevel | None,
    required_scopes: tuple[PermissionScope, ...] | frozenset[PermissionScope],
    action_digest: str | None,
    prev_event_hash: str,
) -> str:
    """Build deterministic canonical JSON for an audit event hash."""
    payload = {
        "schema_version": AUDIT_HASH_VERSION,
        "event_id": event_id,
        "event_type": event_type.value,
        "occurred_at": occurred_at,
        "principal_id": principal_id,
        "session_id": session_id,
        "approval_id": approval_id,
        "tool_name": tool_name,
        "tool_version": tool_version,
        "risk_level": risk_level.value if risk_level is not None else None,
        "required_scopes": sorted({scope.value for scope in required_scopes}),
        "action_digest": action_digest,
        "prev_event_hash": prev_event_hash,
    }
    return json.dumps(payload, sort_keys=True, allow_nan=False, separators=(",", ":"))


def compute_audit_event_hash(
    *,
    event_id: str,
    event_type: AuditEventType,
    occurred_at: str,
    principal_id: str,
    session_id: str,
    approval_id: str | None,
    tool_name: str | None,
    tool_version: str | None,
    risk_level: ToolRiskLevel | None,
    required_scopes: tuple[PermissionScope, ...] | frozenset[PermissionScope],
    action_digest: str | None,
    prev_event_hash: str,
) -> str:
    """Compute SHA-256 hex digest over the canonical audit event payload."""
    canonical = build_canonical_audit_payload(
        event_id=event_id,
        event_type=event_type,
        occurred_at=occurred_at,
        principal_id=principal_id,
        session_id=session_id,
        approval_id=approval_id,
        tool_name=tool_name,
        tool_version=tool_version,
        risk_level=risk_level,
        required_scopes=required_scopes,
        action_digest=action_digest,
        prev_event_hash=prev_event_hash,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditEvent(BaseModel):
    """Immutable view of a persisted append-only audit event."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seq: int
    event_id: str
    event_type: AuditEventType
    occurred_at: datetime
    principal_id: str
    session_id: str
    approval_id: str | None = None
    tool_name: str | None = None
    tool_version: str | None = None
    risk_level: ToolRiskLevel | None = None
    required_scopes: tuple[PermissionScope, ...] = ()
    action_digest: str | None = None
    prev_event_hash: str
    event_hash: str

    @field_validator("occurred_at")
    @classmethod
    def _val_utc(cls, value: datetime) -> datetime:
        return _require_utc_aware(value)

    def to_public_dict(self) -> dict[str, Any]:
        """Return safe JSON-serializable audit metadata (no raw args or secrets)."""
        return {
            "seq": self.seq,
            "event_id": self.event_id,
            "event_type": self.event_type.value,
            "occurred_at": _format_utc(self.occurred_at),
            "principal_id": self.principal_id,
            "session_id": self.session_id,
            "approval_id": self.approval_id,
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "risk_level": self.risk_level.value if self.risk_level is not None else None,
            "required_scopes": [scope.value for scope in self.required_scopes],
            "action_digest": self.action_digest,
            "prev_event_hash": self.prev_event_hash,
            "event_hash": self.event_hash,
        }


class AuditChainVerification(BaseModel):
    """Immutable result of verifying the audit trail's SHA-256 hash chain."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    checked_events: int
    head_hash: str
    error_seq: int | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "checked_events": self.checked_events,
            "head_hash": self.head_hash,
            "error_seq": self.error_seq,
            "reason": self.reason,
        }


def _row_to_audit_event(row: sqlite3.Row) -> AuditEvent:
    raw_scopes = json.loads(str(row["required_scopes_json"]))
    scopes = tuple(sorted((PermissionScope(s) for s in raw_scopes), key=lambda s: s.value))
    raw_risk = row["risk_level"]
    return AuditEvent(
        seq=int(row["seq"]),
        event_id=str(row["event_id"]),
        event_type=AuditEventType(str(row["event_type"])),
        occurred_at=_parse_utc(str(row["occurred_at"])),
        principal_id=str(row["principal_id"]),
        session_id=str(row["session_id"]),
        approval_id=str(row["approval_id"]) if row["approval_id"] is not None else None,
        tool_name=str(row["tool_name"]) if row["tool_name"] is not None else None,
        tool_version=str(row["tool_version"]) if row["tool_version"] is not None else None,
        risk_level=ToolRiskLevel(str(raw_risk)) if raw_risk is not None else None,
        required_scopes=scopes,
        action_digest=str(row["action_digest"]) if row["action_digest"] is not None else None,
        prev_event_hash=str(row["prev_event_hash"]),
        event_hash=str(row["event_hash"]),
    )


def append_audit_event_in_tx(
    db: sqlite3.Connection,
    *,
    event_type: AuditEventType,
    occurred_at: str,
    principal_id: str,
    session_id: str,
    approval_id: str | None = None,
    tool_name: str | None = None,
    tool_version: str | None = None,
    risk_level: ToolRiskLevel | None = None,
    required_scopes: tuple[PermissionScope, ...] | frozenset[PermissionScope] = (),
    action_digest: str | None = None,
) -> AuditEvent:
    """Append a hash-chained audit event inside the caller's open transaction.

    All hashes and event IDs are generated server-side. Must be called inside
    an active ``BEGIN IMMEDIATE`` transaction so state transitions and audit
    writes succeed or roll back atomically.
    """
    if not isinstance(event_type, AuditEventType):
        raise ValueError("event_type must be an AuditEventType enum member.")
    last_row = db.execute(
        "SELECT event_hash FROM tool_audit_events ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    prev_hash = str(last_row["event_hash"]) if last_row is not None else GENESIS_PREV_HASH
    event_id = secrets.token_urlsafe(AUDIT_EVENT_ID_BYTES)
    sorted_scopes = tuple(sorted(set(required_scopes), key=lambda s: s.value))
    scopes_json = json.dumps([s.value for s in sorted_scopes], separators=(",", ":"))
    event_hash = compute_audit_event_hash(
        event_id=event_id,
        event_type=event_type,
        occurred_at=occurred_at,
        principal_id=principal_id,
        session_id=session_id,
        approval_id=approval_id,
        tool_name=tool_name,
        tool_version=tool_version,
        risk_level=risk_level,
        required_scopes=sorted_scopes,
        action_digest=action_digest,
        prev_event_hash=prev_hash,
    )
    cursor = db.execute(
        """INSERT INTO tool_audit_events (
            event_id, event_type, occurred_at, principal_id, session_id,
            approval_id, tool_name, tool_version, risk_level,
            required_scopes_json, action_digest, prev_event_hash, event_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            event_id,
            event_type.value,
            occurred_at,
            principal_id,
            session_id,
            approval_id,
            tool_name,
            tool_version,
            risk_level.value if risk_level is not None else None,
            scopes_json,
            action_digest,
            prev_hash,
            event_hash,
        ),
    )
    row = db.execute(
        "SELECT * FROM tool_audit_events WHERE seq = ?",
        (cursor.lastrowid,),
    ).fetchone()
    assert row is not None
    return _row_to_audit_event(row)


class AuditService:
    """Read-only query and hash-chain verification service for ``tool_audit_events``."""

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

    def _open_read(self) -> sqlite3.Connection:
        path = _resolve_db_path(self._db_path)
        return _open_connection(
            path,
            timeout=self._timeout,
            busy_timeout_ms=self._busy_timeout_ms,
            isolation_level="",
        )

    def list_events(
        self,
        *,
        event_type: AuditEventType | None = None,
        approval_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[AuditEvent, ...]:
        """List audit events in deterministic reverse sequence order."""
        bounded_limit = max(1, min(int(limit), 200))
        bounded_offset = max(0, int(offset))

        clauses: list[str] = []
        params: list[Any] = []
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type.value)
        if approval_id is not None:
            clauses.append("approval_id = ?")
            params.append(approval_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = (
            f"SELECT * FROM tool_audit_events {where_sql} "
            "ORDER BY seq DESC LIMIT ? OFFSET ?"
        )
        params.extend([bounded_limit, bounded_offset])

        db = self._open_read()
        try:
            rows = db.execute(query, params).fetchall()
        finally:
            db.close()

        return tuple(_row_to_audit_event(row) for row in rows)

    def verify_chain(self) -> AuditChainVerification:
        """Verify monotonic ordering, previous-hash linkage, and SHA-256 hashes."""
        db = self._open_read()
        try:
            rows = db.execute(
                "SELECT * FROM tool_audit_events ORDER BY seq ASC"
            ).fetchall()
        finally:
            db.close()

        expected_prev_hash = GENESIS_PREV_HASH
        expected_seq = 0
        checked = 0

        for row in rows:
            event = _row_to_audit_event(row)
            if event.seq != expected_seq + 1:
                return AuditChainVerification(
                    valid=False,
                    checked_events=checked,
                    head_hash=expected_prev_hash,
                    error_seq=event.seq,
                    reason="sequence_gap_or_reorder",
                )
            if event.prev_event_hash != expected_prev_hash:
                return AuditChainVerification(
                    valid=False,
                    checked_events=checked,
                    head_hash=expected_prev_hash,
                    error_seq=event.seq,
                    reason="prev_hash_mismatch",
                )
            recomputed = compute_audit_event_hash(
                event_id=event.event_id,
                event_type=event.event_type,
                occurred_at=_format_utc(event.occurred_at),
                principal_id=event.principal_id,
                session_id=event.session_id,
                approval_id=event.approval_id,
                tool_name=event.tool_name,
                tool_version=event.tool_version,
                risk_level=event.risk_level,
                required_scopes=event.required_scopes,
                action_digest=event.action_digest,
                prev_event_hash=event.prev_event_hash,
            )
            if not secrets.compare_digest(recomputed, event.event_hash):
                return AuditChainVerification(
                    valid=False,
                    checked_events=checked,
                    head_hash=expected_prev_hash,
                    error_seq=event.seq,
                    reason="event_hash_mismatch",
                )
            expected_prev_hash = event.event_hash
            expected_seq = event.seq
            checked += 1

        return AuditChainVerification(
            valid=True,
            checked_events=checked,
            head_hash=expected_prev_hash,
        )
