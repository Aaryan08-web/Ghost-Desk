"""Persistent, fail-closed emergency stop for GHOST tool actions (M6.4.2).

When active, the emergency stop:
- Blocks new tool approval requests.
- Blocks approval transitions to ``approved``.
- Blocks approval consumption.
- Atomically revokes all pending and approved records upon activation.
- Persists across application restarts until explicitly cleared with the
  exact confirmation phrase ``CLEAR GHOST EMERGENCY STOP``.

It does NOT shut down GHOST, disable ordinary chat, or prevent inspection of
the Approvals and Audit views. No tool execution is implemented in M6.4.2.

FUTURE EXECUTOR CONTRACT:
Every future tool dispatcher must check the persisted emergency-stop state
inside a fresh database read immediately before invoking any action. No model
output, approval record, or frontend value may override an active stop, and
clearing the stop never restores previously revoked approvals.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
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
from app.tools.contracts import PermissionScope, ToolRiskLevel

CLEAR_EMERGENCY_STOP_PHRASE = "CLEAR GHOST EMERGENCY STOP"


class EmergencyStopError(Exception):
    """Base error for emergency-stop operations."""


class EmergencyStopActiveError(EmergencyStopError):
    """Raised when an operation is blocked because emergency stop is active."""

    def __init__(
        self,
        message: str = "Emergency stop is active; tool actions and approvals are blocked.",
    ) -> None:
        super().__init__(message)
        self.reason_code = "emergency_stop_active"


class EmergencyStopConfirmationError(EmergencyStopError):
    """Raised when clearing confirmation is missing or does not match exactly."""


class EmergencyStopStateError(EmergencyStopError):
    """Raised when persisted emergency-stop state is missing or invalid (fail closed)."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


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


class EmergencyStopStatus(BaseModel):
    """Immutable view of the persisted singleton emergency-stop state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    active: bool
    generation: int
    activated_at: datetime | None = None
    activated_by_principal: str | None = None
    activated_by_session: str | None = None
    cleared_at: datetime | None = None
    cleared_by_principal: str | None = None
    cleared_by_session: str | None = None
    updated_at: datetime

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "active": self.active,
            "generation": self.generation,
            "activated_at": _format_utc(self.activated_at) if self.activated_at else None,
            "activated_by_principal": self.activated_by_principal,
            "activated_by_session": self.activated_by_session,
            "cleared_at": _format_utc(self.cleared_at) if self.cleared_at else None,
            "cleared_by_principal": self.cleared_by_principal,
            "cleared_by_session": self.cleared_by_session,
            "updated_at": _format_utc(self.updated_at),
        }


class EmergencyStopActionResult(BaseModel):
    """Immutable result of an activate or clear emergency-stop operation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ok: bool
    changed: bool
    status: EmergencyStopStatus
    expired_approvals: int = 0
    revoked_approvals: int = 0
    message: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "changed": self.changed,
            "status": self.status.to_public_dict(),
            "expired_approvals": self.expired_approvals,
            "revoked_approvals": self.revoked_approvals,
            "message": self.message,
        }


def _row_to_status(row: sqlite3.Row | None) -> EmergencyStopStatus:
    if row is None:
        raise EmergencyStopStateError(
            "Safety state row is missing; failing closed."
        )
    raw_active = row["emergency_stop_active"]
    if raw_active not in (0, 1):
        raise EmergencyStopStateError(
            "Safety state value is invalid; failing closed."
        )
    raw_generation = row["generation"]
    if isinstance(raw_generation, bool) or not isinstance(raw_generation, int) or raw_generation < 0:
        raise EmergencyStopStateError(
            "Safety state generation is invalid; failing closed."
        )
    return EmergencyStopStatus(
        active=bool(raw_active),
        generation=raw_generation,
        activated_at=_parse_utc(str(row["activated_at"])) if row["activated_at"] else None,
        activated_by_principal=(
            str(row["activated_by_principal"]) if row["activated_by_principal"] is not None else None
        ),
        activated_by_session=(
            str(row["activated_by_session"]) if row["activated_by_session"] is not None else None
        ),
        cleared_at=_parse_utc(str(row["cleared_at"])) if row["cleared_at"] else None,
        cleared_by_principal=(
            str(row["cleared_by_principal"]) if row["cleared_by_principal"] is not None else None
        ),
        cleared_by_session=(
            str(row["cleared_by_session"]) if row["cleared_by_session"] is not None else None
        ),
        updated_at=_parse_utc(str(row["updated_at"])),
    )


def read_emergency_stop_in_tx(db: sqlite3.Connection) -> EmergencyStopStatus:
    """Read and validate the singleton safety state inside an open transaction."""
    row = db.execute("SELECT * FROM ghost_safety_state WHERE id = 1").fetchone()
    return _row_to_status(row)


def is_emergency_stop_active_in_tx(db: sqlite3.Connection) -> bool:
    """Return True if emergency stop is active; fail closed if state is invalid."""
    return read_emergency_stop_in_tx(db).active


def _validate_actor_id(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string.")
    return value.strip()


def _parse_scopes(raw_json: str) -> tuple[PermissionScope, ...]:
    raw_list = json.loads(raw_json)
    return tuple(sorted((PermissionScope(s) for s in raw_list), key=lambda s: s.value))


class EmergencyStopService:
    """Persistent, atomic emergency-stop state controller."""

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

    def get_status(self) -> EmergencyStopStatus:
        """Read the current persisted emergency-stop state."""
        db = self._open_tx()
        try:
            return read_emergency_stop_in_tx(db)
        finally:
            db.close()

    def is_active(self) -> bool:
        """Trusted internal fail-closed check for whether tool actions are blocked."""
        return self.get_status().active

    def activate(
        self,
        *,
        principal_id: str,
        session_id: str,
        now: datetime | None = None,
    ) -> EmergencyStopActionResult:
        """Atomically activate the emergency stop, expire overdue, and revoke active approvals."""
        actor_principal = _validate_actor_id(principal_id, "principal_id")
        actor_session = _validate_actor_id(session_id, "session_id")
        current_time = _utc_now() if now is None else _require_utc_aware(now, field_name="now")
        now_str = _format_utc(current_time)

        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = read_emergency_stop_in_tx(db)
            if current.active:
                db.execute("COMMIT")
                return EmergencyStopActionResult(
                    ok=True,
                    changed=False,
                    status=current,
                    message="Emergency stop is already active.",
                )

            # 1. Expire overdue pending/approved approvals and audit each one.
            overdue_rows = db.execute(
                """SELECT * FROM tool_approvals
                   WHERE status IN ('pending', 'approved') AND expires_at <= ?
                   ORDER BY created_at ASC, approval_id ASC""",
                (now_str,),
            ).fetchall()
            expired_count = 0
            for row in overdue_rows:
                cursor = db.execute(
                    """UPDATE tool_approvals
                       SET status = 'expired'
                       WHERE approval_id = ? AND status IN ('pending', 'approved') AND expires_at <= ?""",
                    (str(row["approval_id"]), now_str),
                )
                if cursor.rowcount == 1:
                    expired_count += 1
                    append_audit_event_in_tx(
                        db,
                        event_type=AuditEventType.APPROVAL_EXPIRED,
                        occurred_at=now_str,
                        principal_id=str(row["principal_id"]),
                        session_id=str(row["session_id"]),
                        approval_id=str(row["approval_id"]),
                        tool_name=str(row["tool_name"]),
                        tool_version=str(row["tool_version"]),
                        risk_level=ToolRiskLevel(str(row["risk_level"])),
                        required_scopes=_parse_scopes(str(row["required_scopes_json"])),
                        action_digest=str(row["action_digest"]),
                    )

            # 2. Revoke every remaining pending and approved approval and audit each one.
            active_rows = db.execute(
                """SELECT * FROM tool_approvals
                   WHERE status IN ('pending', 'approved')
                   ORDER BY created_at ASC, approval_id ASC"""
            ).fetchall()
            revoked_count = 0
            for row in active_rows:
                cursor = db.execute(
                    """UPDATE tool_approvals
                       SET status = 'revoked', revoked_at = ?
                       WHERE approval_id = ? AND status IN ('pending', 'approved')""",
                    (now_str, str(row["approval_id"])),
                )
                if cursor.rowcount == 1:
                    revoked_count += 1
                    append_audit_event_in_tx(
                        db,
                        event_type=AuditEventType.APPROVAL_REVOKED,
                        occurred_at=now_str,
                        principal_id=str(row["principal_id"]),
                        session_id=str(row["session_id"]),
                        approval_id=str(row["approval_id"]),
                        tool_name=str(row["tool_name"]),
                        tool_version=str(row["tool_version"]),
                        risk_level=ToolRiskLevel(str(row["risk_level"])),
                        required_scopes=_parse_scopes(str(row["required_scopes_json"])),
                        action_digest=str(row["action_digest"]),
                    )

            # 3. Persist emergency-stop active state.
            db.execute(
                """UPDATE ghost_safety_state
                   SET emergency_stop_active = 1,
                       activated_at = ?,
                       activated_by_principal = ?,
                       activated_by_session = ?,
                       generation = generation + 1,
                       updated_at = ?
                   WHERE id = 1""",
                (now_str, actor_principal, actor_session, now_str),
            )

            # 4. Append one activation audit event.
            append_audit_event_in_tx(
                db,
                event_type=AuditEventType.EMERGENCY_STOP_ACTIVATED,
                occurred_at=now_str,
                principal_id=actor_principal,
                session_id=actor_session,
            )

            updated_status = read_emergency_stop_in_tx(db)
            db.execute("COMMIT")
            return EmergencyStopActionResult(
                ok=True,
                changed=True,
                status=updated_status,
                expired_approvals=expired_count,
                revoked_approvals=revoked_count,
                message=(
                    "Emergency stop activated. Tool approvals are blocked and "
                    "existing pending/approved requests were revoked."
                ),
            )
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    def clear(
        self,
        *,
        principal_id: str,
        session_id: str,
        confirmation: str,
        now: datetime | None = None,
    ) -> EmergencyStopActionResult:
        """Clear an active emergency stop after verifying the exact confirmation phrase.

        Never restores previously revoked approvals.
        """
        actor_principal = _validate_actor_id(principal_id, "principal_id")
        actor_session = _validate_actor_id(session_id, "session_id")
        if not isinstance(confirmation, str) or not secrets.compare_digest(
            confirmation, CLEAR_EMERGENCY_STOP_PHRASE
        ):
            raise EmergencyStopConfirmationError(
                f"Confirmation must exactly match '{CLEAR_EMERGENCY_STOP_PHRASE}'."
            )
        current_time = _utc_now() if now is None else _require_utc_aware(now, field_name="now")
        now_str = _format_utc(current_time)

        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            current = read_emergency_stop_in_tx(db)
            if not current.active:
                db.execute("COMMIT")
                return EmergencyStopActionResult(
                    ok=True,
                    changed=False,
                    status=current,
                    message="Emergency stop is already inactive.",
                )

            db.execute(
                """UPDATE ghost_safety_state
                   SET emergency_stop_active = 0,
                       cleared_at = ?,
                       cleared_by_principal = ?,
                       cleared_by_session = ?,
                       generation = generation + 1,
                       updated_at = ?
                   WHERE id = 1""",
                (now_str, actor_principal, actor_session, now_str),
            )
            append_audit_event_in_tx(
                db,
                event_type=AuditEventType.EMERGENCY_STOP_CLEARED,
                occurred_at=now_str,
                principal_id=actor_principal,
                session_id=actor_session,
            )
            updated_status = read_emergency_stop_in_tx(db)
            db.execute("COMMIT")
            return EmergencyStopActionResult(
                ok=True,
                changed=True,
                status=updated_status,
                message=(
                    "Emergency stop cleared. Previously revoked approvals remain "
                    "invalid and new actions require fresh policy evaluation."
                ),
            )
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()
