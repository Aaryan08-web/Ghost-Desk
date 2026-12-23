"""Exact-action, expiring, single-use approval service for GHOST (M6.3).

Every approval record binds cryptographically (SHA-256) to the canonical,
trusted action representation produced from ``ToolRegistry`` and
``PolicyGateway`` evaluation.

IMPORTANT: Approving or consuming an approval record NEVER executes a tool.
Actual tool execution, audit logging, and emergency stop are later stages.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import json
import os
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
from app.tools.audit import AuditEventType, append_audit_event_in_tx
from app.tools.contracts import (
    PermissionScope,
    ToolRiskLevel,
    serialize_canonical_arguments,
)
from app.tools.emergency_stop import (
    EmergencyStopActiveError,
    is_emergency_stop_active_in_tx,
)
from app.tools.policy import (
    PolicyContext,
    PolicyDecision,
    PolicyDecisionStatus,
    PolicyGateway,
    PolicyReasonCode,
)
from app.tools.registry import ToolRegistry

ACTION_DIGEST_VERSION = 1
DEFAULT_APPROVAL_TTL_SECONDS = 300  # 5 minutes
MAX_APPROVAL_TTL_SECONDS = 900  # 15 minutes
APPROVAL_ID_BYTES = 24


class ApprovalStatus(str, Enum):
    """Explicit lifecycle states for a tool approval record."""

    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    CONSUMED = "consumed"
    REVOKED = "revoked"


class ApprovalError(Exception):
    """Base error for approval lifecycle failures."""


class ApprovalNotFoundError(ApprovalError):
    """Raised when an approval record does not exist."""


class ApprovalDuplicateError(ApprovalError):
    """Raised when an active pending/approved request already exists for the target."""


class ApprovalTransitionError(ApprovalError):
    """Raised when an approval lifecycle transition is invalid or conflicted."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class ApprovalPolicyRejectedError(ApprovalError):
    """Raised when a proposed action does not qualify for pending approval."""

    def __init__(self, decision: PolicyDecision) -> None:
        super().__init__(decision.message)
        self.decision = decision


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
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
    parsed = datetime.fromisoformat(cleaned)
    return _require_utc_aware(parsed, field_name="stored timestamp")


def build_canonical_action_payload(
    *,
    tool_name: str,
    tool_version: str,
    risk_level: ToolRiskLevel,
    required_scopes: tuple[PermissionScope, ...] | frozenset[PermissionScope],
    canonical_arguments_json: str,
    principal_id: str,
    session_id: str,
) -> str:
    """Build a versioned, deterministic canonical JSON action representation."""
    try:
        parsed_args = json.loads(canonical_arguments_json)
    except (TypeError, ValueError) as exc:
        raise ValueError("canonical_arguments_json must be valid JSON.") from exc
    normalized_args_json = serialize_canonical_arguments(parsed_args)
    payload = {
        "schema_version": ACTION_DIGEST_VERSION,
        "tool_name": tool_name,
        "tool_version": tool_version,
        "risk_level": risk_level.value,
        "required_scopes": sorted({scope.value for scope in required_scopes}),
        "arguments": json.loads(normalized_args_json),
        "principal_id": principal_id,
        "session_id": session_id,
    }
    return json.dumps(payload, sort_keys=True, allow_nan=False, separators=(",", ":"))


def compute_action_digest(
    *,
    tool_name: str,
    tool_version: str,
    risk_level: ToolRiskLevel,
    required_scopes: tuple[PermissionScope, ...] | frozenset[PermissionScope],
    canonical_arguments_json: str,
    principal_id: str,
    session_id: str,
) -> str:
    """Compute the SHA-256 hex digest of the canonical exact action payload."""
    canonical = build_canonical_action_payload(
        tool_name=tool_name,
        tool_version=tool_version,
        risk_level=risk_level,
        required_scopes=required_scopes,
        canonical_arguments_json=canonical_arguments_json,
        principal_id=principal_id,
        session_id=session_id,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ApprovalRecord(BaseModel):
    """Immutable view of a persisted exact-action tool approval record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    approval_id: str
    tool_name: str
    tool_version: str
    tool_description: str
    risk_level: ToolRiskLevel
    required_scopes: tuple[PermissionScope, ...]
    principal_id: str
    session_id: str
    canonical_arguments_json: str
    action_digest: str
    status: ApprovalStatus
    created_at: datetime
    expires_at: datetime
    decided_at: datetime | None = None
    consumed_at: datetime | None = None
    revoked_at: datetime | None = None

    @field_validator("created_at", "expires_at")
    @classmethod
    def _val_required_utc(cls, value: datetime) -> datetime:
        return _require_utc_aware(value)

    @field_validator("decided_at", "consumed_at", "revoked_at")
    @classmethod
    def _val_optional_utc(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _require_utc_aware(value)

    def arguments_copy(self) -> dict[str, Any]:
        """Return a fresh JSON-compatible dict copy of the validated arguments."""
        return json.loads(self.canonical_arguments_json)

    def to_public_dict(self) -> dict[str, Any]:
        """Return a safe JSON-serializable summary for API and desktop UI."""
        return {
            "approval_id": self.approval_id,
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "tool_description": self.tool_description,
            "risk_level": self.risk_level.value,
            "required_scopes": [scope.value for scope in self.required_scopes],
            "principal_id": self.principal_id,
            "session_id": self.session_id,
            "arguments": self.arguments_copy(),
            "action_digest": self.action_digest,
            "status": self.status.value,
            "created_at": _format_utc(self.created_at),
            "expires_at": _format_utc(self.expires_at),
            "decided_at": _format_utc(self.decided_at) if self.decided_at else None,
            "consumed_at": _format_utc(self.consumed_at) if self.consumed_at else None,
            "revoked_at": _format_utc(self.revoked_at) if self.revoked_at else None,
        }


class ApprovalConsumeResult(BaseModel):
    """Structured result of an atomic single-use approval consumption attempt."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ok: bool
    reason_code: str
    message: str
    approval: ApprovalRecord | None = None


def _row_to_record(row: sqlite3.Row) -> ApprovalRecord:
    raw_scopes = json.loads(str(row["required_scopes_json"]))
    scopes = tuple(sorted((PermissionScope(s) for s in raw_scopes), key=lambda s: s.value))
    return ApprovalRecord(
        approval_id=str(row["approval_id"]),
        tool_name=str(row["tool_name"]),
        tool_version=str(row["tool_version"]),
        tool_description=str(row["tool_description"]),
        risk_level=ToolRiskLevel(str(row["risk_level"])),
        required_scopes=scopes,
        principal_id=str(row["principal_id"]),
        session_id=str(row["session_id"]),
        canonical_arguments_json=str(row["canonical_arguments_json"]),
        action_digest=str(row["action_digest"]),
        status=ApprovalStatus(str(row["status"])),
        created_at=_parse_utc(str(row["created_at"])),
        expires_at=_parse_utc(str(row["expires_at"])),
        decided_at=_parse_utc(str(row["decided_at"])) if row["decided_at"] else None,
        consumed_at=_parse_utc(str(row["consumed_at"])) if row["consumed_at"] else None,
        revoked_at=_parse_utc(str(row["revoked_at"])) if row["revoked_at"] else None,
    )


class ApprovalService:
    """Persistent, atomic approval lifecycle manager (never executes tools)."""

    def __init__(
        self,
        registry: ToolRegistry,
        gateway: PolicyGateway | None = None,
        *,
        db_path: Path | str | None = None,
        timeout: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    ) -> None:
        if not isinstance(registry, ToolRegistry):
            raise TypeError("ApprovalService requires a trusted ToolRegistry instance.")
        if not registry.is_frozen:
            raise ValueError("ApprovalService requires a frozen ToolRegistry.")
        if gateway is None:
            gateway = PolicyGateway(registry)
        elif not isinstance(gateway, PolicyGateway):
            raise TypeError("ApprovalService requires a PolicyGateway instance.")
        elif gateway.registry is not registry:
            raise ValueError(
                "ApprovalService and PolicyGateway must share the exact same ToolRegistry instance."
            )
        self._registry = registry
        self._gateway = gateway
        self._db_path = db_path
        self._timeout = timeout
        self._busy_timeout_ms = busy_timeout_ms

    @property
    def registry(self) -> ToolRegistry:
        """Read-only reference to the trusted frozen ToolRegistry instance."""
        return self._registry

    def _open_tx(self) -> sqlite3.Connection:
        path = _resolve_db_path(self._db_path)
        return _open_connection(
            path,
            timeout=self._timeout,
            busy_timeout_ms=self._busy_timeout_ms,
            isolation_level=None,
        )

    def _validate_ttl(self, ttl_seconds: int) -> int:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
            raise ValueError("Approval lifetime must be an integer number of seconds.")
        if ttl_seconds < 1 or ttl_seconds > MAX_APPROVAL_TTL_SECONDS:
            raise ValueError(
                f"Approval lifetime must be between 1 and {MAX_APPROVAL_TTL_SECONDS} seconds."
            )
        return ttl_seconds

    def create_approval_request(
        self,
        tool_name: object,
        raw_arguments: object,
        context: PolicyContext | None,
        *,
        ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        """Re-evaluate a raw proposal and create a pending approval if required.

        Never accepts caller-supplied ``PolicyDecision`` or ``ValidatedToolCall``
        objects. Only creates a record when policy returns ``REQUIRE_APPROVAL``.
        """
        valid_ttl = self._validate_ttl(ttl_seconds)
        current_time = utc_now() if now is None else _require_utc_aware(now, field_name="now")

        decision = self._gateway.evaluate(tool_name, raw_arguments, context)
        if decision.status is not PolicyDecisionStatus.REQUIRE_APPROVAL or decision.validated_call is None:
            raise ApprovalPolicyRejectedError(decision)

        assert context is not None  # guaranteed by gateway returning REQUIRE_APPROVAL
        validated_call = decision.validated_call
        definition = self._registry.get(validated_call.name)
        digest = compute_action_digest(
            tool_name=validated_call.name,
            tool_version=validated_call.version,
            risk_level=validated_call.risk_level,
            required_scopes=validated_call.required_scopes,
            canonical_arguments_json=validated_call.canonical_arguments_json,
            principal_id=context.principal_id,
            session_id=context.session_id,
        )
        approval_id = secrets.token_urlsafe(APPROVAL_ID_BYTES)
        expires_at = current_time + timedelta(seconds=valid_ttl)
        created_str = _format_utc(current_time)
        expires_str = _format_utc(expires_at)
        scopes_json = json.dumps(
            sorted(scope.value for scope in validated_call.required_scopes),
            separators=(",", ":"),
        )

        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            if is_emergency_stop_active_in_tx(db):
                db.execute("COMMIT")
                raise EmergencyStopActiveError(
                    "Emergency stop is active; new approval requests are blocked."
                )
            # Expire overdue records inside the transaction before duplicate checks.
            self._expire_overdue_in_tx(db, created_str)

            # Atomic duplicate protection for workspace.apply_proposal_change across ALL active rows.
            if validated_call.name == "workspace.apply_proposal_change":
                new_args = json.loads(validated_call.canonical_arguments_json)
                new_ws = new_args.get("workspace_id")
                new_prop = new_args.get("proposal_id")
                new_rel = new_args.get("relative_path")
                if isinstance(new_rel, str):
                    new_norm_rel = os.path.normcase(new_rel)
                    active_rows = db.execute(
                        """SELECT canonical_arguments_json
                           FROM tool_approvals
                           WHERE tool_name = ? AND status IN (?, ?)""",
                        (
                            validated_call.name,
                            ApprovalStatus.PENDING.value,
                            ApprovalStatus.APPROVED.value,
                        ),
                    ).fetchall()
                    for active_row in active_rows:
                        try:
                            existing_args = json.loads(str(active_row["canonical_arguments_json"]))
                        except ValueError:
                            continue
                        existing_rel = existing_args.get("relative_path")
                        if (
                            existing_args.get("workspace_id") == new_ws
                            and existing_args.get("proposal_id") == new_prop
                            and isinstance(existing_rel, str)
                            and os.path.normcase(existing_rel) == new_norm_rel
                        ):
                            db.execute("COMMIT")
                            raise ApprovalDuplicateError(
                                "An active pending or approved request already exists for this file change."
                            )

            db.execute(
                """INSERT INTO tool_approvals (
                    approval_id, tool_name, tool_version, tool_description,
                    risk_level, required_scopes_json, principal_id, session_id,
                    canonical_arguments_json, action_digest, status,
                    created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    approval_id,
                    validated_call.name,
                    validated_call.version,
                    definition.description,
                    validated_call.risk_level.value,
                    scopes_json,
                    context.principal_id,
                    context.session_id,
                    validated_call.canonical_arguments_json,
                    digest,
                    ApprovalStatus.PENDING.value,
                    created_str,
                    expires_str,
                ),
            )
            append_audit_event_in_tx(
                db,
                event_type=AuditEventType.APPROVAL_REQUESTED,
                occurred_at=created_str,
                principal_id=context.principal_id,
                session_id=context.session_id,
                approval_id=approval_id,
                tool_name=validated_call.name,
                tool_version=validated_call.version,
                risk_level=validated_call.risk_level,
                required_scopes=validated_call.required_scopes,
                action_digest=digest,
            )
            row = db.execute(
                "SELECT * FROM tool_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

        assert row is not None
        return _row_to_record(row)

    def _expire_overdue_in_tx(self, db: sqlite3.Connection, now_str: str) -> int:
        overdue_rows = db.execute(
            """SELECT * FROM tool_approvals
               WHERE status IN (?, ?) AND expires_at <= ?
               ORDER BY created_at ASC, approval_id ASC""",
            (
                ApprovalStatus.PENDING.value,
                ApprovalStatus.APPROVED.value,
                now_str,
            ),
        ).fetchall()
        if not overdue_rows:
            return 0
        for row in overdue_rows:
            cursor = db.execute(
                """UPDATE tool_approvals
                   SET status = ?
                   WHERE approval_id = ? AND status IN (?, ?) AND expires_at <= ?""",
                (
                    ApprovalStatus.EXPIRED.value,
                    str(row["approval_id"]),
                    ApprovalStatus.PENDING.value,
                    ApprovalStatus.APPROVED.value,
                    now_str,
                ),
            )
            if cursor.rowcount == 1:
                rec = _row_to_record(row)
                append_audit_event_in_tx(
                    db,
                    event_type=AuditEventType.APPROVAL_EXPIRED,
                    occurred_at=now_str,
                    principal_id=rec.principal_id,
                    session_id=rec.session_id,
                    approval_id=rec.approval_id,
                    tool_name=rec.tool_name,
                    tool_version=rec.tool_version,
                    risk_level=rec.risk_level,
                    required_scopes=rec.required_scopes,
                    action_digest=rec.action_digest,
                )
        return len(overdue_rows)

    def expire_overdue_approvals(self, *, now: datetime | None = None) -> int:
        """Transition any overdue pending/approved records to ``expired``."""
        current_time = utc_now() if now is None else _require_utc_aware(now, field_name="now")
        now_str = _format_utc(current_time)
        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            count = self._expire_overdue_in_tx(db, now_str)
            db.execute("COMMIT")
            return count
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    def get_approval(self, approval_id: str, *, now: datetime | None = None) -> ApprovalRecord:
        """Fetch one approval record after enforcing expiration."""
        current_time = utc_now() if now is None else _require_utc_aware(now, field_name="now")
        now_str = _format_utc(current_time)
        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._expire_overdue_in_tx(db, now_str)
            row = db.execute(
                "SELECT * FROM tool_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

        if row is None:
            raise ApprovalNotFoundError("Approval record not found.")
        return _row_to_record(row)

    def list_approvals(
        self,
        *,
        status_filter: ApprovalStatus | None = None,
        limit: int = 100,
        now: datetime | None = None,
    ) -> tuple[ApprovalRecord, ...]:
        """List approval records ordered newest-first after enforcing expiration."""
        current_time = utc_now() if now is None else _require_utc_aware(now, field_name="now")
        now_str = _format_utc(current_time)
        bounded_limit = max(1, min(int(limit), 500))
        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._expire_overdue_in_tx(db, now_str)
            if status_filter is not None:
                rows = db.execute(
                    """SELECT * FROM tool_approvals
                       WHERE status = ?
                       ORDER BY created_at DESC, approval_id DESC
                       LIMIT ?""",
                    (status_filter.value, bounded_limit),
                ).fetchall()
            else:
                rows = db.execute(
                    """SELECT * FROM tool_approvals
                       ORDER BY created_at DESC, approval_id DESC
                       LIMIT ?""",
                    (bounded_limit,),
                ).fetchall()
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

        return tuple(_row_to_record(row) for row in rows)

    def _decide_pending(
        self,
        approval_id: str,
        target_status: ApprovalStatus,
        *,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        if target_status not in (ApprovalStatus.APPROVED, ApprovalStatus.DENIED):
            raise ValueError("Decision target status must be approved or denied.")
        current_time = utc_now() if now is None else _require_utc_aware(now, field_name="now")
        now_str = _format_utc(current_time)
        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            if target_status is ApprovalStatus.APPROVED and is_emergency_stop_active_in_tx(db):
                db.execute("COMMIT")
                raise EmergencyStopActiveError(
                    "Emergency stop is active; approving requests is blocked."
                )
            self._expire_overdue_in_tx(db, now_str)
            existing = db.execute(
                "SELECT * FROM tool_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if existing is None:
                db.execute("COMMIT")
                raise ApprovalNotFoundError("Approval record not found.")

            current_status = str(existing["status"])
            if current_status != ApprovalStatus.PENDING.value:
                db.execute("COMMIT")
                raise ApprovalTransitionError(
                    f"invalid_status_{current_status}",
                    f"Approval cannot transition from '{current_status}' to '{target_status.value}'.",
                )

            cursor = db.execute(
                """UPDATE tool_approvals
                   SET status = ?, decided_at = ?
                   WHERE approval_id = ? AND status = ? AND expires_at > ?""",
                (
                    target_status.value,
                    now_str,
                    approval_id,
                    ApprovalStatus.PENDING.value,
                    now_str,
                ),
            )
            if cursor.rowcount != 1:
                db.execute("ROLLBACK")
                raise ApprovalTransitionError(
                    "transition_conflict",
                    "Approval state changed concurrently and could not be updated.",
                )
            updated = db.execute(
                "SELECT * FROM tool_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            assert updated is not None
            updated_rec = _row_to_record(updated)
            append_audit_event_in_tx(
                db,
                event_type=(
                    AuditEventType.APPROVAL_APPROVED
                    if target_status is ApprovalStatus.APPROVED
                    else AuditEventType.APPROVAL_DENIED
                ),
                occurred_at=now_str,
                principal_id=updated_rec.principal_id,
                session_id=updated_rec.session_id,
                approval_id=updated_rec.approval_id,
                tool_name=updated_rec.tool_name,
                tool_version=updated_rec.tool_version,
                risk_level=updated_rec.risk_level,
                required_scopes=updated_rec.required_scopes,
                action_digest=updated_rec.action_digest,
            )
            db.execute("COMMIT")
        except (ApprovalNotFoundError, ApprovalTransitionError):
            raise
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

        return updated_rec

    def approve(self, approval_id: str, *, now: datetime | None = None) -> ApprovalRecord:
        """Transition a pending, unexpired approval to ``approved`` (no execution)."""
        return self._decide_pending(approval_id, ApprovalStatus.APPROVED, now=now)

    def deny(self, approval_id: str, *, now: datetime | None = None) -> ApprovalRecord:
        """Transition a pending, unexpired approval to ``denied``."""
        return self._decide_pending(approval_id, ApprovalStatus.DENIED, now=now)

    def revoke(self, approval_id: str, *, now: datetime | None = None) -> ApprovalRecord:
        """Transition a ``pending`` or ``approved`` record to ``revoked``."""
        current_time = utc_now() if now is None else _require_utc_aware(now, field_name="now")
        now_str = _format_utc(current_time)
        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._expire_overdue_in_tx(db, now_str)
            existing = db.execute(
                "SELECT * FROM tool_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if existing is None:
                db.execute("COMMIT")
                raise ApprovalNotFoundError("Approval record not found.")

            current_status = str(existing["status"])
            if current_status not in (
                ApprovalStatus.PENDING.value,
                ApprovalStatus.APPROVED.value,
            ):
                db.execute("COMMIT")
                raise ApprovalTransitionError(
                    f"invalid_status_{current_status}",
                    f"Approval cannot be revoked from status '{current_status}'.",
                )

            cursor = db.execute(
                """UPDATE tool_approvals
                   SET status = ?, revoked_at = ?
                   WHERE approval_id = ? AND status IN (?, ?)""",
                (
                    ApprovalStatus.REVOKED.value,
                    now_str,
                    approval_id,
                    ApprovalStatus.PENDING.value,
                    ApprovalStatus.APPROVED.value,
                ),
            )
            if cursor.rowcount != 1:
                db.execute("ROLLBACK")
                raise ApprovalTransitionError(
                    "transition_conflict",
                    "Approval state changed concurrently and could not be revoked.",
                )
            updated = db.execute(
                "SELECT * FROM tool_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            assert updated is not None
            updated_rec = _row_to_record(updated)
            append_audit_event_in_tx(
                db,
                event_type=AuditEventType.APPROVAL_REVOKED,
                occurred_at=now_str,
                principal_id=updated_rec.principal_id,
                session_id=updated_rec.session_id,
                approval_id=updated_rec.approval_id,
                tool_name=updated_rec.tool_name,
                tool_version=updated_rec.tool_version,
                risk_level=updated_rec.risk_level,
                required_scopes=updated_rec.required_scopes,
                action_digest=updated_rec.action_digest,
            )
            db.execute("COMMIT")
        except (ApprovalNotFoundError, ApprovalTransitionError):
            raise
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

        return updated_rec

    def _consume_approved_action_in_tx(
        self,
        db: sqlite3.Connection,
        *,
        approval_id: str,
        expected_action_digest: str,
        principal_id: str,
        session_id: str,
        now_str: str,
    ) -> ApprovalConsumeResult:
        """Consume an approved record inside the caller's open ``BEGIN IMMEDIATE`` tx.

        Does NOT commit or close ``db``. Callers must commit or roll back atomically
        alongside any paired journal reservation.
        """
        if is_emergency_stop_active_in_tx(db):
            return ApprovalConsumeResult(
                ok=False,
                reason_code="emergency_stop_active",
                message="Emergency stop is active; approval consumption is blocked.",
            )
        self._expire_overdue_in_tx(db, now_str)
        existing = db.execute(
            "SELECT * FROM tool_approvals WHERE approval_id = ?",
            (approval_id,),
        ).fetchone()
        if existing is None:
            return ApprovalConsumeResult(
                ok=False,
                reason_code="not_found",
                message="Approval record not found.",
            )

        current_status = str(existing["status"])
        if current_status != ApprovalStatus.APPROVED.value:
            return ApprovalConsumeResult(
                ok=False,
                reason_code=f"invalid_status_{current_status}",
                message=f"Approval is not consumable in status '{current_status}'.",
            )

        stored_digest = str(existing["action_digest"])
        if not isinstance(expected_action_digest, str) or not secrets.compare_digest(
            stored_digest, expected_action_digest
        ):
            return ApprovalConsumeResult(
                ok=False,
                reason_code="action_digest_mismatch",
                message="Approval digest does not match the expected exact action.",
            )

        if (
            str(existing["principal_id"]) != principal_id
            or str(existing["session_id"]) != session_id
        ):
            return ApprovalConsumeResult(
                ok=False,
                reason_code="context_mismatch",
                message="Approval principal or session does not match.",
            )

        cursor = db.execute(
            """UPDATE tool_approvals
               SET status = ?, consumed_at = ?
               WHERE approval_id = ?
                 AND status = ?
                 AND expires_at > ?
                 AND action_digest = ?
                 AND principal_id = ?
                 AND session_id = ?""",
            (
                ApprovalStatus.CONSUMED.value,
                now_str,
                approval_id,
                ApprovalStatus.APPROVED.value,
                now_str,
                expected_action_digest,
                principal_id,
                session_id,
            ),
        )
        if cursor.rowcount != 1:
            return ApprovalConsumeResult(
                ok=False,
                reason_code="consume_conflict",
                message="Approval could not be consumed atomically.",
            )

        updated = db.execute(
            "SELECT * FROM tool_approvals WHERE approval_id = ?",
            (approval_id,),
        ).fetchone()
        assert updated is not None
        updated_rec = _row_to_record(updated)
        append_audit_event_in_tx(
            db,
            event_type=AuditEventType.APPROVAL_CONSUMED,
            occurred_at=now_str,
            principal_id=updated_rec.principal_id,
            session_id=updated_rec.session_id,
            approval_id=updated_rec.approval_id,
            tool_name=updated_rec.tool_name,
            tool_version=updated_rec.tool_version,
            risk_level=updated_rec.risk_level,
            required_scopes=updated_rec.required_scopes,
            action_digest=updated_rec.action_digest,
        )
        return ApprovalConsumeResult(
            ok=True,
            reason_code="consumed",
            message="Approval consumed (single-use only; no tool execution performed).",
            approval=updated_rec,
        )

    def consume_approved_action(
        self,
        *,
        approval_id: str,
        expected_action_digest: str,
        principal_id: str,
        session_id: str,
        now: datetime | None = None,
    ) -> ApprovalConsumeResult:
        """Atomically consume a single ``approved`` record for the exact action.

        Uses SQLite ``BEGIN IMMEDIATE`` plus a conditional ``UPDATE`` so
        concurrent attempts yield at most one success.
        """
        current_time = utc_now() if now is None else _require_utc_aware(now, field_name="now")
        now_str = _format_utc(current_time)
        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            result = self._consume_approved_action_in_tx(
                db,
                approval_id=approval_id,
                expected_action_digest=expected_action_digest,
                principal_id=principal_id,
                session_id=session_id,
                now_str=now_str,
            )
            if result.ok or result.reason_code.startswith("invalid_status_expired"):
                db.execute("COMMIT")
            else:
                db.execute("COMMIT")
            return result
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()
