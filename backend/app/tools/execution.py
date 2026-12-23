"""Approval-bound, atomic, single-file workspace execution service (M7.4).

Applies exactly ONE previously proposed file change (``modify`` or ``create``)
bound to a valid, unconsumed M6 approval for ``workspace.apply_proposal_change``.

Safety guarantees:
- Re-verifies approval, action digest, proposal acceptance, freshness, workspace
  allowlist, containment, ADS/reparse-point rules, and file hashes independently.
- Atomically consumes the approval, inserts the execution journal reservation,
  and appends ``approval_consumed`` inside a single SQLite ``BEGIN IMMEDIATE`` tx.
- Stages content in the target directory using ``O_CREAT | O_EXCL``, ``flush()``,
  ``os.fsync()``, and SHA-256 verification before replacement/creation.
- Holds a fresh ``BEGIN IMMEDIATE`` transaction (checking emergency stop!) across
  the short atomic filesystem operation:
    - ``modify``: Windows ``ReplaceFileW`` (preserves ACL/security metadata; never
      truncates-and-rewrites). POSIX: ``os.replace``.
    - ``create``: Windows ``MoveFileExW(..., 0)`` (atomic no-overwrite).
      POSIX: ``os.link`` + ``os.unlink``.
- Provides idempotent startup crash recovery (``recover_incomplete_executions``)
  that reconciles already-applied writes, interrupts incomplete staged writes
  without auto-applying them, and never overwrites unexpected user files.
"""

from __future__ import annotations

import ctypes
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from app.core.database import (
    DEFAULT_BUSY_TIMEOUT_MS,
    DEFAULT_CONNECT_TIMEOUT_SECONDS,
    _open_connection,
    _resolve_db_path,
)
from app.tools.approvals import (
    ApprovalNotFoundError,
    ApprovalService,
    ApprovalStatus,
    compute_action_digest,
)
from app.tools.audit import AuditEventType, append_audit_event_in_tx
from app.tools.contracts import PermissionScope, ToolRiskLevel
from app.tools.emergency_stop import (
    EmergencyStopActiveError,
    is_emergency_stop_active_in_tx,
)
from app.tools.proposals import (
    MAX_NEW_FILE_BYTES,
    MAX_SINGLE_FILE_BYTES,
    ProposalNotFoundError,
    ProposalService,
    ProposalStaleError,
    ProposalStateError,
    ProposalValidationError,
    _read_bounded_bytes,
)
from app.tools.registry import ToolRegistry
from app.tools.workspace import (
    WorkspaceDisabledError,
    WorkspaceError,
    WorkspaceNotFoundError,
    WorkspacePathError,
    WorkspacePreviewError,
    WorkspaceService,
    _classify_previewability,
    _is_reparse_point,
    _resolve_contained_path,
)
from app.tools.workspace_change_tool import (
    WORKSPACE_APPLY_TOOL_NAME,
    WORKSPACE_APPLY_TOOL_VERSION,
)

EXECUTION_ID_BYTES = 16
STAGING_PREFIX = ".ghost-stage-"
STAGING_SUFFIX = ".tmp"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

ExecutionState = Literal[
    "reserved",
    "staged",
    "applied",
    "interrupted",
    "conflict",
    "recovery_required",
    "failed",
]


class ExecutionError(Exception):
    """Base error for workspace execution failures with sanitized messages."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class ExecutionConflictError(ExecutionError):
    """Raised when an approval was already reserved/executed or target conflicted."""


class ExecutionVerificationError(ExecutionError):
    """Raised when approval, proposal, hash, or tool bindings fail verification."""


class ExecutionRecord(BaseModel):
    """Immutable view of a durable workspace change execution journal entry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    execution_id: str
    approval_id: str
    tool_name: str
    tool_version: str
    action_digest: str
    workspace_id: str
    proposal_id: str
    change_index: int
    relative_path: str
    operation: Literal["modify", "create"]
    base_sha256: str | None = None
    proposed_sha256: str
    staging_name: str | None = None
    state: ExecutionState
    reason_code: str | None = None
    created_at: str
    updated_at: str
    staged_at: str | None = None
    completed_at: str | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "execution_id": self.execution_id,
            "approval_id": self.approval_id,
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "action_digest": self.action_digest,
            "workspace_id": self.workspace_id,
            "proposal_id": self.proposal_id,
            "change_index": self.change_index,
            "relative_path": self.relative_path,
            "operation": self.operation,
            "base_sha256": self.base_sha256,
            "proposed_sha256": self.proposed_sha256,
            "state": self.state,
            "reason_code": self.reason_code,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "staged_at": self.staged_at,
            "completed_at": self.completed_at,
        }


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_ghost_staging_name(name: str | None) -> bool:
    return bool(
        isinstance(name, str)
        and name.startswith(STAGING_PREFIX)
        and name.endswith(STAGING_SUFFIX)
        and "/" not in name
        and "\\" not in name
        and ":" not in name
    )


def _safe_remove_staging(parent_dir: Path, staging_name: str | None) -> None:
    """Remove only a positively identified GHOST staging file inside ``parent_dir``."""
    if not _is_ghost_staging_name(staging_name):
        return
    assert staging_name is not None
    staging_path = parent_dir / staging_name
    try:
        if os.path.lexists(staging_path) and not _is_reparse_point(staging_path):
            st = os.lstat(staging_path)
            if stat.S_ISREG(st.st_mode):
                os.unlink(staging_path)
    except (OSError, WorkspacePathError):
        pass


def _write_staging_file(parent_dir: Path, execution_id: str, data: bytes) -> str:
    """Atomically create, write, flush, fsync, and verify a staging file."""
    staging_name = f"{STAGING_PREFIX}{execution_id}-{secrets.token_hex(6)}{STAGING_SUFFIX}"
    staging_path = parent_dir / staging_name
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(str(staging_path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        _safe_remove_staging(parent_dir, staging_name)
        raise
    return staging_name


def atomic_replace_existing(staging_path: Path, target_path: Path) -> None:
    """Atomically replace an existing regular file preserving security metadata on Windows."""
    if os.name == "nt":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        replace_file_w = kernel32.ReplaceFileW
        replace_file_w.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        replace_file_w.restype = ctypes.c_int
        ok = replace_file_w(str(target_path), str(staging_path), None, 0, None, None)
        if not ok:
            err = ctypes.get_last_error()
            raise OSError(err, "Atomic file replacement failed.")
    else:
        os.replace(str(staging_path), str(target_path))


def atomic_create_no_overwrite(staging_path: Path, target_path: Path) -> None:
    """Atomically move ``staging_path`` to ``target_path`` only if target does not exist."""
    if os.name == "nt":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        move_file_ex_w = kernel32.MoveFileExW
        move_file_ex_w.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_uint32,
        ]
        move_file_ex_w.restype = ctypes.c_int
        ok = move_file_ex_w(str(staging_path), str(target_path), 0)
        if not ok:
            err = ctypes.get_last_error()
            if err in (80, 183):  # ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS
                raise FileExistsError("Target file already exists.")
            raise OSError(err, "Atomic file creation failed.")
    else:
        os.link(str(staging_path), str(target_path))
        os.unlink(str(staging_path))


def _row_to_execution(row: sqlite3.Row) -> ExecutionRecord:
    return ExecutionRecord(
        execution_id=str(row["execution_id"]),
        approval_id=str(row["approval_id"]),
        tool_name=str(row["tool_name"]),
        tool_version=str(row["tool_version"]),
        action_digest=str(row["action_digest"]),
        workspace_id=str(row["workspace_id"]),
        proposal_id=str(row["proposal_id"]),
        change_index=int(row["change_index"]),
        relative_path=str(row["relative_path"]),
        operation=str(row["operation"]),  # type: ignore[arg-type]
        base_sha256=str(row["base_sha256"]) if row["base_sha256"] is not None else None,
        proposed_sha256=str(row["proposed_sha256"]),
        staging_name=str(row["staging_name"]) if row["staging_name"] is not None else None,
        state=str(row["state"]),  # type: ignore[arg-type]
        reason_code=str(row["reason_code"]) if row["reason_code"] is not None else None,
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
        staged_at=str(row["staged_at"]) if row["staged_at"] is not None else None,
        completed_at=str(row["completed_at"]) if row["completed_at"] is not None else None,
    )


class WorkspaceExecutionService:
    """Applies one approved ``workspace.apply_proposal_change`` action atomically."""

    def __init__(
        self,
        *,
        registry: ToolRegistry,
        approval_service: ApprovalService,
        workspace_service: WorkspaceService | None = None,
        proposal_service: ProposalService | None = None,
        db_path: Path | str | None = None,
        timeout: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    ) -> None:
        if not isinstance(registry, ToolRegistry) or not registry.is_frozen:
            raise ValueError("WorkspaceExecutionService requires a frozen ToolRegistry.")
        self._registry = registry
        self._approvals = approval_service
        self._db_path = db_path
        self._timeout = timeout
        self._busy_timeout_ms = busy_timeout_ms
        self._workspaces = workspace_service or WorkspaceService(
            db_path=db_path, timeout=timeout, busy_timeout_ms=busy_timeout_ms
        )
        self._proposals = proposal_service or ProposalService(
            db_path=db_path,
            workspace_service=self._workspaces,
            timeout=timeout,
            busy_timeout_ms=busy_timeout_ms,
        )

    def _open_tx(self) -> sqlite3.Connection:
        path = _resolve_db_path(self._db_path)
        return _open_connection(
            path,
            timeout=self._timeout,
            busy_timeout_ms=self._busy_timeout_ms,
            isolation_level=None,
        )

    def _record_terminal_state(
        self,
        execution_id: str,
        *,
        state: ExecutionState,
        reason_code: str,
        event_type: AuditEventType,
        principal_id: str,
        session_id: str,
        approval_id: str,
        tool_name: str,
        tool_version: str,
        action_digest: str,
        now_str: str,
        clear_staging: bool = True,
    ) -> ExecutionRecord:
        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            if clear_staging:
                db.execute(
                    """UPDATE workspace_change_executions
                       SET state = ?, reason_code = ?, staging_name = NULL,
                           updated_at = ?, completed_at = ?
                       WHERE execution_id = ?""",
                    (state, reason_code, now_str, now_str, execution_id),
                )
            else:
                db.execute(
                    """UPDATE workspace_change_executions
                       SET state = ?, reason_code = ?, updated_at = ?, completed_at = ?
                       WHERE execution_id = ?""",
                    (state, reason_code, now_str, now_str, execution_id),
                )
            append_audit_event_in_tx(
                db,
                event_type=event_type,
                occurred_at=now_str,
                principal_id=principal_id,
                session_id=session_id,
                approval_id=approval_id,
                tool_name=tool_name,
                tool_version=tool_version,
                risk_level=ToolRiskLevel.REVERSIBLE_WRITE,
                required_scopes=(
                    PermissionScope.PROJECT_MODIFY,
                    PermissionScope.FILESYSTEM_WRITE,
                ),
                action_digest=action_digest,
            )
            row = db.execute(
                "SELECT * FROM workspace_change_executions WHERE execution_id = ?",
                (execution_id,),
            ).fetchone()
            db.execute("COMMIT")
            assert row is not None
            return _row_to_execution(row)
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    def apply_approved_change(
        self,
        *,
        proposal_id: str,
        change_index: int,
        approval_id: str,
        principal_id: str,
        session_id: str,
    ) -> ExecutionRecord:
        """Verify, reserve, stage, and atomically apply one approved file change."""
        now_dt = _utc_now()
        now_str = _format_utc(now_dt)

        # 1. Load and independently verify the approval record.
        try:
            approval = self._approvals.get_approval(approval_id, now=now_dt)
        except ApprovalNotFoundError as exc:
            raise ExecutionVerificationError("approval_not_found", "Approval record not found.") from exc

        if approval.status is not ApprovalStatus.APPROVED:
            raise ExecutionVerificationError(
                f"invalid_approval_status_{approval.status.value}",
                f"Approval cannot be applied in status '{approval.status.value}'.",
            )
        if approval.tool_name != WORKSPACE_APPLY_TOOL_NAME:
            raise ExecutionVerificationError("wrong_tool", "Approval is not for workspace file application.")
        if approval.tool_version != WORKSPACE_APPLY_TOOL_VERSION:
            raise ExecutionVerificationError("wrong_tool_version", "Approval tool version does not match.")
        if approval.principal_id != principal_id or approval.session_id != session_id:
            raise ExecutionVerificationError("context_mismatch", "Approval principal or session does not match.")

        # Revalidate raw arguments through frozen ToolRegistry.
        raw_args = approval.arguments_copy()
        validated = self._registry.validate_arguments(WORKSPACE_APPLY_TOOL_NAME, raw_args)
        expected_digest = compute_action_digest(
            tool_name=validated.name,
            tool_version=validated.version,
            risk_level=validated.risk_level,
            required_scopes=validated.required_scopes,
            canonical_arguments_json=validated.canonical_arguments_json,
            principal_id=principal_id,
            session_id=session_id,
        )
        if not secrets.compare_digest(approval.action_digest, expected_digest):
            raise ExecutionVerificationError("action_digest_mismatch", "Approval action digest mismatch.")

        args = validated.arguments_copy()
        if args["proposal_id"] != proposal_id or args["change_index"] != change_index:
            raise ExecutionVerificationError("route_binding_mismatch", "Approval does not match this proposal change.")

        workspace_id = str(args["workspace_id"])
        rel_path = str(args["relative_path"])
        operation: Literal["modify", "create"] = args["operation"]
        base_sha256: str | None = args["base_sha256"]
        proposed_sha256 = str(args["proposed_sha256"])

        # 2. Load and verify the stored accepted proposal & exact change bytes.
        proposal = self._proposals.get_proposal(proposal_id)
        if proposal.workspace_id != workspace_id:
            raise ExecutionVerificationError("workspace_mismatch", "Proposal workspace does not match approval.")
        if proposal.stale:
            raise ProposalStaleError("Proposal is stale and cannot be applied.")
        if proposal.status != "accepted":
            raise ProposalStateError("Proposal must be accepted before applying changes.")

        changes = proposal.plan.get("changes", [])
        if change_index < 0 or change_index >= len(changes):
            raise ExecutionVerificationError("invalid_change_index", "Proposal change index not found.")
        change = changes[change_index]
        if (
            change.get("path") != rel_path
            or change.get("operation") != operation
            or change.get("base_sha256") != base_sha256
        ):
            raise ExecutionVerificationError("proposal_binding_mismatch", "Stored proposal change does not match approval.")

        stored_proposed_hash = change.get("proposed_sha256")
        proposed_content = change.get("proposed_content")
        if (
            not isinstance(stored_proposed_hash, str)
            or not _SHA256_HEX_RE.match(stored_proposed_hash)
            or not isinstance(proposed_content, str)
        ):
            raise ProposalValidationError("Stored proposal change is missing valid content or hash.")
        proposed_bytes = proposed_content.encode("utf-8")
        if len(proposed_bytes) > MAX_NEW_FILE_BYTES:
            raise ProposalValidationError("Proposed file content exceeds maximum size limit.")
        computed_proposed_hash = _sha256_bytes(proposed_bytes)
        if not secrets.compare_digest(computed_proposed_hash, stored_proposed_hash) or not secrets.compare_digest(
            computed_proposed_hash, proposed_sha256
        ):
            raise ExecutionVerificationError("proposed_hash_mismatch", "Proposed content hash mismatch.")

        # 3. Validate workspace root, containment, exclusions, and expected file state.
        _, root_path = self._workspaces._get_enabled_workspace_root(workspace_id)
        target_path, canonical_rel = _resolve_contained_path(
            root_path,
            rel_path,
            allow_root=False,
            allow_missing_leaf=(operation == "create"),
        )
        previewable, reason = _classify_previewability(target_path.name, len(proposed_bytes))
        if not previewable:
            raise ProposalValidationError(f"Target file cannot be written ({reason or 'unsupported_type'}).")

        self._verify_target_precondition(target_path, operation, base_sha256)

        # 4. Atomically consume approval + insert journal reservation + audit APPROVAL_CONSUMED.
        execution_id = secrets.token_urlsafe(EXECUTION_ID_BYTES)
        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            if is_emergency_stop_active_in_tx(db):
                db.execute("COMMIT")
                raise EmergencyStopActiveError("Emergency stop is active; file application is blocked.")

            existing_exec = db.execute(
                "SELECT execution_id FROM workspace_change_executions WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if existing_exec is not None:
                db.execute("COMMIT")
                raise ExecutionConflictError("duplicate_execution", "This approval already has an execution record.")

            consume_res = self._approvals._consume_approved_action_in_tx(
                db,
                approval_id=approval_id,
                expected_action_digest=expected_digest,
                principal_id=principal_id,
                session_id=session_id,
                now_str=now_str,
            )
            if not consume_res.ok:
                db.execute("COMMIT")
                raise ExecutionVerificationError(consume_res.reason_code, consume_res.message)

            db.execute(
                """INSERT INTO workspace_change_executions (
                    execution_id, approval_id, tool_name, tool_version, action_digest,
                    workspace_id, proposal_id, change_index, relative_path, operation,
                    base_sha256, proposed_sha256, state, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'reserved', ?, ?)""",
                (
                    execution_id,
                    approval_id,
                    WORKSPACE_APPLY_TOOL_NAME,
                    WORKSPACE_APPLY_TOOL_VERSION,
                    expected_digest,
                    workspace_id,
                    proposal_id,
                    change_index,
                    canonical_rel,
                    operation,
                    base_sha256,
                    computed_proposed_hash,
                    now_str,
                    now_str,
                ),
            )
            db.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise ExecutionConflictError("duplicate_execution", "This approval is already reserved.") from exc
        except (EmergencyStopActiveError, ExecutionConflictError, ExecutionVerificationError):
            raise
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

        # 5. Stage file on the same filesystem directory with fsync + hash check.
        parent_dir = target_path.parent
        staging_name: str | None = None
        try:
            target_recheck, _ = _resolve_contained_path(
                root_path, canonical_rel, allow_root=False, allow_missing_leaf=(operation == "create")
            )
            self._verify_target_precondition(target_recheck, operation, base_sha256)
            staging_name = _write_staging_file(parent_dir, execution_id, proposed_bytes)
            staged_bytes = _read_bounded_bytes(parent_dir / staging_name, MAX_NEW_FILE_BYTES)
            if not secrets.compare_digest(_sha256_bytes(staged_bytes), computed_proposed_hash):
                raise ExecutionError("staging_hash_mismatch", "Staged file hash verification failed.")
            staged_at = _format_utc(_utc_now())
            db = self._open_tx()
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """UPDATE workspace_change_executions
                       SET state = 'staged', staging_name = ?, staged_at = ?, updated_at = ?
                       WHERE execution_id = ? AND state = 'reserved'""",
                    (staging_name, staged_at, staged_at, execution_id),
                )
                db.execute("COMMIT")
            finally:
                db.close()
        except BaseException:
            _safe_remove_staging(parent_dir, staging_name)
            self._record_terminal_state(
                execution_id,
                state="failed",
                reason_code="staging_failed",
                event_type=AuditEventType.WORKSPACE_CHANGE_FAILED,
                principal_id=principal_id,
                session_id=session_id,
                approval_id=approval_id,
                tool_name=WORKSPACE_APPLY_TOOL_NAME,
                tool_version=WORKSPACE_APPLY_TOOL_VERSION,
                action_digest=expected_digest,
                now_str=_format_utc(_utc_now()),
            )
            raise

        # 6. Final safety check + atomic filesystem op inside BEGIN IMMEDIATE.
        assert staging_name is not None
        staging_path = parent_dir / staging_name
        final_time = _format_utc(_utc_now())
        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            if is_emergency_stop_active_in_tx(db):
                db.execute("COMMIT")
                _safe_remove_staging(parent_dir, staging_name)
                self._record_terminal_state(
                    execution_id,
                    state="interrupted",
                    reason_code="emergency_stop_active",
                    event_type=AuditEventType.WORKSPACE_CHANGE_INTERRUPTED,
                    principal_id=principal_id,
                    session_id=session_id,
                    approval_id=approval_id,
                    tool_name=WORKSPACE_APPLY_TOOL_NAME,
                    tool_version=WORKSPACE_APPLY_TOOL_VERSION,
                    action_digest=expected_digest,
                    now_str=final_time,
                )
                raise EmergencyStopActiveError("Emergency stop activated before final write; change was not applied.")

            # Revalidate target right before atomic replacement/creation.
            final_target, _ = _resolve_contained_path(
                root_path, canonical_rel, allow_root=False, allow_missing_leaf=(operation == "create")
            )
            self._verify_target_precondition(final_target, operation, base_sha256)

            if operation == "modify":
                atomic_replace_existing(staging_path, final_target)
            else:
                atomic_create_no_overwrite(staging_path, final_target)

            db.execute(
                """UPDATE workspace_change_executions
                   SET state = 'applied', staging_name = NULL, reason_code = NULL,
                       updated_at = ?, completed_at = ?
                   WHERE execution_id = ? AND state = 'staged'""",
                (final_time, final_time, execution_id),
            )
            append_audit_event_in_tx(
                db,
                event_type=AuditEventType.WORKSPACE_CHANGE_APPLIED,
                occurred_at=final_time,
                principal_id=principal_id,
                session_id=session_id,
                approval_id=approval_id,
                tool_name=WORKSPACE_APPLY_TOOL_NAME,
                tool_version=WORKSPACE_APPLY_TOOL_VERSION,
                risk_level=ToolRiskLevel.REVERSIBLE_WRITE,
                required_scopes=(
                    PermissionScope.PROJECT_MODIFY,
                    PermissionScope.FILESYSTEM_WRITE,
                ),
                action_digest=expected_digest,
            )
            row = db.execute(
                "SELECT * FROM workspace_change_executions WHERE execution_id = ?",
                (execution_id,),
            ).fetchone()
            db.execute("COMMIT")
            assert row is not None
            return _row_to_execution(row)
        except EmergencyStopActiveError:
            raise
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            _safe_remove_staging(parent_dir, staging_name)
            self._record_terminal_state(
                execution_id,
                state="failed",
                reason_code="apply_failed",
                event_type=AuditEventType.WORKSPACE_CHANGE_FAILED,
                principal_id=principal_id,
                session_id=session_id,
                approval_id=approval_id,
                tool_name=WORKSPACE_APPLY_TOOL_NAME,
                tool_version=WORKSPACE_APPLY_TOOL_VERSION,
                action_digest=expected_digest,
                now_str=_format_utc(_utc_now()),
            )
            raise
        finally:
            db.close()

    def _verify_target_precondition(
        self,
        target_path: Path,
        operation: Literal["modify", "create"],
        base_sha256: str | None,
    ) -> None:
        if operation == "modify":
            if not base_sha256 or not os.path.lexists(target_path):
                raise ProposalStaleError("Target file no longer exists.")
            if _is_reparse_point(target_path):
                raise WorkspacePathError("Target file is a symbolic link or reparse point.")
            st = os.lstat(target_path)
            if not stat.S_ISREG(st.st_mode):
                raise ProposalStaleError("Target is not a regular file.")
            current_hash = _sha256_bytes(_read_bounded_bytes(target_path, MAX_SINGLE_FILE_BYTES))
            if not secrets.compare_digest(current_hash, base_sha256):
                raise ProposalStaleError("Target file changed since approval.")
        else:
            if os.path.lexists(target_path):
                raise ExecutionConflictError("create_target_exists", "Create target already exists.")

    def list_executions(
        self,
        *,
        proposal_id: str | None = None,
        limit: int = 100,
    ) -> tuple[ExecutionRecord, ...]:
        bounded_limit = max(1, min(limit, 500))
        db = self._open_tx()
        try:
            if proposal_id is not None:
                rows = db.execute(
                    "SELECT * FROM workspace_change_executions WHERE proposal_id = ? ORDER BY created_at DESC LIMIT ?",
                    (proposal_id, bounded_limit),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM workspace_change_executions ORDER BY created_at DESC LIMIT ?",
                    (bounded_limit,),
                ).fetchall()
        finally:
            db.close()
        return tuple(_row_to_execution(row) for row in rows)

    def recover_incomplete_executions(self) -> tuple[ExecutionRecord, ...]:
        """Idempotently reconcile any ``reserved`` or ``staged`` journal records."""
        db = self._open_tx()
        try:
            rows = db.execute(
                """SELECT * FROM workspace_change_executions
                   WHERE state IN ('reserved', 'staged')
                   ORDER BY created_at ASC"""
            ).fetchall()
        finally:
            db.close()

        recovered: list[ExecutionRecord] = []
        now_str = _format_utc(_utc_now())

        for row in rows:
            rec = _row_to_execution(row)
            try:
                _, root_path = self._workspaces._get_enabled_workspace_root(rec.workspace_id)
            except (WorkspaceNotFoundError, WorkspaceDisabledError, WorkspacePathError):
                recovered.append(
                    self._record_terminal_state(
                        rec.execution_id,
                        state="recovery_required",
                        reason_code="workspace_unavailable",
                        event_type=AuditEventType.WORKSPACE_CHANGE_FAILED,
                        principal_id="system_recovery",
                        session_id="startup",
                        approval_id=rec.approval_id,
                        tool_name=rec.tool_name,
                        tool_version=rec.tool_version,
                        action_digest=rec.action_digest,
                        now_str=now_str,
                        clear_staging=False,
                    )
                )
                continue

            try:
                target_path, _ = _resolve_contained_path(
                    root_path,
                    rec.relative_path,
                    allow_root=False,
                    allow_missing_leaf=(rec.operation == "create"),
                )
            except WorkspacePathError:
                recovered.append(
                    self._record_terminal_state(
                        rec.execution_id,
                        state="recovery_required",
                        reason_code="target_unsafe_or_reparse",
                        event_type=AuditEventType.WORKSPACE_CHANGE_FAILED,
                        principal_id="system_recovery",
                        session_id="startup",
                        approval_id=rec.approval_id,
                        tool_name=rec.tool_name,
                        tool_version=rec.tool_version,
                        action_digest=rec.action_digest,
                        now_str=now_str,
                        clear_staging=False,
                    )
                )
                continue

            parent_dir = target_path.parent
            exists = os.path.lexists(target_path)

            if exists:
                try:
                    if _is_reparse_point(target_path):
                        raise WorkspacePathError("Reparse point detected.")
                    st = os.lstat(target_path)
                    if not stat.S_ISREG(st.st_mode):
                        raise WorkspacePathError("Not a regular file.")
                    current_hash = _sha256_bytes(_read_bounded_bytes(target_path, MAX_NEW_FILE_BYTES))
                except (WorkspaceError, OSError):
                    recovered.append(
                        self._record_terminal_state(
                            rec.execution_id,
                            state="recovery_required",
                            reason_code="target_unreadable_or_oversized",
                            event_type=AuditEventType.WORKSPACE_CHANGE_FAILED,
                            principal_id="system_recovery",
                            session_id="startup",
                            approval_id=rec.approval_id,
                            tool_name=rec.tool_name,
                            tool_version=rec.tool_version,
                            action_digest=rec.action_digest,
                            now_str=now_str,
                            clear_staging=False,
                        )
                    )
                    continue

                if secrets.compare_digest(current_hash, rec.proposed_sha256):
                    _safe_remove_staging(parent_dir, rec.staging_name)
                    recovered.append(
                        self._record_terminal_state(
                            rec.execution_id,
                            state="applied",
                            reason_code="recovered_applied",
                            event_type=AuditEventType.WORKSPACE_CHANGE_RECOVERED,
                            principal_id="system_recovery",
                            session_id="startup",
                            approval_id=rec.approval_id,
                            tool_name=rec.tool_name,
                            tool_version=rec.tool_version,
                            action_digest=rec.action_digest,
                            now_str=now_str,
                        )
                    )
                elif rec.operation == "modify" and rec.base_sha256 and secrets.compare_digest(
                    current_hash, rec.base_sha256
                ):
                    _safe_remove_staging(parent_dir, rec.staging_name)
                    recovered.append(
                        self._record_terminal_state(
                            rec.execution_id,
                            state="interrupted",
                            reason_code="interrupted_base_intact",
                            event_type=AuditEventType.WORKSPACE_CHANGE_INTERRUPTED,
                            principal_id="system_recovery",
                            session_id="startup",
                            approval_id=rec.approval_id,
                            tool_name=rec.tool_name,
                            tool_version=rec.tool_version,
                            action_digest=rec.action_digest,
                            now_str=now_str,
                        )
                    )
                else:
                    recovered.append(
                        self._record_terminal_state(
                            rec.execution_id,
                            state="conflict",
                            reason_code="unexpected_target_content",
                            event_type=AuditEventType.WORKSPACE_CHANGE_FAILED,
                            principal_id="system_recovery",
                            session_id="startup",
                            approval_id=rec.approval_id,
                            tool_name=rec.tool_name,
                            tool_version=rec.tool_version,
                            action_digest=rec.action_digest,
                            now_str=now_str,
                            clear_staging=False,
                        )
                    )
            else:
                _safe_remove_staging(parent_dir, rec.staging_name)
                if rec.operation == "create":
                    recovered.append(
                        self._record_terminal_state(
                            rec.execution_id,
                            state="interrupted",
                            reason_code="interrupted_create_absent",
                            event_type=AuditEventType.WORKSPACE_CHANGE_INTERRUPTED,
                            principal_id="system_recovery",
                            session_id="startup",
                            approval_id=rec.approval_id,
                            tool_name=rec.tool_name,
                            tool_version=rec.tool_version,
                            action_digest=rec.action_digest,
                            now_str=now_str,
                        )
                    )
                else:
                    recovered.append(
                        self._record_terminal_state(
                            rec.execution_id,
                            state="conflict",
                            reason_code="modify_target_missing",
                            event_type=AuditEventType.WORKSPACE_CHANGE_FAILED,
                            principal_id="system_recovery",
                            session_id="startup",
                            approval_id=rec.approval_id,
                            tool_name=rec.tool_name,
                            tool_version=rec.tool_version,
                            action_digest=rec.action_digest,
                            now_str=now_str,
                            clear_staging=False,
                        )
                    )

        return tuple(recovered)
