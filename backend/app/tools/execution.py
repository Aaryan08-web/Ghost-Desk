"""Approval-bound, atomic, single-file workspace execution service (M7.4 / M7.4.1).

Applies exactly ONE previously proposed file change (``modify`` or ``create``)
bound to a valid, unconsumed M6 approval for ``workspace.apply_proposal_change``.

Hardened safety guarantees (M7.4.1):
- Enforces registry object identity: ``approval_service.registry is registry``.
- Generates and persists the execution-bound staging filename
  (``.ghost-stage-<execution_id>.tmp``) inside the durable ``reserved`` journal
  row *before* creating any file on disk.
- Platform-specific handle-level protection (Windows primary target):
  - Opens every directory component from workspace root to parent directory with
    ``FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`` and NO
    ``FILE_SHARE_DELETE``, verifying each is a non-reparse directory.
  - For ``modify``, holds a read handle on the target file with NO
    ``FILE_SHARE_WRITE``, verifies regular/non-reparse via
    ``GetFileInformationByHandle``, hashes directly from that handle, and keeps
    the write-blocking lease active across ``ReplaceFileW``.
  - For ``create``, holds the staging read lease (no ``FILE_SHARE_WRITE``)
    across ``MoveFileExW(..., 0)`` (atomic no-overwrite).
  - Fails closed on unsupported non-Windows platforms.
- Revalidates all DB-backed state (emergency stop, workspace enabled/path/key,
  proposal status/binding/content hash, journal row) inside the final
  ``BEGIN IMMEDIATE`` transaction immediately before the atomic filesystem op.
- Explicit execution phasing (``pre_apply`` / ``applying`` / ``post_apply``):
  once the atomic filesystem op may have taken effect, any subsequent DB/audit/
  commit failure rolls back SQLite and leaves the durable ``staged`` journal
  record intact for startup crash recovery (never falsely records ``failed``).
- Independently verifies the resulting target SHA-256 before reporting
  ``applied``.
- Safe cleanup verifies exact execution-bound staging name, regular/non-reparse
  type, and expected SHA-256 where available; unexpected files are preserved
  and marked ``recovery_required``.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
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
_EXECUTION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")

ExecutionState = Literal[
    "reserved",
    "staged",
    "applied",
    "interrupted",
    "conflict",
    "recovery_required",
    "failed",
]

# Win32 constants
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_GENERIC_READ = 0x80000000
_FILE_LIST_DIRECTORY = 0x0001
_FILE_READ_ATTRIBUTES = 0x0080
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_FILE_SHARE_DELETE = 0x00000004
_OPEN_EXISTING = 3
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400


class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", wintypes.DWORD),
        ("ftCreationTime", wintypes.FILETIME),
        ("ftLastAccessTime", wintypes.FILETIME),
        ("ftLastWriteTime", wintypes.FILETIME),
        ("dwVolumeSerialNumber", wintypes.DWORD),
        ("nFileSizeHigh", wintypes.DWORD),
        ("nFileSizeLow", wintypes.DWORD),
        ("nNumberOfLinks", wintypes.DWORD),
        ("nFileIndexHigh", wintypes.DWORD),
        ("nFileIndexLow", wintypes.DWORD),
    ]


FileIdentity = tuple[int, int, int]  # (volume_serial, file_index_high, file_index_low)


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


def _make_staging_name(execution_id: str) -> str:
    """Return the deterministic staging filename bound strictly to ``execution_id``."""
    if not _EXECUTION_ID_RE.match(execution_id):
        raise ValueError("Invalid execution ID format for staging filename.")
    return f"{STAGING_PREFIX}{execution_id}{STAGING_SUFFIX}"


def _is_valid_staging_name_for_execution(name: str | None, execution_id: str) -> bool:
    """Return True iff ``name`` is the exact staging name bound to ``execution_id``."""
    if not isinstance(name, str):
        return False
    if "/" in name or "\\" in name or ":" in name:
        return False
    try:
        expected = _make_staging_name(execution_id)
    except ValueError:
        return False
    return secrets.compare_digest(name, expected)


def _require_windows_platform() -> None:
    if os.name != "nt":
        raise ExecutionError(
            "unsupported_platform",
            "Safe handle-locked workspace file application is currently implemented for Windows only.",
        )


def _win32_kernel32():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.GetFileInformationByHandle.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
    ]
    k32.GetFileInformationByHandle.restype = wintypes.BOOL
    k32.ReadFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    k32.ReadFile.restype = wintypes.BOOL
    k32.SetFilePointerEx.argtypes = [
        ctypes.c_void_p,
        ctypes.c_longlong,
        ctypes.POINTER(ctypes.c_longlong),
        wintypes.DWORD,
    ]
    k32.SetFilePointerEx.restype = wintypes.BOOL
    return k32


def _read_handle_bounded(k32: Any, handle: int, max_bytes: int) -> bytes:
    """Read up to ``max_bytes`` from an open Win32 file handle, rejecting oversized files."""
    new_pos = ctypes.c_longlong(0)
    if not k32.SetFilePointerEx(handle, 0, ctypes.byref(new_pos), 0):
        raise OSError(ctypes.get_last_error(), "Failed to seek file handle.")
    chunks: list[bytes] = []
    total = 0
    buf_size = 65536
    buf = ctypes.create_string_buffer(buf_size)
    read_bytes = wintypes.DWORD(0)
    while True:
        remaining = (max_bytes + 1) - total
        to_read = min(buf_size, remaining)
        if to_read <= 0:
            raise ProposalValidationError("File exceeds maximum allowed size.")
        if not k32.ReadFile(handle, buf, to_read, ctypes.byref(read_bytes), None):
            raise OSError(ctypes.get_last_error(), "Failed to read file handle.")
        n = read_bytes.value
        if n == 0:
            break
        total += n
        if total > max_bytes:
            raise ProposalValidationError("File exceeds maximum allowed size.")
        chunks.append(buf.raw[:n])
    return b"".join(chunks)


class _Win32DirLeaseSet:
    """Holds non-reparse directory handles from workspace root to target parent dir.

    Omits ``FILE_SHARE_DELETE`` on every handle so no directory component along
    the path can be renamed or deleted while the operation executes.
    """

    def __init__(self, root_path: Path, canonical_rel: str) -> None:
        self._k32 = _win32_kernel32()
        self._handles: list[int] = []
        self._root_path = root_path
        self._canonical_rel = canonical_rel

    def __enter__(self) -> "_Win32DirLeaseSet":
        parts = [p for p in self._canonical_rel.replace("\\", "/").split("/") if p]
        parent_parts = parts[:-1]
        current = self._root_path
        to_open = [current]
        for part in parent_parts:
            current = current / part
            to_open.append(current)

        try:
            for dpath in to_open:
                handle = self._k32.CreateFileW(
                    str(dpath),
                    _FILE_LIST_DIRECTORY | _FILE_READ_ATTRIBUTES,
                    _FILE_SHARE_READ | _FILE_SHARE_WRITE,  # NO FILE_SHARE_DELETE
                    None,
                    _OPEN_EXISTING,
                    _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
                    None,
                )
                if handle in (None, 0, _INVALID_HANDLE_VALUE):
                    err = ctypes.get_last_error()
                    raise WorkspacePathError(f"Could not lock workspace directory (error {err}).")
                self._handles.append(handle)
                info = _BY_HANDLE_FILE_INFORMATION()
                if not self._k32.GetFileInformationByHandle(handle, ctypes.byref(info)):
                    raise WorkspacePathError("Could not inspect locked workspace directory.")
                attrs = info.dwFileAttributes
                if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                    raise WorkspacePathError("Directory component is a reparse point or junction.")
                if not (attrs & _FILE_ATTRIBUTE_DIRECTORY):
                    raise WorkspacePathError("Path component is not a directory.")
        except BaseException:
            self._close_all()
            raise
        return self

    def _close_all(self) -> None:
        while self._handles:
            h = self._handles.pop()
            try:
                self._k32.CloseHandle(h)
            except Exception:
                pass

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._close_all()


class _Win32FileReadLease:
    """Holds a read handle with NO ``FILE_SHARE_WRITE`` and inspects via handle.

    Prevents any concurrent process from opening the file for writing while the
    lease is held, verifies regular/non-reparse status from the handle itself,
    and exposes the file's NTFS identity ``(volume_serial, index_high, index_low)``.
    """

    def __init__(self, path: Path, max_bytes: int) -> None:
        self._k32 = _win32_kernel32()
        self._path = path
        self._max_bytes = max_bytes
        self._handle: int | None = None
        self.identity: FileIdentity | None = None
        self.sha256: str = ""
        self.size_bytes: int = 0

    def __enter__(self) -> "_Win32FileReadLease":
        handle = self._k32.CreateFileW(
            str(self._path),
            _GENERIC_READ,
            _FILE_SHARE_READ | _FILE_SHARE_DELETE,  # NO FILE_SHARE_WRITE
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle in (None, 0, _INVALID_HANDLE_VALUE):
            err = ctypes.get_last_error()
            raise ExecutionConflictError(
                "file_locked_or_unavailable",
                f"Could not acquire write-blocking read lease (error {err}).",
            )
        self._handle = handle
        try:
            info = _BY_HANDLE_FILE_INFORMATION()
            if not self._k32.GetFileInformationByHandle(handle, ctypes.byref(info)):
                raise WorkspacePathError("Could not inspect locked file handle.")
            attrs = info.dwFileAttributes
            if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                raise WorkspacePathError("File is a symbolic link or reparse point.")
            if attrs & _FILE_ATTRIBUTE_DIRECTORY:
                raise WorkspacePathError("Target path is a directory, not a regular file.")
            self.identity = (
                int(info.dwVolumeSerialNumber),
                int(info.nFileIndexHigh),
                int(info.nFileIndexLow),
            )
            data = _read_handle_bounded(self._k32, handle, self._max_bytes)
            self.size_bytes = len(data)
            self.sha256 = _sha256_bytes(data)
        except BaseException:
            self.close()
            raise
        return self

    def close(self) -> None:
        if self._handle is not None:
            h = self._handle
            self._handle = None
            try:
                self._k32.CloseHandle(h)
            except Exception:
                pass

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


def _safe_remove_verified_staging(
    parent_dir: Path,
    staging_name: str | None,
    execution_id: str,
    expected_sha256: str | None,
    expected_identity: FileIdentity | None = None,
    *,
    allow_missing: bool = True,
) -> bool:
    """Remove only a positively verified GHOST staging file bound to ``execution_id``.

    Returns ``True`` if the file is absent or was safely removed.
    Returns ``False`` if an unexpected/mismatched file exists (preserving it!).
    """
    if not _is_valid_staging_name_for_execution(staging_name, execution_id):
        return False
    assert staging_name is not None
    staging_path = parent_dir / staging_name
    try:
        if not os.path.lexists(staging_path):
            return allow_missing
        if _is_reparse_point(staging_path):
            return False
        st = os.lstat(staging_path)
        if not stat.S_ISREG(st.st_mode):
            return False
        if expected_sha256 is not None:
            data = _read_bounded_bytes(staging_path, MAX_NEW_FILE_BYTES)
            if not secrets.compare_digest(_sha256_bytes(data), expected_sha256):
                return False
        if os.name == "nt" and expected_identity is not None:
            with _Win32FileReadLease(staging_path, MAX_NEW_FILE_BYTES) as lease:
                if lease.identity != expected_identity:
                    return False
                if expected_sha256 is not None and not secrets.compare_digest(
                    lease.sha256, expected_sha256
                ):
                    return False
        os.unlink(staging_path)
        return True
    except (OSError, WorkspaceError, ExecutionError, ProposalValidationError):
        return False


def _write_staging_file(
    parent_dir: Path,
    execution_id: str,
    staging_name: str,
    data: bytes,
) -> FileIdentity | None:
    """Atomically create, write, flush, and fsync the exact execution-bound staging file."""
    if not _is_valid_staging_name_for_execution(staging_name, execution_id):
        raise ExecutionVerificationError(
            "invalid_staging_name",
            "Staging filename does not match execution identity.",
        )
    staging_path = parent_dir / staging_name
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(str(staging_path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        # Partial write failed before staging completed; only remove if exact name & regular.
        try:
            if os.path.lexists(staging_path) and not _is_reparse_point(staging_path):
                if stat.S_ISREG(os.lstat(staging_path).st_mode):
                    os.unlink(staging_path)
        except (OSError, WorkspacePathError):
            pass
        raise

    if os.name == "nt":
        with _Win32FileReadLease(staging_path, MAX_NEW_FILE_BYTES) as lease:
            return lease.identity
    return None


def atomic_replace_existing(staging_path: Path, target_path: Path) -> None:
    """Atomically replace an existing regular file preserving security metadata on Windows."""
    _require_windows_platform()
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


def atomic_create_no_overwrite(staging_path: Path, target_path: Path) -> None:
    """Atomically move ``staging_path`` to ``target_path`` only if target does not exist."""
    _require_windows_platform()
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
        if not isinstance(approval_service, ApprovalService):
            raise TypeError("WorkspaceExecutionService requires an ApprovalService instance.")
        if approval_service.registry is not registry:
            raise ValueError(
                "WorkspaceExecutionService and ApprovalService must share the exact same ToolRegistry instance."
            )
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

    @property
    def registry(self) -> ToolRegistry:
        return self._registry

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

    def _revalidate_db_state_in_tx(
        self,
        db: sqlite3.Connection,
        *,
        execution_id: str,
        approval_id: str,
        expected_digest: str,
        workspace_id: str,
        expected_canonical_root: str,
        expected_normalized_key: str,
        proposal_id: str,
        change_index: int,
        canonical_rel: str,
        operation: Literal["modify", "create"],
        base_sha256: str | None,
        computed_proposed_hash: str,
        staging_name: str,
    ) -> None:
        """Revalidate all DB-backed safety invariants inside the active BEGIN IMMEDIATE tx."""
        if is_emergency_stop_active_in_tx(db):
            raise EmergencyStopActiveError(
                "Emergency stop activated before final write; change was not applied."
            )

        ws_row = db.execute(
            "SELECT canonical_path, normalized_key, enabled FROM workspaces WHERE workspace_id = ?",
            (workspace_id,),
        ).fetchone()
        if ws_row is None:
            raise WorkspaceNotFoundError("Workspace no longer exists.")
        if int(ws_row["enabled"]) != 1:
            raise WorkspaceDisabledError("Workspace is disabled.")
        if (
            str(ws_row["canonical_path"]) != expected_canonical_root
            or str(ws_row["normalized_key"]) != expected_normalized_key
        ):
            raise ExecutionVerificationError(
                "workspace_identity_changed",
                "Workspace root identity changed before final write.",
            )

        prop_row = db.execute(
            "SELECT workspace_id, status, plan_json FROM workspace_proposals WHERE proposal_id = ?",
            (proposal_id,),
        ).fetchone()
        if prop_row is None:
            raise ProposalNotFoundError("Proposal was discarded before final write.")
        if str(prop_row["workspace_id"]) != workspace_id:
            raise ExecutionVerificationError(
                "workspace_mismatch",
                "Proposal workspace changed before final write.",
            )
        if str(prop_row["status"]) != "accepted":
            raise ProposalStateError(
                f"Proposal is no longer accepted (status '{prop_row['status']}')."
            )

        plan = json.loads(str(prop_row["plan_json"]))
        changes = plan.get("changes", [])
        if change_index < 0 or change_index >= len(changes):
            raise ExecutionVerificationError(
                "invalid_change_index",
                "Proposal change index no longer exists.",
            )
        change = changes[change_index]
        if (
            change.get("path") != canonical_rel
            or change.get("operation") != operation
            or change.get("base_sha256") != base_sha256
        ):
            raise ExecutionVerificationError(
                "proposal_binding_mismatch",
                "Stored proposal change changed before final write.",
            )
        stored_proposed_hash = change.get("proposed_sha256")
        proposed_content = change.get("proposed_content")
        if (
            not isinstance(stored_proposed_hash, str)
            or not _SHA256_HEX_RE.match(stored_proposed_hash)
            or not isinstance(proposed_content, str)
        ):
            raise ProposalValidationError("Stored proposal change is invalid.")
        if not secrets.compare_digest(
            _sha256_bytes(proposed_content.encode("utf-8")), computed_proposed_hash
        ) or not secrets.compare_digest(stored_proposed_hash, computed_proposed_hash):
            raise ExecutionVerificationError(
                "proposed_hash_mismatch",
                "Proposed content hash changed before final write.",
            )

        exec_row = db.execute(
            "SELECT * FROM workspace_change_executions WHERE execution_id = ?",
            (execution_id,),
        ).fetchone()
        if exec_row is None:
            raise ExecutionVerificationError(
                "journal_missing",
                "Execution journal row is missing.",
            )
        if str(exec_row["state"]) != "staged":
            raise ExecutionConflictError(
                "unexpected_journal_state",
                f"Execution journal is not in 'staged' state (found '{exec_row['state']}').",
            )
        if (
            str(exec_row["approval_id"]) != approval_id
            or str(exec_row["action_digest"]) != expected_digest
            or str(exec_row["workspace_id"]) != workspace_id
            or str(exec_row["proposal_id"]) != proposal_id
            or int(exec_row["change_index"]) != change_index
            or str(exec_row["relative_path"]) != canonical_rel
            or str(exec_row["operation"]) != operation
            or exec_row["base_sha256"] != base_sha256
            or str(exec_row["proposed_sha256"]) != computed_proposed_hash
            or str(exec_row["staging_name"]) != staging_name
        ):
            raise ExecutionVerificationError(
                "journal_binding_mismatch",
                "Execution journal row no longer matches the approved action.",
            )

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
        _require_windows_platform()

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
        ws_record, root_path = self._workspaces._get_enabled_workspace_root(workspace_id)
        expected_canonical_root = ws_record.canonical_path
        expected_normalized_key = os.path.normcase(expected_canonical_root)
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

        # 4. Generate exact execution-bound staging name BEFORE reserving, and persist it atomically.
        execution_id = secrets.token_urlsafe(EXECUTION_ID_BYTES)
        staging_name = _make_staging_name(execution_id)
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
                    base_sha256, proposed_sha256, staging_name, state, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'reserved', ?, ?)""",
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
                    staging_name,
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

        # 5. Stage file using the already-persisted staging name with fsync + handle verification.
        parent_dir = target_path.parent
        staging_identity: FileIdentity | None = None
        try:
            with _Win32DirLeaseSet(root_path, canonical_rel):
                target_recheck, _ = _resolve_contained_path(
                    root_path, canonical_rel, allow_root=False, allow_missing_leaf=(operation == "create")
                )
                self._verify_target_precondition(target_recheck, operation, base_sha256)
                staging_identity = _write_staging_file(
                    parent_dir, execution_id, staging_name, proposed_bytes
                )
                with _Win32FileReadLease(parent_dir / staging_name, MAX_NEW_FILE_BYTES) as stage_lease:
                    if not secrets.compare_digest(stage_lease.sha256, computed_proposed_hash):
                        raise ExecutionError(
                            "staging_hash_mismatch",
                            "Staged file hash verification failed.",
                        )
                    if staging_identity is not None and stage_lease.identity != staging_identity:
                        raise ExecutionError(
                            "staging_identity_mismatch",
                            "Staged file identity changed after creation.",
                        )
                    staging_identity = stage_lease.identity

            staged_at = _format_utc(_utc_now())
            db = self._open_tx()
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """UPDATE workspace_change_executions
                       SET state = 'staged', staged_at = ?, updated_at = ?
                       WHERE execution_id = ? AND state = 'reserved' AND staging_name = ?""",
                    (staged_at, staged_at, execution_id, staging_name),
                )
                db.execute("COMMIT")
            finally:
                db.close()
        except BaseException:
            cleaned = _safe_remove_verified_staging(
                parent_dir,
                staging_name,
                execution_id,
                computed_proposed_hash,
                staging_identity,
            )
            self._record_terminal_state(
                execution_id,
                state="failed" if cleaned else "recovery_required",
                reason_code="staging_failed" if cleaned else "staging_unverified_preserved",
                event_type=AuditEventType.WORKSPACE_CHANGE_FAILED,
                principal_id=principal_id,
                session_id=session_id,
                approval_id=approval_id,
                tool_name=WORKSPACE_APPLY_TOOL_NAME,
                tool_version=WORKSPACE_APPLY_TOOL_VERSION,
                action_digest=expected_digest,
                now_str=_format_utc(_utc_now()),
                clear_staging=cleaned,
            )
            raise

        # 6. Final safety check + locked atomic filesystem op inside BEGIN IMMEDIATE.
        #    Track phase explicitly so post-filesystem DB/audit/commit failures
        #    NEVER falsely record `failed` or discard recovery metadata.
        staging_path = parent_dir / staging_name
        final_time = _format_utc(_utc_now())
        phase: Literal["pre_apply", "applying", "post_apply"] = "pre_apply"
        db = self._open_tx()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._revalidate_db_state_in_tx(
                db,
                execution_id=execution_id,
                approval_id=approval_id,
                expected_digest=expected_digest,
                workspace_id=workspace_id,
                expected_canonical_root=expected_canonical_root,
                expected_normalized_key=expected_normalized_key,
                proposal_id=proposal_id,
                change_index=change_index,
                canonical_rel=canonical_rel,
                operation=operation,
                base_sha256=base_sha256,
                computed_proposed_hash=computed_proposed_hash,
                staging_name=staging_name,
            )

            with _Win32DirLeaseSet(root_path, canonical_rel):
                final_target, _ = _resolve_contained_path(
                    root_path, canonical_rel, allow_root=False, allow_missing_leaf=(operation == "create")
                )

                # Re-verify staging identity and exact SHA-256 via handle lease.
                stage_lease = _Win32FileReadLease(staging_path, MAX_NEW_FILE_BYTES)
                stage_lease.__enter__()
                try:
                    if staging_identity is not None and stage_lease.identity != staging_identity:
                        raise ExecutionVerificationError(
                            "staging_identity_mismatch",
                            "Staged file was replaced before final application.",
                        )
                    if not secrets.compare_digest(stage_lease.sha256, computed_proposed_hash):
                        raise ExecutionVerificationError(
                            "staging_hash_mismatch",
                            "Staged file content changed before final application.",
                        )

                    if operation == "modify":
                        # Keep target write-blocking lease open across ReplaceFileW!
                        # Release staging read handle immediately prior to ReplaceFileW
                        # (Win32 ReplaceFileW requires no conflicting handle on replacement file).
                        with _Win32FileReadLease(final_target, MAX_SINGLE_FILE_BYTES) as target_lease:
                            if not base_sha256 or not secrets.compare_digest(
                                target_lease.sha256, base_sha256
                            ):
                                raise ProposalStaleError("Target file changed since approval.")
                            stage_lease.close()
                            phase = "applying"
                            atomic_replace_existing(staging_path, final_target)
                            phase = "post_apply"
                    else:
                        if os.path.lexists(final_target):
                            raise ExecutionConflictError(
                                "create_target_exists",
                                "Create target already exists.",
                            )
                        # Keep staging read lease open across MoveFileExW(..., 0).
                        phase = "applying"
                        atomic_create_no_overwrite(staging_path, final_target)
                        phase = "post_apply"
                finally:
                    stage_lease.close()

                # Independently verify resulting target SHA-256 before reporting applied.
                with _Win32FileReadLease(final_target, MAX_NEW_FILE_BYTES) as verify_lease:
                    if not secrets.compare_digest(verify_lease.sha256, computed_proposed_hash):
                        raise ExecutionError(
                            "post_apply_hash_mismatch",
                            "Resulting target hash did not match approved content.",
                        )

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
        except BaseException as exc:
            if db.in_transaction:
                db.execute("ROLLBACK")
            if phase in ("applying", "post_apply"):
                # The filesystem operation may have succeeded!
                # Preserve the durable `staged` journal record and staging_name
                # untouched so startup crash recovery reconciles actual disk state.
                raise
            # Guaranteed pre-apply failure: safely clean up verified staging and record state.
            cleaned = _safe_remove_verified_staging(
                parent_dir,
                staging_name,
                execution_id,
                computed_proposed_hash,
                staging_identity,
            )
            if isinstance(
                exc,
                (
                    EmergencyStopActiveError,
                    WorkspaceDisabledError,
                    ProposalStateError,
                    ProposalNotFoundError,
                    ProposalStaleError,
                ),
            ):
                term_state: ExecutionState = "interrupted" if cleaned else "recovery_required"
                term_event = (
                    AuditEventType.WORKSPACE_CHANGE_INTERRUPTED
                    if cleaned
                    else AuditEventType.WORKSPACE_CHANGE_FAILED
                )
                reason = (
                    "emergency_stop_active"
                    if isinstance(exc, EmergencyStopActiveError)
                    else "pre_apply_state_changed"
                )
            else:
                term_state = "failed" if cleaned else "recovery_required"
                term_event = AuditEventType.WORKSPACE_CHANGE_FAILED
                reason = getattr(exc, "reason_code", None) or "apply_failed"
            self._record_terminal_state(
                execution_id,
                state=term_state,
                reason_code=reason if cleaned else "staging_unverified_preserved",
                event_type=term_event,
                principal_id=principal_id,
                session_id=session_id,
                approval_id=approval_id,
                tool_name=WORKSPACE_APPLY_TOOL_NAME,
                tool_version=WORKSPACE_APPLY_TOOL_VERSION,
                action_digest=expected_digest,
                now_str=_format_utc(_utc_now()),
                clear_staging=cleaned,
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
                except (WorkspaceError, OSError, ProposalValidationError):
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
                    cleaned = _safe_remove_verified_staging(
                        parent_dir, rec.staging_name, rec.execution_id, rec.proposed_sha256
                    )
                    recovered.append(
                        self._record_terminal_state(
                            rec.execution_id,
                            state="applied" if cleaned else "recovery_required",
                            reason_code="recovered_applied" if cleaned else "staging_unverified_preserved",
                            event_type=(
                                AuditEventType.WORKSPACE_CHANGE_RECOVERED
                                if cleaned
                                else AuditEventType.WORKSPACE_CHANGE_FAILED
                            ),
                            principal_id="system_recovery",
                            session_id="startup",
                            approval_id=rec.approval_id,
                            tool_name=rec.tool_name,
                            tool_version=rec.tool_version,
                            action_digest=rec.action_digest,
                            now_str=now_str,
                            clear_staging=cleaned,
                        )
                    )
                elif rec.operation == "modify" and rec.base_sha256 and secrets.compare_digest(
                    current_hash, rec.base_sha256
                ):
                    cleaned = _safe_remove_verified_staging(
                        parent_dir, rec.staging_name, rec.execution_id, rec.proposed_sha256
                    )
                    recovered.append(
                        self._record_terminal_state(
                            rec.execution_id,
                            state="interrupted" if cleaned else "recovery_required",
                            reason_code="interrupted_base_intact" if cleaned else "staging_unverified_preserved",
                            event_type=(
                                AuditEventType.WORKSPACE_CHANGE_INTERRUPTED
                                if cleaned
                                else AuditEventType.WORKSPACE_CHANGE_FAILED
                            ),
                            principal_id="system_recovery",
                            session_id="startup",
                            approval_id=rec.approval_id,
                            tool_name=rec.tool_name,
                            tool_version=rec.tool_version,
                            action_digest=rec.action_digest,
                            now_str=now_str,
                            clear_staging=cleaned,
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
                if rec.operation == "create":
                    cleaned = _safe_remove_verified_staging(
                        parent_dir, rec.staging_name, rec.execution_id, rec.proposed_sha256
                    )
                    recovered.append(
                        self._record_terminal_state(
                            rec.execution_id,
                            state="interrupted" if cleaned else "recovery_required",
                            reason_code="interrupted_create_absent" if cleaned else "staging_unverified_preserved",
                            event_type=(
                                AuditEventType.WORKSPACE_CHANGE_INTERRUPTED
                                if cleaned
                                else AuditEventType.WORKSPACE_CHANGE_FAILED
                            ),
                            principal_id="system_recovery",
                            session_id="startup",
                            approval_id=rec.approval_id,
                            tool_name=rec.tool_name,
                            tool_version=rec.tool_version,
                            action_digest=rec.action_digest,
                            now_str=now_str,
                            clear_staging=cleaned,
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
