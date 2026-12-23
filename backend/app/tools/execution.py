"""Approval-bound, atomic, single-file workspace execution service (M7.4–M7.4.2).

Applies exactly ONE previously proposed file change (``modify`` or ``create``)
bound to a valid, unconsumed M6 approval for ``workspace.apply_proposal_change``.

Hardened Windows handle-bound guarantees (M7.4.2):
- Enforces registry object identity: ``approval_service.registry is registry``.
- Persists execution-bound staging name (``.ghost-stage-<execution_id>.tmp``)
  in the ``reserved`` journal row *before* creating any file on disk.
- Persists the exact NTFS staging file identity
  ``(staging_vol_serial, staging_file_index_high, staging_file_index_low)``
  (SQLite migration v9) immediately after staging file creation.
- Ancestor directory handles (``_Win32DirLeaseSet``) omit ``FILE_SHARE_DELETE``
  from workspace root through parent dir, verifying non-reparse directories.
- Exclusive file handles (``_Win32ExclusiveFileHandle``) open target (for
  ``modify``) and staging with ``GENERIC_READ | DELETE``, ``dwShareMode = 0``
  (blocking ALL concurrent reads, writes, deletes, and renames!), and
  ``FILE_FLAG_OPEN_REPARSE_POINT``.
- Handle-bound native operations via ``SetFileInformationByHandle``:
  - ``create``: ``FileRenameInfo(ReplaceIfExists=0)`` directly on the
    exclusive staging handle. Zero pathname race!
  - ``modify``: moves exclusive target handle to execution-bound backup
    (``ReplaceIfExists=0``), moves exclusive staging handle to target
    (``ReplaceIfExists=0``) with automatic handle-bound rollback if target
    collides, verifies SHA-256 directly on the open staging handle, and deletes
    the backup via ``FileDispositionInfo`` on the exclusive target handle.
- Handle-bound cleanup (``_safe_remove_verified_staging``): opens the staging
  file exclusively (``dwShareMode = 0``, ``FILE_FLAG_OPEN_REPARSE_POINT``),
  verifies exact execution-bound name, regular/non-reparse type, persisted NTFS
  identity, and SHA-256, then deletes the exact verified handle via
  ``FileDispositionInfo``. Never calls ``os.unlink(pathname)``.
- Ambiguous records without persisted staging identity (e.g. legacy v8 rows or
  crash before identity persistence) are preserved and marked
  ``recovery_required`` instead of deleting unverified files.
- Fails closed on non-Windows platforms.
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
BACKUP_PREFIX = ".ghost-backup-"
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
_DELETE = 0x00010000
_READ_CONTROL = 0x00020000
_WRITE_DAC = 0x00040000
_FILE_WRITE_ATTRIBUTES = 0x0100
_FILE_LIST_DIRECTORY = 0x0001
_FILE_READ_ATTRIBUTES = 0x0080
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_OPEN_EXISTING = 3
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_FILE_ATTRIBUTE_HIDDEN = 0x00000002
_FILE_ATTRIBUTE_SYSTEM = 0x00000004
_FILE_ATTRIBUTE_ARCHIVE = 0x00000020
_FILE_ATTRIBUTE_NOT_CONTENT_INDEXED = 0x00002000
_PRESERVED_ATTR_MASK = (
    _FILE_ATTRIBUTE_HIDDEN
    | _FILE_ATTRIBUTE_SYSTEM
    | _FILE_ATTRIBUTE_ARCHIVE
    | _FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
)
_FILE_BASIC_INFO_CLASS = 0
_FILE_RENAME_INFO_CLASS = 3
_FILE_DISPOSITION_INFO_CLASS = 4
_SE_FILE_OBJECT = 1
_DACL_SECURITY_INFORMATION = 0x00000004
_FIND_STREAM_INFO_STANDARD = 0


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


class _FILE_DISPOSITION_INFO(ctypes.Structure):
    _fields_ = [("DeleteFile", ctypes.c_ubyte)]


class _FILE_BASIC_INFO(ctypes.Structure):
    _fields_ = [
        ("CreationTime", ctypes.c_longlong),
        ("LastAccessTime", ctypes.c_longlong),
        ("LastWriteTime", ctypes.c_longlong),
        ("ChangeTime", ctypes.c_longlong),
        ("FileAttributes", wintypes.DWORD),
    ]


class _WIN32_FIND_STREAM_DATA(ctypes.Structure):
    _fields_ = [
        ("StreamSize", ctypes.c_longlong),
        ("cStreamName", wintypes.WCHAR * 296),
    ]


class _IO_STATUS_BLOCK(ctypes.Structure):
    _fields_ = [
        ("Status", ctypes.c_ssize_t),
        ("Information", ctypes.c_size_t),
    ]


_FILE_STREAM_INFORMATION_CLASS = 22
_STATUS_BUFFER_OVERFLOW = -0x7FFFFFFB  # 0x80000005 as signed LONG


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
    staging_vol_serial: int | None = None
    staging_file_index_high: int | None = None
    staging_file_index_low: int | None = None
    backup_name: str | None = None
    target_vol_serial: int | None = None
    target_file_index_high: int | None = None
    target_file_index_low: int | None = None
    state: ExecutionState
    reason_code: str | None = None
    created_at: str
    updated_at: str
    staged_at: str | None = None
    completed_at: str | None = None

    @property
    def staging_identity(self) -> FileIdentity | None:
        if (
            self.staging_vol_serial is not None
            and self.staging_file_index_high is not None
            and self.staging_file_index_low is not None
        ):
            return (
                int(self.staging_vol_serial),
                int(self.staging_file_index_high),
                int(self.staging_file_index_low),
            )
        return None

    @property
    def target_identity(self) -> FileIdentity | None:
        if (
            self.target_vol_serial is not None
            and self.target_file_index_high is not None
            and self.target_file_index_low is not None
        ):
            return (
                int(self.target_vol_serial),
                int(self.target_file_index_high),
                int(self.target_file_index_low),
            )
        return None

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


def _make_backup_name(execution_id: str) -> str:
    """Return the deterministic backup filename bound strictly to ``execution_id``."""
    if not _EXECUTION_ID_RE.match(execution_id):
        raise ValueError("Invalid execution ID format for backup filename.")
    return f"{BACKUP_PREFIX}{execution_id}{STAGING_SUFFIX}"


def _is_valid_staging_name_for_execution(name: str | None, execution_id: str) -> bool:
    if not isinstance(name, str) or "/" in name or "\\" in name or ":" in name:
        return False
    try:
        expected = _make_staging_name(execution_id)
    except ValueError:
        return False
    return secrets.compare_digest(name, expected)


def _is_valid_backup_name_for_execution(name: str | None, execution_id: str) -> bool:
    if not isinstance(name, str) or "/" in name or "\\" in name or ":" in name:
        return False
    try:
        expected = _make_backup_name(execution_id)
    except ValueError:
        return False
    return secrets.compare_digest(name, expected)


def _file_has_alternate_data_streams(path: Path) -> bool:
    """Return True if ``path`` has any NTFS stream other than unnamed ``::$DATA``."""
    if os.name != "nt":
        return False
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.FindFirstStreamW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        ctypes.POINTER(_WIN32_FIND_STREAM_DATA),
        wintypes.DWORD,
    ]
    k32.FindFirstStreamW.restype = ctypes.c_void_p
    k32.FindNextStreamW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_WIN32_FIND_STREAM_DATA),
    ]
    k32.FindNextStreamW.restype = wintypes.BOOL
    k32.FindClose.argtypes = [ctypes.c_void_p]
    k32.FindClose.restype = wintypes.BOOL
    invalid = ctypes.c_void_p(-1).value
    data = _WIN32_FIND_STREAM_DATA()
    h = k32.FindFirstStreamW(str(path), _FIND_STREAM_INFO_STANDARD, ctypes.byref(data), 0)
    if h in (None, 0, invalid):
        err = ctypes.get_last_error()
        if err == 38:  # ERROR_HANDLE_EOF (no streams)
            return False
        raise WorkspacePathError(f"Could not inspect NTFS streams (error {err}).")
    try:
        while True:
            name = str(data.cStreamName)
            if name and name.lower() != "::$data":
                return True
            if not k32.FindNextStreamW(h, ctypes.byref(data)):
                break
        return False
    finally:
        k32.FindClose(h)


def _require_windows_platform() -> None:
    if os.name != "nt":
        raise ExecutionError(
            "unsupported_platform",
            "Handle-bound workspace file application is implemented for Windows NTFS only.",
        )


def _win32_kernel32() -> Any:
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
    k32.SetFileInformationByHandle.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    k32.SetFileInformationByHandle.restype = wintypes.BOOL
    return k32


def _make_file_rename_info(dest_path: Path, *, replace_if_exists: bool = False) -> Any:
    enc = str(dest_path).encode("utf-16-le") + b"\x00\x00"

    class _FILE_RENAME_INFO(ctypes.Structure):
        _fields_ = [
            ("ReplaceIfExists", wintypes.DWORD),
            ("RootDirectory", wintypes.HANDLE),
            ("FileNameLength", wintypes.DWORD),
            ("FileName", ctypes.c_byte * len(enc)),
        ]

    buf = _FILE_RENAME_INFO()
    buf.ReplaceIfExists = 1 if replace_if_exists else 0
    buf.RootDirectory = None
    buf.FileNameLength = len(enc) - 2
    ctypes.memmove(buf.FileName, enc, len(enc))
    return buf


def _read_handle_bounded(k32: Any, handle: int, max_bytes: int) -> bytes:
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
    """Holds non-reparse directory handles omitting ``FILE_SHARE_DELETE``."""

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


class _Win32ExclusiveFileHandle:
    """Exclusively locks a regular, non-reparse file (``dwShareMode = 0``).

    While held, NO other process can open the file for read, write, delete, or
    rename. Supports handle-bound ``rename_to`` (``FileRenameInfo``),
    ``mark_delete_on_close`` (``FileDispositionInfo``), and ``verify_sha256``.
    """

    def __init__(self, path: Path, max_bytes: int) -> None:
        self._k32 = _win32_kernel32()
        self._path = path
        self._max_bytes = max_bytes
        self._handle: int | None = None
        self.identity: FileIdentity | None = None
        self.attributes: int = 0
        self.sha256: str = ""
        self.size_bytes: int = 0

    def __enter__(self) -> "_Win32ExclusiveFileHandle":
        handle = self._k32.CreateFileW(
            str(self._path),
            _GENERIC_READ | _DELETE | _READ_CONTROL | _WRITE_DAC | _FILE_WRITE_ATTRIBUTES,
            0,  # EXCLUSIVE: blocks read, write, delete, and rename!
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle in (None, 0, _INVALID_HANDLE_VALUE):
            err = ctypes.get_last_error()
            raise ExecutionConflictError(
                "file_locked_or_unavailable",
                f"Could not acquire exclusive handle lock (error {err}).",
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
                raise WorkspacePathError("Path is a directory, not a regular file.")
            self.attributes = int(attrs)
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

    def has_alternate_data_streams(self) -> bool:
        """Inspect NTFS streams directly on this exclusive open handle.

        Uses ``ntdll.NtQueryInformationFile(FileStreamInformation)`` so no
        pathname race exists between ADS inspection and replacement. Fails
        closed if stream enumeration cannot be completed reliably.
        """
        if self._handle is None:
            raise ExecutionError("handle_closed", "File handle is closed.")
        ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
        ntdll.NtQueryInformationFile.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_IO_STATUS_BLOCK),
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.c_int,
        ]
        ntdll.NtQueryInformationFile.restype = wintypes.LONG

        buf_len = 4096
        iosb = _IO_STATUS_BLOCK()
        for _ in range(5):
            buf = ctypes.create_string_buffer(buf_len)
            status = int(
                ntdll.NtQueryInformationFile(
                    self._handle,
                    ctypes.byref(iosb),
                    buf,
                    buf_len,
                    _FILE_STREAM_INFORMATION_CLASS,
                )
            )
            if status == _STATUS_BUFFER_OVERFLOW:
                buf_len *= 2
                continue
            if status != 0:
                raise ExecutionError(
                    "ads_inspection_failed",
                    f"Handle-bound ADS enumeration failed (NTSTATUS {status:#x}).",
                )
            offset = 0
            while offset + 24 <= buf_len:
                next_off = ctypes.c_uint32.from_buffer_copy(buf.raw, offset).value
                name_len = ctypes.c_uint32.from_buffer_copy(buf.raw, offset + 4).value
                end = offset + 24 + name_len
                if end > buf_len:
                    raise ExecutionError(
                        "ads_inspection_failed",
                        "Malformed stream information buffer returned by Windows.",
                    )
                name = buf.raw[offset + 24 : end].decode("utf-16-le", errors="strict")
                if name and name.lower() != "::$data":
                    return True
                if next_off == 0:
                    return False
                offset += next_off
            return False
        raise ExecutionError(
            "ads_inspection_failed",
            "Stream enumeration buffer exceeded retry limit.",
        )

    def copy_metadata_from(self, source: "_Win32ExclusiveFileHandle") -> None:
        """Copy supported NTFS metadata from ``source`` handle onto this handle.

        Preserves:
        - Discretionary ACL (DACL via ``GetSecurityInfo``/``SetSecurityInfo``).
        - Basic file attributes (``HIDDEN``, ``SYSTEM``, ``ARCHIVE``,
          ``NOT_CONTENT_INDEXED``).
        - ``CreationTime`` and ``LastWriteTime`` timestamps (via
          ``FILE_BASIC_INFO``).

        Explicit limitations (not copied automatically):
        - File owner, primary group, SACL, and DACL control/inheritance flags
          (typically require elevated privileges).
        - Alternate data streams (targets with non-default ADS are rejected
          before modification so streams are never silently lost).
        """
        if self._handle is None or source._handle is None:
            raise ExecutionError("handle_closed", "File handle is closed.")
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        adv.GetSecurityInfo.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        adv.GetSecurityInfo.restype = wintypes.DWORD
        adv.SetSecurityInfo.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        adv.SetSecurityInfo.restype = wintypes.DWORD
        self._k32.LocalFree.argtypes = [ctypes.c_void_p]
        self._k32.LocalFree.restype = ctypes.c_void_p
        self._k32.GetFileInformationByHandleEx.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        self._k32.GetFileInformationByHandleEx.restype = wintypes.BOOL

        dacl = ctypes.c_void_p()
        sd = ctypes.c_void_p()
        rc = adv.GetSecurityInfo(
            source._handle,
            _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION,
            None,
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(sd),
        )
        if rc != 0:
            raise ExecutionError("metadata_read_failed", f"Could not read source DACL (error {rc}).")
        try:
            rc2 = adv.SetSecurityInfo(
                self._handle,
                _SE_FILE_OBJECT,
                _DACL_SECURITY_INFORMATION,
                None,
                None,
                dacl,
                None,
            )
            if rc2 != 0:
                raise ExecutionError("metadata_write_failed", f"Could not preserve target DACL (error {rc2}).")
        finally:
            if sd.value:
                self._k32.LocalFree(sd)

        src_basic = _FILE_BASIC_INFO()
        if not self._k32.GetFileInformationByHandleEx(
            source._handle,
            _FILE_BASIC_INFO_CLASS,
            ctypes.byref(src_basic),
            ctypes.sizeof(src_basic),
        ):
            err = ctypes.get_last_error()
            raise ExecutionError(
                "metadata_read_failed",
                f"Could not read source basic metadata (error {err}).",
            )

        dst_basic = _FILE_BASIC_INFO()
        dst_basic.CreationTime = src_basic.CreationTime
        dst_basic.LastWriteTime = src_basic.LastWriteTime
        dst_basic.FileAttributes = source.attributes & _PRESERVED_ATTR_MASK
        ok = self._k32.SetFileInformationByHandle(
            self._handle,
            _FILE_BASIC_INFO_CLASS,
            ctypes.byref(dst_basic),
            ctypes.sizeof(dst_basic),
        )
        if not ok:
            err = ctypes.get_last_error()
            raise ExecutionError(
                "metadata_attrs_failed",
                f"Could not preserve file attributes and timestamps (error {err}).",
            )

    def rename_to(self, dest_path: Path, *, replace_if_exists: bool = False) -> None:
        if self._handle is None:
            raise ExecutionError("handle_closed", "File handle is closed.")
        buf = _make_file_rename_info(dest_path, replace_if_exists=replace_if_exists)
        ok = self._k32.SetFileInformationByHandle(
            self._handle,
            _FILE_RENAME_INFO_CLASS,
            ctypes.byref(buf),
            ctypes.sizeof(buf),
        )
        if not ok:
            err = ctypes.get_last_error()
            if err in (80, 183):
                raise FileExistsError("Destination path already exists.")
            raise OSError(err, f"Handle-bound rename failed (error {err}).")

    def mark_delete_on_close(self) -> None:
        if self._handle is None:
            raise ExecutionError("handle_closed", "File handle is closed.")
        dinfo = _FILE_DISPOSITION_INFO(1)
        ok = self._k32.SetFileInformationByHandle(
            self._handle,
            _FILE_DISPOSITION_INFO_CLASS,
            ctypes.byref(dinfo),
            ctypes.sizeof(dinfo),
        )
        if not ok:
            err = ctypes.get_last_error()
            raise OSError(err, f"Handle-bound delete failed (error {err}).")

    def reverify_sha256(self) -> str:
        if self._handle is None:
            raise ExecutionError("handle_closed", "File handle is closed.")
        data = _read_handle_bounded(self._k32, self._handle, self._max_bytes)
        return _sha256_bytes(data)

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
    expected_identity: FileIdentity | None,
    *,
    allow_missing: bool = True,
) -> bool:
    """Handle-bound deletion of a positively verified GHOST staging file.

    Requires BOTH the exact execution-bound filename AND a persisted NTFS
    ``expected_identity``. Never deletes ambiguous files or calls ``os.unlink``.
    """
    if not _is_valid_staging_name_for_execution(staging_name, execution_id):
        return False
    assert staging_name is not None
    staging_path = parent_dir / staging_name
    if not os.path.lexists(staging_path):
        return allow_missing

    # Without a persisted NTFS identity, cleanup is ambiguous -> preserve file!
    if expected_identity is None:
        return False
    if os.name != "nt":
        return False

    try:
        with _Win32ExclusiveFileHandle(staging_path, MAX_NEW_FILE_BYTES) as handle:
            if handle.identity != expected_identity:
                return False
            if expected_sha256 is not None and not secrets.compare_digest(
                handle.sha256, expected_sha256
            ):
                return False
            handle.mark_delete_on_close()
        return True
    except (OSError, WorkspaceError, ExecutionError, ProposalValidationError):
        return False


def _write_staging_file(
    parent_dir: Path,
    execution_id: str,
    staging_name: str,
    data: bytes,
) -> FileIdentity:
    """Atomically create, write, flush, fsync, and return exact NTFS identity."""
    _require_windows_platform()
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
        # Leave partial file for conservative recovery unless ownership is verified.
        raise

    with _Win32ExclusiveFileHandle(staging_path, MAX_NEW_FILE_BYTES) as handle:
        if handle.identity is None:
            raise ExecutionError("staging_identity_unavailable", "Could not read staging file identity.")
        if not secrets.compare_digest(handle.sha256, _sha256_bytes(data)):
            raise ExecutionError("staging_hash_mismatch", "Staged file hash verification failed.")
        return handle.identity


def _safe_remove_verified_backup(
    parent_dir: Path,
    backup_name: str | None,
    execution_id: str,
    expected_base_sha256: str | None,
    expected_target_identity: FileIdentity | None,
    *,
    allow_missing: bool = True,
) -> bool:
    """Handle-bound deletion of a positively verified backup file."""
    if not _is_valid_backup_name_for_execution(backup_name, execution_id):
        return False
    assert backup_name is not None
    backup_path = parent_dir / backup_name
    if not os.path.lexists(backup_path):
        return allow_missing
    if expected_target_identity is None or os.name != "nt":
        return False
    try:
        with _Win32ExclusiveFileHandle(backup_path, MAX_SINGLE_FILE_BYTES) as handle:
            if handle.identity != expected_target_identity:
                return False
            if expected_base_sha256 is not None and not secrets.compare_digest(
                handle.sha256, expected_base_sha256
            ):
                return False
            handle.mark_delete_on_close()
        return True
    except (OSError, WorkspaceError, ExecutionError, ProposalValidationError):
        return False


def _row_to_execution(row: sqlite3.Row) -> ExecutionRecord:
    keys = row.keys()
    vol = int(row["staging_vol_serial"]) if "staging_vol_serial" in keys and row["staging_vol_serial"] is not None else None
    idx_hi = int(row["staging_file_index_high"]) if "staging_file_index_high" in keys and row["staging_file_index_high"] is not None else None
    idx_lo = int(row["staging_file_index_low"]) if "staging_file_index_low" in keys and row["staging_file_index_low"] is not None else None
    bname = str(row["backup_name"]) if "backup_name" in keys and row["backup_name"] is not None else None
    tvol = int(row["target_vol_serial"]) if "target_vol_serial" in keys and row["target_vol_serial"] is not None else None
    tidx_hi = int(row["target_file_index_high"]) if "target_file_index_high" in keys and row["target_file_index_high"] is not None else None
    tidx_lo = int(row["target_file_index_low"]) if "target_file_index_low" in keys and row["target_file_index_low"] is not None else None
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
        staging_vol_serial=vol,
        staging_file_index_high=idx_hi,
        staging_file_index_low=idx_lo,
        backup_name=bname,
        target_vol_serial=tvol,
        target_file_index_high=tidx_hi,
        target_file_index_low=tidx_lo,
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
                           staging_vol_serial = NULL, staging_file_index_high = NULL,
                           staging_file_index_low = NULL, backup_name = NULL,
                           target_vol_serial = NULL, target_file_index_high = NULL,
                           target_file_index_low = NULL, updated_at = ?, completed_at = ?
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
        expected_staging_identity: FileIdentity,
        expected_backup_name: str | None = None,
        expected_target_identity: FileIdentity | None = None,
    ) -> None:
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
            raise ExecutionVerificationError("journal_missing", "Execution journal row is missing.")
        rec = _row_to_execution(exec_row)
        if rec.state != "staged":
            raise ExecutionConflictError(
                "unexpected_journal_state",
                f"Execution journal is not in 'staged' state (found '{rec.state}').",
            )
        if (
            rec.approval_id != approval_id
            or rec.action_digest != expected_digest
            or rec.workspace_id != workspace_id
            or rec.proposal_id != proposal_id
            or rec.change_index != change_index
            or rec.relative_path != canonical_rel
            or rec.operation != operation
            or rec.base_sha256 != base_sha256
            or rec.proposed_sha256 != computed_proposed_hash
            or rec.staging_name != staging_name
            or rec.staging_identity != expected_staging_identity
            or (expected_backup_name is not None and rec.backup_name != expected_backup_name)
            or (expected_target_identity is not None and rec.target_identity != expected_target_identity)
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
        """Verify, reserve, stage, and apply one approved file change via exclusive handles."""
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

        # 4. Generate execution-bound staging name BEFORE reservation & persist atomically.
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

        # 5. Create staging file with fsync, capture NTFS identity, and persist `staged`.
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

            staged_at = _format_utc(_utc_now())
            db = self._open_tx()
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    """UPDATE workspace_change_executions
                       SET state = 'staged',
                           staging_vol_serial = ?,
                           staging_file_index_high = ?,
                           staging_file_index_low = ?,
                           staged_at = ?,
                           updated_at = ?
                       WHERE execution_id = ? AND state = 'reserved' AND staging_name = ?""",
                    (
                        staging_identity[0],
                        staging_identity[1],
                        staging_identity[2],
                        staged_at,
                        staged_at,
                        execution_id,
                        staging_name,
                    ),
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

        # 6. Final DB revalidation + exclusive handle-bound rename/swap inside BEGIN IMMEDIATE.
        assert staging_identity is not None
        staging_path = parent_dir / staging_name
        backup_path = parent_dir / _make_backup_name(execution_id)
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
                expected_staging_identity=staging_identity,
            )

            with _Win32DirLeaseSet(root_path, canonical_rel):
                final_target, _ = _resolve_contained_path(
                    root_path, canonical_rel, allow_root=False, allow_missing_leaf=(operation == "create")
                )

                # Exclusively lock staging file (dwShareMode=0: NO read/write/delete/rename!).
                with _Win32ExclusiveFileHandle(staging_path, MAX_NEW_FILE_BYTES) as stage_handle:
                    if stage_handle.identity != staging_identity:
                        raise ExecutionVerificationError(
                            "staging_identity_mismatch",
                            "Staged file was replaced before final application.",
                        )
                    if not secrets.compare_digest(stage_handle.sha256, computed_proposed_hash):
                        raise ExecutionVerificationError(
                            "staging_hash_mismatch",
                            "Staged file content changed before final application.",
                        )

                    if operation == "modify":
                        # Exclusively lock target file (dwShareMode=0: NO read/write/delete/rename!).
                        with _Win32ExclusiveFileHandle(final_target, MAX_SINGLE_FILE_BYTES) as target_handle:
                            # Handle-bound ADS check on the exact locked target handle (no path race!).
                            if target_handle.has_alternate_data_streams():
                                raise ExecutionError(
                                    "target_has_ads",
                                    "Target file has alternate data streams; refusing to replace without ADS preservation.",
                                )
                            if not base_sha256 or not secrets.compare_digest(
                                target_handle.sha256, base_sha256
                            ):
                                raise ProposalStaleError("Target file changed since approval.")
                            if target_handle.identity is None:
                                raise ExecutionError(
                                    "target_identity_unavailable",
                                    "Could not determine target file NTFS identity.",
                                )
                            # Preserve NTFS DACL, attributes, and creation/last-write timestamps.
                            stage_handle.copy_metadata_from(target_handle)

                            # Durably persist backup_name & original target NTFS identity BEFORE first rename!
                            backup_name = _make_backup_name(execution_id)
                            db.execute(
                                """UPDATE workspace_change_executions
                                   SET backup_name = ?,
                                       target_vol_serial = ?,
                                       target_file_index_high = ?,
                                       target_file_index_low = ?,
                                       updated_at = ?
                                   WHERE execution_id = ? AND state = 'staged'""",
                                (
                                    backup_name,
                                    target_handle.identity[0],
                                    target_handle.identity[1],
                                    target_handle.identity[2],
                                    _format_utc(_utc_now()),
                                    execution_id,
                                ),
                            )
                            db.execute("COMMIT")
                            db.execute("BEGIN IMMEDIATE")

                            # Re-run FULL safety & emergency-stop revalidation after reacquiring tx!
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
                                expected_staging_identity=staging_identity,
                                expected_backup_name=backup_name,
                                expected_target_identity=target_handle.identity,
                            )

                            phase = "applying"
                            # NOTE: Two-rename exclusive-handle swap is crash-consistent (NOT a single
                            # indivisible kernel rename): a brief window exists where target_path is
                            # absent while both handles are locked with dwShareMode=0 and parent dirs
                            # omit FILE_SHARE_DELETE.
                            target_handle.rename_to(backup_path, replace_if_exists=False)
                            try:
                                stage_handle.rename_to(final_target, replace_if_exists=False)
                            except BaseException:
                                try:
                                    target_handle.rename_to(final_target, replace_if_exists=False)
                                except BaseException:
                                    # Rollback collision! Preserve BOTH backup & staging identities
                                    # in the durable journal so recovery marks recovery_required.
                                    phase = "post_apply"
                                    raise
                                phase = "pre_apply"
                                raise
                            phase = "post_apply"

                            if not secrets.compare_digest(
                                stage_handle.reverify_sha256(), computed_proposed_hash
                            ):
                                raise ExecutionError(
                                    "post_apply_hash_mismatch",
                                    "Resulting target hash did not match approved content.",
                                )
                            # Delete backup via its exclusive handle (never os.unlink).
                            target_handle.mark_delete_on_close()
                    else:
                        if os.path.lexists(final_target):
                            raise ExecutionConflictError(
                                "create_target_exists",
                                "Create target already exists.",
                            )
                        phase = "applying"
                        stage_handle.rename_to(final_target, replace_if_exists=False)
                        phase = "post_apply"
                        if not secrets.compare_digest(
                            stage_handle.reverify_sha256(), computed_proposed_hash
                        ):
                            raise ExecutionError(
                                "post_apply_hash_mismatch",
                                "Resulting created target hash did not match approved content.",
                            )

            db.execute(
                """UPDATE workspace_change_executions
                   SET state = 'applied',
                       staging_name = NULL,
                       staging_vol_serial = NULL,
                       staging_file_index_high = NULL,
                       staging_file_index_low = NULL,
                       backup_name = NULL,
                       target_vol_serial = NULL,
                       target_file_index_high = NULL,
                       target_file_index_low = NULL,
                       reason_code = NULL,
                       updated_at = ?,
                       completed_at = ?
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
                # Preserve durable `staged` journal record and staging identity for recovery!
                raise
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
            try:
                current_hash = _sha256_bytes(_read_bounded_bytes(target_path, MAX_SINGLE_FILE_BYTES))
            except PermissionError as exc:
                raise ExecutionConflictError(
                    "file_locked_or_unavailable",
                    "Target file is currently locked by another operation.",
                ) from exc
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
                    allow_missing_leaf=True,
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
            # Hold workspace ancestor directory handles (no FILE_SHARE_DELETE) across
            # ALL recovery classification and filesystem operations.
            try:
                dir_lease_ctx = _Win32DirLeaseSet(root_path, rec.relative_path) if os.name == "nt" else None
                if dir_lease_ctx is not None:
                    dir_lease_ctx.__enter__()
            except WorkspacePathError:
                recovered.append(
                    self._record_terminal_state(
                        rec.execution_id,
                        state="recovery_required",
                        reason_code="directory_lock_failed",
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

            target_handle: _Win32ExclusiveFileHandle | None = None
            try:
                target_exists = False
                current_hash = ""
                target_id: FileIdentity | None = None
                try:
                    if os.name == "nt":
                        th = _Win32ExclusiveFileHandle(target_path, MAX_NEW_FILE_BYTES)
                        th.__enter__()
                        target_handle = th
                        target_exists = True
                        current_hash = th.sha256
                        target_id = th.identity
                    else:
                        if os.path.lexists(target_path):
                            raise ExecutionError("unsupported_platform", "Recovery requires Windows handles.")
                except ExecutionConflictError:
                    # Distinguish absent file (Win32 error 2/3) from locked/unsafe file.
                    if os.path.lexists(target_path):
                        recovered.append(
                            self._record_terminal_state(
                                rec.execution_id,
                                state="recovery_required",
                                reason_code="target_locked_or_unavailable",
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
                    target_exists = False
                except (WorkspaceError, OSError, ExecutionError, ProposalValidationError):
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

                if target_exists:
                    if secrets.compare_digest(current_hash, rec.proposed_sha256):
                        # Case C: Keep `target_handle` exclusively locked throughout verification,
                        # backup deletion, staging cleanup, and final DB recording!
                        if (
                            rec.operation in ("modify", "create")
                            and (rec.staging_identity is None or target_id != rec.staging_identity)
                        ):
                            recovered.append(
                                self._record_terminal_state(
                                    rec.execution_id,
                                    state="recovery_required",
                                    reason_code="target_identity_mismatch",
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

                        # Verify backup (if present) and delete its exact handle while
                        # target_handle remains open and exclusively locked.
                        backup_ok = _safe_remove_verified_backup(
                            parent_dir,
                            rec.backup_name,
                            rec.execution_id,
                            rec.base_sha256,
                            rec.target_identity,
                        ) if rec.backup_name is not None else not os.path.lexists(
                            parent_dir / _make_backup_name(rec.execution_id)
                        ) if _EXECUTION_ID_RE.match(rec.execution_id) else False
                        if not backup_ok:
                            recovered.append(
                                self._record_terminal_state(
                                    rec.execution_id,
                                    state="recovery_required",
                                    reason_code="backup_unverified_preserved",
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

                        # Staging should be absent if installed; clean only if verified.
                        cleaned = _safe_remove_verified_staging(
                            parent_dir,
                            rec.staging_name,
                            rec.execution_id,
                            rec.proposed_sha256,
                            rec.staging_identity,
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
                        # Case A: Keep `target_handle` exclusively locked throughout backup check,
                        # staging cleanup, and DB recording.
                        expected_bname = _make_backup_name(rec.execution_id) if _EXECUTION_ID_RE.match(rec.execution_id) else None
                        if (rec.backup_name and os.path.lexists(parent_dir / rec.backup_name)) or (
                            expected_bname and os.path.lexists(parent_dir / expected_bname)
                        ):
                            recovered.append(
                                self._record_terminal_state(
                                    rec.execution_id,
                                    state="recovery_required",
                                    reason_code="unexpected_backup_artifact",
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

                        cleaned = _safe_remove_verified_staging(
                            parent_dir,
                            rec.staging_name,
                            rec.execution_id,
                            rec.proposed_sha256,
                            rec.staging_identity,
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
                        # Case D: Unexpected target content; preserve everything.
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
                            parent_dir,
                            rec.staging_name,
                            rec.execution_id,
                            rec.proposed_sha256,
                            rec.staging_identity,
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
                        # Case B: Modify target missing — restore verified backup if identity & hash match.
                        # Every failed restoration outcome records `recovery_required` (never ordinary `conflict`)
                        # and preserves all backup/staging identity fields.
                        restored = False
                        failure_reason = "backup_missing"
                        if (
                            os.name == "nt"
                            and _is_valid_backup_name_for_execution(rec.backup_name, rec.execution_id)
                            and rec.target_identity is not None
                            and rec.base_sha256 is not None
                        ):
                            assert rec.backup_name is not None
                            backup_path = parent_dir / rec.backup_name
                            if os.path.lexists(backup_path):
                                try:
                                    with _Win32ExclusiveFileHandle(backup_path, MAX_SINGLE_FILE_BYTES) as bh:
                                        if bh.identity != rec.target_identity or not secrets.compare_digest(
                                            bh.sha256, rec.base_sha256
                                        ):
                                            failure_reason = "backup_unverified_preserved"
                                        else:
                                            bh.rename_to(target_path, replace_if_exists=False)
                                            restored = True
                                except FileExistsError:
                                    failure_reason = "restore_target_collision"
                                except ExecutionConflictError:
                                    failure_reason = "backup_locked_or_unavailable"
                                except (OSError, WorkspaceError, ExecutionError, ProposalValidationError):
                                    failure_reason = "restore_failed"
                        elif rec.target_identity is None or rec.backup_name is None:
                            failure_reason = "backup_unverified_preserved"

                        if restored:
                            cleaned = _safe_remove_verified_staging(
                                parent_dir,
                                rec.staging_name,
                                rec.execution_id,
                                rec.proposed_sha256,
                                rec.staging_identity,
                            )
                            recovered.append(
                                self._record_terminal_state(
                                    rec.execution_id,
                                    state="interrupted" if cleaned else "recovery_required",
                                    reason_code="restored_from_backup" if cleaned else "staging_unverified_preserved",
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
                                    state="recovery_required",
                                    reason_code=failure_reason,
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
            finally:
                if target_handle is not None:
                    target_handle.close()
                if dir_lease_ctx is not None:
                    dir_lease_ctx.__exit__(None, None, None)

        return tuple(recovered)
