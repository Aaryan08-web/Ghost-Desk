"""Secure, strictly read-only workspace allowlist and file intelligence (M7.1).

Enforces Windows-aware canonical path containment, symlink/junction/reparse-point
rejection, conservative size/depth/entry bounds, and sensitive-file exclusions.

IMPORTANT:
- Read-only only. Never creates, edits, overwrites, or deletes files.
- File contents returned by previews are untrusted data, never instructions.
- Never sends files automatically to an LLM.
- Errors never expose unrestricted host filesystem paths.
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.core.database import (
    DEFAULT_BUSY_TIMEOUT_MS,
    DEFAULT_CONNECT_TIMEOUT_SECONDS,
    _open_connection,
    _resolve_db_path,
)

WORKSPACE_ID_BYTES = 12
MAX_DISPLAY_NAME_LENGTH = 80
MAX_DIRECTORY_ENTRIES = 200
MAX_RELATIVE_DEPTH = 12
MAX_PREVIEW_BYTES = 32 * 1024  # 32 KiB bounded preview read
MAX_PREVIEW_FILE_SIZE_BYTES = 512 * 1024  # 512 KiB max file size for preview

_DRIVE_RELATIVE_RE = re.compile(r"^[A-Za-z]:(?![\\/])")
_DRIVE_ROOT_RE = re.compile(r"^[A-Za-z]:[\\/]*$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

_SENSITIVE_EXACT_NAMES = frozenset(
    {
        ".env",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "authorized_keys",
        "known_hosts",
        "credentials.json",
        "token.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
        ".npmrc",
        ".pypirc",
        ".netrc",
        "web.config",
        "appsettings.secrets.json",
    }
)
_SAFE_ENV_TEMPLATES = frozenset({".env.example", ".env.sample", ".env.template"})
_SENSITIVE_EXTENSIONS = frozenset(
    {
        ".pem",
        ".key",
        ".pfx",
        ".p12",
        ".kdbx",
        ".keystore",
        ".jks",
        ".db",
        ".sqlite",
        ".sqlite3",
        ".wal",
        ".shm",
    }
)
_SUPPORTED_TEXT_EXTENSIONS = frozenset(
    {
        ".txt",
        ".md",
        ".markdown",
        ".py",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".json",
        ".toml",
        ".yaml",
        ".yml",
        ".ini",
        ".cfg",
        ".conf",
        ".xml",
        ".html",
        ".htm",
        ".css",
        ".scss",
        ".rs",
        ".go",
        ".java",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cs",
        ".sql",
        ".sh",
        ".ps1",
        ".bat",
        ".cmd",
        ".csv",
        ".tsv",
        ".log",
        ".svg",
        ".example",
    }
)
_SUPPORTED_EXTENSIONLESS_NAMES = frozenset(
    {
        "makefile",
        "dockerfile",
        "license",
        "readme",
        ".gitignore",
        ".gitattributes",
        ".editorconfig",
    }
)

FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


class WorkspaceError(Exception):
    """Base error for workspace operations with safe, sanitized messages."""


class WorkspaceNotFoundError(WorkspaceError):
    """Raised when a workspace ID is not in the allowlist."""


class WorkspaceDisabledError(WorkspaceError):
    """Raised when attempting to inspect a disabled workspace."""


class WorkspaceDuplicateError(WorkspaceError):
    """Raised when adding a workspace path that is already allowlisted."""


class WorkspacePathError(WorkspaceError):
    """Raised when a workspace root or relative path fails security validation."""


class WorkspacePreviewError(WorkspaceError):
    """Raised when a file cannot be previewed safely."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _format_mtime(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _is_unc_or_device_path(raw: str) -> bool:
    return raw.startswith("\\\\") or raw.startswith("//") or raw.startswith("\\??\\")


def _is_reparse_point(path: Path) -> bool:
    """Return True if ``path`` is a symlink, Windows junction, or reparse point.

    Fails closed by raising ``WorkspacePathError`` when ``os.lstat`` fails
    (missing path, permission error, or other inspection failure).
    """
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise WorkspacePathError(
            "Path does not exist or cannot be safely inspected."
        ) from exc
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs and (attrs & FILE_ATTRIBUTE_REPARSE_POINT):
        return True
    return False


def _is_filesystem_root(path: Path) -> bool:
    raw = str(path)
    if raw in ("/", "\\") or _DRIVE_ROOT_RE.match(raw):
        return True
    return path.parent == path


def _classify_previewability(name: str, size_bytes: int | None) -> tuple[bool, str | None]:
    """Return ``(previewable, exclusion_reason)`` for a file name and size."""
    lower = name.lower()
    if lower in _SAFE_ENV_TEMPLATES:
        return (
            size_bytes is None or size_bytes <= MAX_PREVIEW_FILE_SIZE_BYTES,
            "file_too_large" if size_bytes is not None and size_bytes > MAX_PREVIEW_FILE_SIZE_BYTES else None,
        )
    if lower in _SENSITIVE_EXACT_NAMES or lower.startswith(".env."):
        return False, "sensitive_file"
    ext = Path(lower).suffix
    if ext in _SENSITIVE_EXTENSIONS:
        return False, "sensitive_file"
    if ext not in _SUPPORTED_TEXT_EXTENSIONS and lower not in _SUPPORTED_EXTENSIONLESS_NAMES:
        return False, "unsupported_type"
    if size_bytes is not None and size_bytes > MAX_PREVIEW_FILE_SIZE_BYTES:
        return False, "file_too_large"
    return True, None


def _validate_root_directory(raw_path: str) -> tuple[Path, str, str]:
    """Validate a user-selected directory path and return ``(path, canonical, key)``."""
    if not isinstance(raw_path, str):
        raise WorkspacePathError("Workspace path must be a string.")
    cleaned = raw_path.strip()
    if not cleaned or _CONTROL_CHAR_RE.search(cleaned):
        raise WorkspacePathError("Workspace path is invalid.")
    if _is_unc_or_device_path(cleaned):
        raise WorkspacePathError("UNC and device paths are not allowed as workspaces.")
    if _DRIVE_RELATIVE_RE.match(cleaned) or not os.path.isabs(cleaned):
        raise WorkspacePathError("Workspace path must be a local absolute directory path.")

    candidate = Path(cleaned)
    if _is_filesystem_root(candidate):
        raise WorkspacePathError("Entire filesystem or drive roots cannot be added as workspaces.")

    if os.name == "nt":
        # Reject colon/ADS syntax in any component after the drive anchor.
        for part in candidate.parts[1:]:
            if ":" in part:
                raise WorkspacePathError("Alternate data streams and colon syntax are not allowed.")

    # Reject reparse points / symlinks on the target and any ancestor component.
    current = candidate
    while True:
        if _is_reparse_point(current):
            raise WorkspacePathError("Symbolic links, junctions, and reparse points are not allowed.")
        if current.parent == current:
            break
        current = current.parent

    try:
        st = os.lstat(candidate)
    except OSError as exc:
        raise WorkspacePathError("Selected directory does not exist or is inaccessible.") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise WorkspacePathError("Selected workspace path must be a directory.")

    canonical = os.path.realpath(str(candidate))
    canonical_path = Path(canonical)
    if _is_filesystem_root(canonical_path):
        raise WorkspacePathError("Entire filesystem or drive roots cannot be added as workspaces.")
    normalized_key = os.path.normcase(canonical)
    return canonical_path, canonical, normalized_key


def _resolve_contained_path(
    root: Path,
    relative_path: str,
    *,
    allow_root: bool = False,
    allow_missing_leaf: bool = False,
) -> tuple[Path, str]:
    """Safely resolve a relative path strictly inside ``root`` without following links."""
    if not isinstance(relative_path, str):
        raise WorkspacePathError("Relative path must be a string.")
    if _CONTROL_CHAR_RE.search(relative_path):
        raise WorkspacePathError("Relative path contains invalid characters.")

    raw = relative_path
    if raw.strip() in ("", "."):
        if raw == "" or raw == ".":
            if allow_root:
                return root, ""
            raise WorkspacePathError("A relative file path is required.")
        raise WorkspacePathError("Path segments cannot have leading or trailing whitespace.")

    if _is_unc_or_device_path(raw) or raw.startswith("/") or raw.startswith("\\"):
        raise WorkspacePathError("Absolute, UNC, and device paths are not allowed.")
    if _DRIVE_RELATIVE_RE.match(raw) or re.match(r"^[A-Za-z]:[\\/]", raw):
        raise WorkspacePathError("Absolute or drive-prefixed paths are not allowed.")

    segments = [seg for seg in re.split(r"[\\/]+", raw) if seg != ""]
    if not segments:
        if allow_root:
            return root, ""
        raise WorkspacePathError("A relative file path is required.")
    if len(segments) > MAX_RELATIVE_DEPTH:
        raise WorkspacePathError(f"Path exceeds maximum nesting depth ({MAX_RELATIVE_DEPTH}).")

    for seg in segments:
        if seg in (".", ".."):
            raise WorkspacePathError("Parent or dot path traversal is not allowed.")
        if os.name == "nt":
            if ":" in seg:
                raise WorkspacePathError("Alternate data streams and colon syntax are not allowed.")
            if seg.endswith((".", " ")):
                raise WorkspacePathError("Path segments ending with a dot or space are not allowed.")

    # Walk each component using lstat so symlinks/junctions are never traversed.
    current = root
    last_idx = len(segments) - 1
    for idx, seg in enumerate(segments):
        current = current / seg
        if allow_missing_leaf and idx == last_idx:
            try:
                is_link = _is_reparse_point(current)
            except WorkspacePathError as exc:
                if isinstance(exc.__cause__, FileNotFoundError):
                    break
                raise
            if is_link:
                raise WorkspacePathError(
                    "Access to symbolic links, junctions, or reparse points is blocked."
                )
        elif _is_reparse_point(current):
            raise WorkspacePathError("Access to symbolic links, junctions, or reparse points is blocked.")

    root_real = os.path.normcase(os.path.realpath(str(root)))
    target_real = os.path.normcase(os.path.realpath(str(current)))
    try:
        common = os.path.commonpath([root_real, target_real])
    except ValueError as exc:
        raise WorkspacePathError("Path resolves outside the approved workspace.") from exc
    if common != root_real:
        raise WorkspacePathError("Path resolves outside the approved workspace.")

    return current, "/".join(segments)


class WorkspaceRecord(BaseModel):
    """Immutable allowlisted workspace root metadata."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    workspace_id: str
    display_name: str
    canonical_path: str
    enabled: bool
    created_at: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "workspace_id": self.workspace_id,
            "display_name": self.display_name,
            "canonical_path": self.canonical_path,
            "enabled": self.enabled,
            "created_at": self.created_at,
        }


class DirectoryEntry(BaseModel):
    """Immutable metadata for a single directory entry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    relative_path: str
    entry_type: str  # 'file' | 'directory' | 'symlink_blocked'
    size_bytes: int | None = None
    modified_at: str | None = None
    previewable: bool = False
    exclusion_reason: str | None = None


class DirectoryListing(BaseModel):
    """Immutable bounded directory listing scoped to one workspace."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    workspace_id: str
    display_name: str
    relative_path: str
    entries: tuple[DirectoryEntry, ...]
    truncated: bool
    total_scanned: int

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "workspace_id": self.workspace_id,
            "display_name": self.display_name,
            "relative_path": self.relative_path,
            "entries": [entry.model_dump(mode="json") for entry in self.entries],
            "truncated": self.truncated,
            "total_scanned": self.total_scanned,
        }


class FileMetadata(BaseModel):
    """Immutable metadata for a file or directory inside a workspace."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    workspace_id: str
    relative_path: str
    name: str
    entry_type: str
    size_bytes: int | None = None
    modified_at: str | None = None
    extension: str | None = None
    previewable: bool
    exclusion_reason: str | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


class FilePreview(BaseModel):
    """Immutable bounded UTF-8 text preview (untrusted content)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    workspace_id: str
    relative_path: str
    name: str
    size_bytes: int
    truncated: bool
    encoding: str
    content: str

    def to_public_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


def _row_to_workspace(row: sqlite3.Row) -> WorkspaceRecord:
    return WorkspaceRecord(
        workspace_id=str(row["workspace_id"]),
        display_name=str(row["display_name"]),
        canonical_path=str(row["canonical_path"]),
        enabled=bool(row["enabled"]),
        created_at=str(row["created_at"]),
    )


class WorkspaceService:
    """Strictly read-only workspace allowlist and inspection service."""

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

    def _open_conn(self) -> sqlite3.Connection:
        path = _resolve_db_path(self._db_path)
        return _open_connection(
            path,
            timeout=self._timeout,
            busy_timeout_ms=self._busy_timeout_ms,
            isolation_level="",
        )

    def _get_enabled_workspace_root(self, workspace_id: str) -> tuple[WorkspaceRecord, Path]:
        db = self._open_conn()
        try:
            row = db.execute(
                "SELECT * FROM workspaces WHERE workspace_id = ?",
                (workspace_id,),
            ).fetchone()
        finally:
            db.close()

        if row is None:
            raise WorkspaceNotFoundError("Workspace not found.")
        record = _row_to_workspace(row)
        if not record.enabled:
            raise WorkspaceDisabledError("Workspace is currently disabled.")
        # Revalidate the approved root directory on every operation.
        root_path, _, _ = _validate_root_directory(record.canonical_path)
        return record, root_path

    def list_workspaces(self) -> tuple[WorkspaceRecord, ...]:
        db = self._open_conn()
        try:
            rows = db.execute(
                "SELECT * FROM workspaces ORDER BY enabled DESC, created_at DESC"
            ).fetchall()
        finally:
            db.close()
        return tuple(_row_to_workspace(row) for row in rows)

    def add_workspace(
        self,
        directory_path: str,
        *,
        display_name: str | None = None,
    ) -> WorkspaceRecord:
        canonical_path, canonical_str, normalized_key = _validate_root_directory(directory_path)
        name = (display_name or "").strip() or canonical_path.name or "Workspace"
        name = name[:MAX_DISPLAY_NAME_LENGTH]
        workspace_id = secrets.token_urlsafe(WORKSPACE_ID_BYTES)
        created_at = _utc_now_str()

        db = self._open_conn()
        try:
            db.execute(
                """INSERT INTO workspaces (
                    workspace_id, display_name, canonical_path, normalized_key, enabled, created_at
                ) VALUES (?, ?, ?, ?, 1, ?)""",
                (workspace_id, name, canonical_str, normalized_key, created_at),
            )
            db.commit()
        except sqlite3.IntegrityError as exc:
            raise WorkspaceDuplicateError("This directory is already in the workspace allowlist.") from exc
        finally:
            db.close()

        return WorkspaceRecord(
            workspace_id=workspace_id,
            display_name=name,
            canonical_path=canonical_str,
            enabled=True,
            created_at=created_at,
        )

    def set_enabled(self, workspace_id: str, enabled: bool) -> WorkspaceRecord:
        db = self._open_conn()
        try:
            cursor = db.execute(
                "UPDATE workspaces SET enabled = ? WHERE workspace_id = ?",
                (1 if enabled else 0, workspace_id),
            )
            if cursor.rowcount == 0:
                raise WorkspaceNotFoundError("Workspace not found.")
            row = db.execute(
                "SELECT * FROM workspaces WHERE workspace_id = ?",
                (workspace_id,),
            ).fetchone()
            db.commit()
        finally:
            db.close()
        assert row is not None
        return _row_to_workspace(row)

    def remove_workspace(self, workspace_id: str) -> bool:
        """Remove an allowlist entry (and its proposals) ONLY. Never deletes disk files."""
        db = self._open_conn()
        try:
            db.execute(
                "DELETE FROM workspace_proposals WHERE workspace_id = ?",
                (workspace_id,),
            )
            cursor = db.execute(
                "DELETE FROM workspaces WHERE workspace_id = ?",
                (workspace_id,),
            )
            db.commit()
            return cursor.rowcount > 0
        finally:
            db.close()

    def list_directory(
        self,
        workspace_id: str,
        relative_path: str = "",
    ) -> DirectoryListing:
        record, root_path = self._get_enabled_workspace_root(workspace_id)
        target, rel_posix = _resolve_contained_path(root_path, relative_path, allow_root=True)
        try:
            st = os.lstat(target)
        except OSError as exc:
            raise WorkspacePathError("Directory does not exist or is inaccessible.") from exc
        if not stat.S_ISDIR(st.st_mode):
            raise WorkspacePathError("Requested path is not a directory.")

        entries: list[DirectoryEntry] = []
        total_scanned = 0
        truncated = False
        try:
            with os.scandir(target) as it:
                for entry in it:
                    total_scanned += 1
                    if len(entries) >= MAX_DIRECTORY_ENTRIES:
                        truncated = True
                        break
                    child_rel = f"{rel_posix}/{entry.name}" if rel_posix else entry.name
                    entry_path = Path(entry.path)
                    if _is_reparse_point(entry_path):
                        entries.append(
                            DirectoryEntry(
                                name=entry.name,
                                relative_path=child_rel,
                                entry_type="symlink_blocked",
                                previewable=False,
                                exclusion_reason="reparse_point",
                            )
                        )
                        continue
                    try:
                        child_stat = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    mtime = _format_mtime(child_stat.st_mtime)
                    if stat.S_ISDIR(child_stat.st_mode):
                        entries.append(
                            DirectoryEntry(
                                name=entry.name,
                                relative_path=child_rel,
                                entry_type="directory",
                                modified_at=mtime,
                                previewable=False,
                            )
                        )
                    elif stat.S_ISREG(child_stat.st_mode):
                        previewable, reason = _classify_previewability(entry.name, child_stat.st_size)
                        entries.append(
                            DirectoryEntry(
                                name=entry.name,
                                relative_path=child_rel,
                                entry_type="file",
                                size_bytes=child_stat.st_size,
                                modified_at=mtime,
                                previewable=previewable,
                                exclusion_reason=reason,
                            )
                        )
        except OSError as exc:
            raise WorkspacePathError("Directory could not be listed.") from exc

        entries.sort(key=lambda e: (0 if e.entry_type == "directory" else 1, e.name.lower()))
        return DirectoryListing(
            workspace_id=record.workspace_id,
            display_name=record.display_name,
            relative_path=rel_posix,
            entries=tuple(entries),
            truncated=truncated,
            total_scanned=total_scanned,
        )

    def get_metadata(
        self,
        workspace_id: str,
        relative_path: str = "",
    ) -> FileMetadata:
        record, root_path = self._get_enabled_workspace_root(workspace_id)
        target, rel_posix = _resolve_contained_path(root_path, relative_path, allow_root=True)
        try:
            st = os.lstat(target)
        except OSError as exc:
            raise WorkspacePathError("Requested path does not exist or is inaccessible.") from exc

        name = target.name if rel_posix else record.display_name
        mtime = _format_mtime(st.st_mtime)
        if stat.S_ISDIR(st.st_mode):
            return FileMetadata(
                workspace_id=record.workspace_id,
                relative_path=rel_posix,
                name=name,
                entry_type="directory",
                modified_at=mtime,
                previewable=False,
            )
        if stat.S_ISREG(st.st_mode):
            previewable, reason = _classify_previewability(name, st.st_size)
            ext = Path(name).suffix.lower() or None
            return FileMetadata(
                workspace_id=record.workspace_id,
                relative_path=rel_posix,
                name=name,
                entry_type="file",
                size_bytes=st.st_size,
                modified_at=mtime,
                extension=ext,
                previewable=previewable,
                exclusion_reason=reason,
            )
        raise WorkspacePathError("Unsupported filesystem entry type.")

    def preview_file(
        self,
        workspace_id: str,
        relative_path: str,
    ) -> FilePreview:
        record, root_path = self._get_enabled_workspace_root(workspace_id)
        target, rel_posix = _resolve_contained_path(root_path, relative_path, allow_root=False)
        try:
            st = os.lstat(target)
        except OSError as exc:
            raise WorkspacePathError("File does not exist or is inaccessible.") from exc
        if not stat.S_ISREG(st.st_mode):
            raise WorkspacePreviewError("not_a_file", "Only regular files can be previewed.")

        previewable, reason = _classify_previewability(target.name, st.st_size)
        if not previewable:
            if reason == "sensitive_file":
                raise WorkspacePreviewError(
                    "sensitive_file",
                    "This file is excluded from preview because it may contain secrets or credentials.",
                )
            if reason == "file_too_large":
                raise WorkspacePreviewError(
                    "file_too_large",
                    f"File exceeds the maximum preview size limit ({MAX_PREVIEW_FILE_SIZE_BYTES} bytes).",
                )
            raise WorkspacePreviewError(
                "unsupported_type",
                "This file type is not supported for text preview.",
            )

        # Revalidate right before opening to reduce TOCTOU exposure.
        target_rechecked, _ = _resolve_contained_path(root_path, relative_path, allow_root=False)
        if _is_reparse_point(target_rechecked):
            raise WorkspacePathError("Access to symbolic links, junctions, or reparse points is blocked.")

        try:
            with open(target_rechecked, "rb") as fh:
                chunk = fh.read(MAX_PREVIEW_BYTES + 1)
        except OSError as exc:
            raise WorkspacePathError("File could not be read.") from exc

        truncated = len(chunk) > MAX_PREVIEW_BYTES or st.st_size > MAX_PREVIEW_BYTES
        sample = chunk[:MAX_PREVIEW_BYTES]
        if b"\x00" in sample:
            raise WorkspacePreviewError("binary_file", "Binary files cannot be displayed as text.")

        try:
            content = sample.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise WorkspacePreviewError(
                "invalid_encoding",
                "File is not valid UTF-8 text and cannot be previewed safely.",
            ) from exc

        return FilePreview(
            workspace_id=record.workspace_id,
            relative_path=rel_posix,
            name=target.name,
            size_bytes=st.st_size,
            truncated=truncated,
            encoding="utf-8",
            content=content,
        )
