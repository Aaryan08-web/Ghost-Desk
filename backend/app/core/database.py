"""SQLite connection management, WAL configuration, and versioned migrations.

Database locations:
- Development: ``backend/data/ghost.db``
- Packaged (frozen): ``%LOCALAPPDATA%\\GHOST\\data\\ghost.db``
- Override: ``DATABASE_PATH`` environment variable

Adding a future migration:
1. Write a migration function accepting an open ``sqlite3.Connection`` (running
   inside an explicit ``BEGIN IMMEDIATE`` transaction). Do not call ``commit()``,
   ``rollback()``, or modify ``PRAGMA user_version`` inside the migration function.
2. Append a new ``Migration(version=N, name="...", apply=fn)`` entry to
   ``MIGRATIONS`` with strictly ascending integer version numbers.
3. Prefer additive, data-preserving changes (do not drop/rename existing tables
   or columns without an explicit data-migration step).
4. Add a migration test using a fixture database at version ``N - 1`` containing
   representative existing rows, and verify all records remain intact.
"""

from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import sqlite3

from app.core.config import get_settings

DEFAULT_CONNECT_TIMEOUT_SECONDS = 5.0
DEFAULT_BUSY_TIMEOUT_MS = 5000


class DatabaseError(RuntimeError):
    """Base error for GHOST SQLite lifecycle and migration failures."""


class UnsupportedSchemaVersionError(DatabaseError):
    """Raised when a database schema version is newer than this build supports."""


class MigrationError(DatabaseError):
    """Raised when a database migration fails and is rolled back."""


@dataclass(frozen=True)
class Migration:
    """Single ordered, transactional SQLite schema migration."""

    version: int
    name: str
    apply: Callable[[sqlite3.Connection], None]


_REQUIRED_COLUMNS: dict[str, frozenset[str]] = {
    "conversations": frozenset({"id", "title", "created_at", "updated_at"}),
    "messages": frozenset(
        {"id", "conversation_id", "role", "content", "provider", "created_at"}
    ),
}


def _table_columns(db: sqlite3.Connection, table_name: str) -> set[str]:
    rows = db.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {str(row["name"]) for row in rows}


def _apply_initial_schema_and_indexes(db: sqlite3.Connection) -> None:
    """Migration 1: recognize/create legacy tables and add query-aligned indexes."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS conversations (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL DEFAULT 'New conversation',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            conversation_id TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('user','assistant')),
            content TEXT NOT NULL,
            provider TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(conversation_id) REFERENCES conversations(id)
        )"""
    )

    for table_name, required in _REQUIRED_COLUMNS.items():
        actual = _table_columns(db, table_name)
        missing = sorted(required - actual)
        if missing:
            raise MigrationError(
                f"Existing table '{table_name}' is missing required columns: {', '.join(missing)}"
            )

    # Matches:
    # - SELECT ... FROM messages WHERE conversation_id=? ORDER BY id
    # - SELECT ... FROM messages WHERE conversation_id=? ORDER BY id DESC LIMIT 20
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_messages_conversation_id_id
        ON messages (conversation_id, id)"""
    )
    # Matches:
    # - SELECT ... FROM conversations ORDER BY updated_at DESC
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_conversations_updated_at_desc
        ON conversations (updated_at DESC)"""
    )


def _apply_app_settings_table(db: sqlite3.Connection) -> None:
    """Migration 2: add non-secret application preferences table."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS app_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""
    )


def _apply_tool_approvals_table(db: sqlite3.Connection) -> None:
    """Migration 3: add exact-action, expiring, single-use tool approvals table."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS tool_approvals (
            approval_id TEXT PRIMARY KEY,
            tool_name TEXT NOT NULL,
            tool_version TEXT NOT NULL,
            tool_description TEXT NOT NULL,
            risk_level TEXT NOT NULL CHECK(
                risk_level IN (
                    'read_only',
                    'reversible_write',
                    'external_side_effect',
                    'destructive'
                )
            ),
            required_scopes_json TEXT NOT NULL,
            principal_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            canonical_arguments_json TEXT NOT NULL,
            action_digest TEXT NOT NULL,
            status TEXT NOT NULL CHECK(
                status IN (
                    'pending',
                    'approved',
                    'denied',
                    'expired',
                    'consumed',
                    'revoked'
                )
            ),
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            decided_at TEXT,
            consumed_at TEXT,
            revoked_at TEXT
        )"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_approvals_status_expires_at
        ON tool_approvals (status, expires_at)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_approvals_action_digest
        ON tool_approvals (action_digest)"""
    )


def _apply_tool_audit_events_table(db: sqlite3.Connection) -> None:
    """Migration 4: add append-only, hash-chained safety audit trail table."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS tool_audit_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            event_type TEXT NOT NULL CHECK(
                event_type IN (
                    'approval_requested',
                    'approval_approved',
                    'approval_denied',
                    'approval_expired',
                    'approval_revoked',
                    'approval_consumed'
                )
            ),
            occurred_at TEXT NOT NULL,
            principal_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            approval_id TEXT,
            tool_name TEXT,
            tool_version TEXT,
            risk_level TEXT CHECK(
                risk_level IS NULL OR risk_level IN (
                    'read_only',
                    'reversible_write',
                    'external_side_effect',
                    'destructive'
                )
            ),
            required_scopes_json TEXT NOT NULL,
            action_digest TEXT,
            prev_event_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL UNIQUE
        )"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_occurred_at
        ON tool_audit_events (occurred_at DESC, seq DESC)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_event_type
        ON tool_audit_events (event_type, seq DESC)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_approval_id
        ON tool_audit_events (approval_id, seq ASC)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_principal_session
        ON tool_audit_events (principal_id, session_id, seq DESC)"""
    )
    db.execute(
        """CREATE TRIGGER IF NOT EXISTS trg_tool_audit_events_no_update
        BEFORE UPDATE ON tool_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'tool_audit_events is append-only');
        END"""
    )
    db.execute(
        """CREATE TRIGGER IF NOT EXISTS trg_tool_audit_events_no_delete
        BEFORE DELETE ON tool_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'tool_audit_events is append-only');
        END"""
    )


def _apply_emergency_stop_and_audit_v5(db: sqlite3.Connection) -> None:
    """Migration 5: add singleton emergency-stop state and extend audit event types."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS ghost_safety_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            emergency_stop_active INTEGER NOT NULL CHECK (emergency_stop_active IN (0, 1)),
            activated_at TEXT,
            activated_by_principal TEXT,
            activated_by_session TEXT,
            cleared_at TEXT,
            cleared_by_principal TEXT,
            cleared_by_session TEXT,
            generation INTEGER NOT NULL CHECK (generation >= 0),
            updated_at TEXT NOT NULL
        )"""
    )
    db.execute(
        """INSERT OR IGNORE INTO ghost_safety_state (
            id, emergency_stop_active, generation, updated_at
        ) VALUES (1, 0, 0, '1970-01-01T00:00:00Z')"""
    )

    # SQLite cannot alter CHECK constraints in place; rebuild tool_audit_events
    # while preserving every explicit seq, event_id, timestamp, field, and hash.
    db.execute("DROP TRIGGER IF EXISTS trg_tool_audit_events_no_update")
    db.execute("DROP TRIGGER IF EXISTS trg_tool_audit_events_no_delete")
    db.execute(
        """CREATE TABLE tool_audit_events_v5 (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            event_type TEXT NOT NULL CHECK(
                event_type IN (
                    'approval_requested',
                    'approval_approved',
                    'approval_denied',
                    'approval_expired',
                    'approval_revoked',
                    'approval_consumed',
                    'emergency_stop_activated',
                    'emergency_stop_cleared'
                )
            ),
            occurred_at TEXT NOT NULL,
            principal_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            approval_id TEXT,
            tool_name TEXT,
            tool_version TEXT,
            risk_level TEXT CHECK(
                risk_level IS NULL OR risk_level IN (
                    'read_only',
                    'reversible_write',
                    'external_side_effect',
                    'destructive'
                )
            ),
            required_scopes_json TEXT NOT NULL,
            action_digest TEXT,
            prev_event_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL UNIQUE
        )"""
    )
    db.execute(
        """INSERT INTO tool_audit_events_v5 (
            seq, event_id, event_type, occurred_at, principal_id, session_id,
            approval_id, tool_name, tool_version, risk_level,
            required_scopes_json, action_digest, prev_event_hash, event_hash
        )
        SELECT
            seq, event_id, event_type, occurred_at, principal_id, session_id,
            approval_id, tool_name, tool_version, risk_level,
            required_scopes_json, action_digest, prev_event_hash, event_hash
        FROM tool_audit_events
        ORDER BY seq ASC"""
    )
    db.execute("DROP TABLE tool_audit_events")
    db.execute("ALTER TABLE tool_audit_events_v5 RENAME TO tool_audit_events")

    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_occurred_at
        ON tool_audit_events (occurred_at DESC, seq DESC)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_event_type
        ON tool_audit_events (event_type, seq DESC)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_approval_id
        ON tool_audit_events (approval_id, seq ASC)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_principal_session
        ON tool_audit_events (principal_id, session_id, seq DESC)"""
    )
    db.execute(
        """CREATE TRIGGER IF NOT EXISTS trg_tool_audit_events_no_update
        BEFORE UPDATE ON tool_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'tool_audit_events is append-only');
        END"""
    )
    db.execute(
        """CREATE TRIGGER IF NOT EXISTS trg_tool_audit_events_no_delete
        BEFORE DELETE ON tool_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'tool_audit_events is append-only');
        END"""
    )


def _apply_workspaces_table(db: sqlite3.Connection) -> None:
    """Migration 6: add persistent allowlist table for read-only workspaces."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS workspaces (
            workspace_id TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            canonical_path TEXT NOT NULL,
            normalized_key TEXT NOT NULL UNIQUE,
            enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
            created_at TEXT NOT NULL
        )"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_workspaces_enabled_created_at
        ON workspaces (enabled, created_at DESC)"""
    )


def _apply_workspace_proposals_table(db: sqlite3.Connection) -> None:
    """Migration 7: add persistent table for proposal-only change plans and diffs."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS workspace_proposals (
            proposal_id TEXT PRIMARY KEY,
            workspace_id TEXT NOT NULL,
            provider TEXT NOT NULL CHECK (provider IN ('local', 'cloud')),
            model_name TEXT NOT NULL,
            objective TEXT NOT NULL,
            title TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('ready', 'accepted', 'rejected')),
            plan_json TEXT NOT NULL,
            base_hashes_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (workspace_id) REFERENCES workspaces(workspace_id)
        )"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_workspace_proposals_workspace_created
        ON workspace_proposals (workspace_id, created_at DESC)"""
    )


def _apply_workspace_executions_and_audit_v8(db: sqlite3.Connection) -> None:
    """Migration 8: add execution journal table and extend audit event types."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS workspace_change_executions (
            execution_id TEXT PRIMARY KEY,
            approval_id TEXT NOT NULL UNIQUE,
            tool_name TEXT NOT NULL,
            tool_version TEXT NOT NULL,
            action_digest TEXT NOT NULL,
            workspace_id TEXT NOT NULL,
            proposal_id TEXT NOT NULL,
            change_index INTEGER NOT NULL CHECK (change_index >= 0),
            relative_path TEXT NOT NULL,
            operation TEXT NOT NULL CHECK (operation IN ('modify', 'create')),
            base_sha256 TEXT CHECK (
                (operation = 'modify' AND base_sha256 IS NOT NULL AND length(base_sha256) = 64)
                OR (operation = 'create' AND base_sha256 IS NULL)
            ),
            proposed_sha256 TEXT NOT NULL CHECK (length(proposed_sha256) = 64),
            staging_name TEXT,
            state TEXT NOT NULL CHECK (
                state IN (
                    'reserved',
                    'staged',
                    'applied',
                    'interrupted',
                    'conflict',
                    'recovery_required',
                    'failed'
                )
            ),
            reason_code TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            staged_at TEXT,
            completed_at TEXT
        )"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_workspace_change_executions_state
        ON workspace_change_executions (state, updated_at)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_workspace_change_executions_proposal
        ON workspace_change_executions (proposal_id, change_index)"""
    )

    # Rebuild tool_audit_events safely to extend event_type CHECK constraint.
    db.execute("DROP TRIGGER IF EXISTS trg_tool_audit_events_no_update")
    db.execute("DROP TRIGGER IF EXISTS trg_tool_audit_events_no_delete")
    db.execute(
        """CREATE TABLE tool_audit_events_v8 (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            event_type TEXT NOT NULL CHECK(
                event_type IN (
                    'approval_requested',
                    'approval_approved',
                    'approval_denied',
                    'approval_expired',
                    'approval_revoked',
                    'approval_consumed',
                    'emergency_stop_activated',
                    'emergency_stop_cleared',
                    'workspace_change_applied',
                    'workspace_change_recovered',
                    'workspace_change_interrupted',
                    'workspace_change_failed'
                )
            ),
            occurred_at TEXT NOT NULL,
            principal_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            approval_id TEXT,
            tool_name TEXT,
            tool_version TEXT,
            risk_level TEXT CHECK(
                risk_level IS NULL OR risk_level IN (
                    'read_only',
                    'reversible_write',
                    'external_side_effect',
                    'destructive'
                )
            ),
            required_scopes_json TEXT NOT NULL,
            action_digest TEXT,
            prev_event_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL UNIQUE
        )"""
    )
    db.execute(
        """INSERT INTO tool_audit_events_v8 (
            seq, event_id, event_type, occurred_at, principal_id, session_id,
            approval_id, tool_name, tool_version, risk_level,
            required_scopes_json, action_digest, prev_event_hash, event_hash
        )
        SELECT
            seq, event_id, event_type, occurred_at, principal_id, session_id,
            approval_id, tool_name, tool_version, risk_level,
            required_scopes_json, action_digest, prev_event_hash, event_hash
        FROM tool_audit_events
        ORDER BY seq ASC"""
    )
    db.execute("DROP TABLE tool_audit_events")
    db.execute("ALTER TABLE tool_audit_events_v8 RENAME TO tool_audit_events")

    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_occurred_at
        ON tool_audit_events (occurred_at DESC, seq DESC)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_event_type
        ON tool_audit_events (event_type, seq DESC)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_approval_id
        ON tool_audit_events (approval_id, seq ASC)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_principal_session
        ON tool_audit_events (principal_id, session_id, seq DESC)"""
    )
    db.execute(
        """CREATE TRIGGER IF NOT EXISTS trg_tool_audit_events_no_update
        BEFORE UPDATE ON tool_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'tool_audit_events is append-only');
        END"""
    )
    db.execute(
        """CREATE TRIGGER IF NOT EXISTS trg_tool_audit_events_no_delete
        BEFORE DELETE ON tool_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'tool_audit_events is append-only');
        END"""
    )


def _apply_staging_identity_v9(db: sqlite3.Connection) -> None:
    """Add durable NTFS staging file identity columns to workspace_change_executions."""
    existing_cols = {
        str(row[1])
        for row in db.execute("PRAGMA table_info(workspace_change_executions)").fetchall()
    }
    if "staging_vol_serial" not in existing_cols:
        db.execute("ALTER TABLE workspace_change_executions ADD COLUMN staging_vol_serial INTEGER")
    if "staging_file_index_high" not in existing_cols:
        db.execute("ALTER TABLE workspace_change_executions ADD COLUMN staging_file_index_high INTEGER")
    if "staging_file_index_low" not in existing_cols:
        db.execute("ALTER TABLE workspace_change_executions ADD COLUMN staging_file_index_low INTEGER")


def _apply_backup_identity_v10(db: sqlite3.Connection) -> None:
    """Add durable backup filename and original target NTFS identity columns."""
    existing_cols = {
        str(row[1])
        for row in db.execute("PRAGMA table_info(workspace_change_executions)").fetchall()
    }
    if "backup_name" not in existing_cols:
        db.execute("ALTER TABLE workspace_change_executions ADD COLUMN backup_name TEXT")
    if "target_vol_serial" not in existing_cols:
        db.execute("ALTER TABLE workspace_change_executions ADD COLUMN target_vol_serial INTEGER")
    if "target_file_index_high" not in existing_cols:
        db.execute("ALTER TABLE workspace_change_executions ADD COLUMN target_file_index_high INTEGER")
    if "target_file_index_low" not in existing_cols:
        db.execute("ALTER TABLE workspace_change_executions ADD COLUMN target_file_index_low INTEGER")


def _apply_memory_items_and_audit_v11(db: sqlite3.Connection) -> None:
    """Migration 11: add user-controlled memory_items table and memory audit events."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS memory_items (
            memory_id TEXT PRIMARY KEY,
            principal_id TEXT NOT NULL,
            category TEXT NOT NULL CHECK(
                category IN (
                    'user_preference',
                    'personal_context',
                    'project_context',
                    'workflow_preference',
                    'technical_context'
                )
            ),
            memory_key TEXT NOT NULL CHECK(length(memory_key) BETWEEN 1 AND 120),
            content TEXT NOT NULL CHECK(length(content) BETWEEN 1 AND 4000),
            source TEXT NOT NULL CHECK(source IN ('user_manual')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE (principal_id, category, memory_key)
        )"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_memory_items_principal_updated
        ON memory_items (principal_id, updated_at DESC)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_memory_items_principal_category
        ON memory_items (principal_id, category, updated_at DESC)"""
    )

    # Safely rebuild tool_audit_events to extend event_type CHECK constraint.
    db.execute("DROP TRIGGER IF EXISTS trg_tool_audit_events_no_update")
    db.execute("DROP TRIGGER IF EXISTS trg_tool_audit_events_no_delete")
    db.execute(
        """CREATE TABLE tool_audit_events_v11 (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            event_type TEXT NOT NULL CHECK(
                event_type IN (
                    'approval_requested',
                    'approval_approved',
                    'approval_denied',
                    'approval_expired',
                    'approval_revoked',
                    'approval_consumed',
                    'emergency_stop_activated',
                    'emergency_stop_cleared',
                    'workspace_change_applied',
                    'workspace_change_recovered',
                    'workspace_change_interrupted',
                    'workspace_change_failed',
                    'memory_created',
                    'memory_updated',
                    'memory_deleted'
                )
            ),
            occurred_at TEXT NOT NULL,
            principal_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            approval_id TEXT,
            tool_name TEXT,
            tool_version TEXT,
            risk_level TEXT CHECK(
                risk_level IS NULL OR risk_level IN (
                    'read_only',
                    'reversible_write',
                    'external_side_effect',
                    'destructive'
                )
            ),
            required_scopes_json TEXT NOT NULL,
            action_digest TEXT,
            prev_event_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL UNIQUE
        )"""
    )
    db.execute(
        """INSERT INTO tool_audit_events_v11 (
            seq, event_id, event_type, occurred_at, principal_id, session_id,
            approval_id, tool_name, tool_version, risk_level,
            required_scopes_json, action_digest, prev_event_hash, event_hash
        )
        SELECT
            seq, event_id, event_type, occurred_at, principal_id, session_id,
            approval_id, tool_name, tool_version, risk_level,
            required_scopes_json, action_digest, prev_event_hash, event_hash
        FROM tool_audit_events
        ORDER BY seq ASC"""
    )
    db.execute("DROP TABLE tool_audit_events")
    db.execute("ALTER TABLE tool_audit_events_v11 RENAME TO tool_audit_events")

    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_occurred_at
        ON tool_audit_events (occurred_at DESC, seq DESC)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_event_type
        ON tool_audit_events (event_type, seq DESC)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_approval_id
        ON tool_audit_events (approval_id, seq ASC)"""
    )
    db.execute(
        """CREATE INDEX IF NOT EXISTS idx_tool_audit_events_principal_session
        ON tool_audit_events (principal_id, session_id, seq DESC)"""
    )
    db.execute(
        """CREATE TRIGGER IF NOT EXISTS trg_tool_audit_events_no_update
        BEFORE UPDATE ON tool_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'tool_audit_events is append-only');
        END"""
    )
    db.execute(
        """CREATE TRIGGER IF NOT EXISTS trg_tool_audit_events_no_delete
        BEFORE DELETE ON tool_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'tool_audit_events is append-only');
        END"""
    )


MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version=1,
        name="initial_schema_and_indexes",
        apply=_apply_initial_schema_and_indexes,
    ),
    Migration(
        version=2,
        name="add_app_settings_table",
        apply=_apply_app_settings_table,
    ),
    Migration(
        version=3,
        name="add_tool_approvals_table",
        apply=_apply_tool_approvals_table,
    ),
    Migration(
        version=4,
        name="add_tool_audit_events_table",
        apply=_apply_tool_audit_events_table,
    ),
    Migration(
        version=5,
        name="add_emergency_stop_and_extend_audit_types",
        apply=_apply_emergency_stop_and_audit_v5,
    ),
    Migration(
        version=6,
        name="add_workspaces_table",
        apply=_apply_workspaces_table,
    ),
    Migration(
        version=7,
        name="add_workspace_proposals_table",
        apply=_apply_workspace_proposals_table,
    ),
    Migration(
        version=8,
        name="add_workspace_executions_and_extend_audit_types",
        apply=_apply_workspace_executions_and_audit_v8,
    ),
    Migration(
        version=9,
        name="add_durable_staging_identity_columns",
        apply=_apply_staging_identity_v9,
    ),
    Migration(
        version=10,
        name="add_durable_backup_and_target_identity_columns",
        apply=_apply_backup_identity_v10,
    ),
    Migration(
        version=11,
        name="add_memory_items_and_extend_audit_types",
        apply=_apply_memory_items_and_audit_v11,
    ),
)


def _resolve_db_path(db_path: Path | str | None) -> Path:
    if db_path is not None:
        return Path(db_path)
    return Path(get_settings().database_path)


def _validate_migrations(migrations: Sequence[Migration]) -> int:
    previous_version = 0
    for migration in migrations:
        if migration.version <= previous_version:
            raise MigrationError(
                f"Migrations must have strictly ascending positive versions "
                f"(got {migration.version} after {previous_version})."
            )
        previous_version = migration.version
    return previous_version


def get_schema_version(db: sqlite3.Connection) -> int:
    """Return the database's ``PRAGMA user_version`` integer."""
    row = db.execute("PRAGMA user_version").fetchone()
    return int(row[0]) if row is not None else 0


def get_journal_mode(db: sqlite3.Connection) -> str:
    """Return the database's active ``PRAGMA journal_mode`` in lowercase."""
    row = db.execute("PRAGMA journal_mode").fetchone()
    return str(row[0]).lower() if row is not None else ""


def _open_connection(
    path: Path,
    *,
    timeout: float,
    busy_timeout_ms: int,
    isolation_level: str | None,
) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(
        path,
        timeout=timeout,
        isolation_level=isolation_level,
    )
    try:
        db.row_factory = sqlite3.Row
        db.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
        db.execute("PRAGMA foreign_keys = ON")
        fk_row = db.execute("PRAGMA foreign_keys").fetchone()
        if fk_row is None or int(fk_row[0]) != 1:
            raise DatabaseError("SQLite foreign_keys enforcement could not be enabled.")
        return db
    except Exception:
        db.close()
        raise


@contextmanager
def connect(
    db_path: Path | str | None = None,
    *,
    timeout: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> Iterator[sqlite3.Connection]:
    """Open a per-call SQLite connection with explicit lifecycle management.

    Applies ``sqlite3.Row``, ``busy_timeout``, and verified ``foreign_keys = ON``
    on every connection. Commits any active transaction on normal exit, rolls back
    on exception, and always closes the connection in ``finally``.

    WAL mode is intentionally managed separately during ``initialize_database()``.
    """
    path = _resolve_db_path(db_path)
    db = _open_connection(
        path,
        timeout=timeout,
        busy_timeout_ms=busy_timeout_ms,
        isolation_level="",
    )
    try:
        yield db
        if db.in_transaction:
            db.commit()
    except BaseException:
        if db.in_transaction:
            db.rollback()
        raise
    finally:
        db.close()


def enable_wal_mode(
    db_path: Path | str | None = None,
    *,
    timeout: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> str:
    """Activate and verify ``PRAGMA journal_mode = WAL`` outside any transaction."""
    path = _resolve_db_path(db_path)
    db = _open_connection(
        path,
        timeout=timeout,
        busy_timeout_ms=busy_timeout_ms,
        isolation_level=None,
    )
    try:
        current_mode = get_journal_mode(db)
        if current_mode != "wal":
            row = db.execute("PRAGMA journal_mode = WAL").fetchone()
            current_mode = str(row[0]).lower() if row is not None else ""
        if current_mode != "wal":
            raise DatabaseError(
                f"Expected SQLite journal_mode 'wal', got '{current_mode}'."
            )
        return current_mode
    finally:
        db.close()


def run_migrations(
    db_path: Path | str | None = None,
    *,
    migrations: Sequence[Migration] = MIGRATIONS,
    timeout: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> int:
    """Run pending ordered migrations transactionally using ``PRAGMA user_version``.

    Rejects databases whose ``user_version`` is newer than the highest supported
    migration version without modifying them.
    """
    latest_version = _validate_migrations(migrations)
    path = _resolve_db_path(db_path)
    db = _open_connection(
        path,
        timeout=timeout,
        busy_timeout_ms=busy_timeout_ms,
        isolation_level=None,
    )
    try:
        current_version = get_schema_version(db)
        if current_version > latest_version:
            raise UnsupportedSchemaVersionError(
                f"Database schema version {current_version} is newer than "
                f"supported version {latest_version}."
            )

        for migration in migrations:
            if migration.version <= current_version:
                continue
            db.execute("BEGIN IMMEDIATE")
            try:
                migration.apply(db)
                db.execute(f"PRAGMA user_version = {int(migration.version)}")
                db.execute("COMMIT")
            except Exception as exc:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                if isinstance(exc, MigrationError):
                    raise
                raise MigrationError(
                    f"Migration v{migration.version} ({migration.name}) failed: {exc}"
                ) from exc
            current_version = migration.version

        return current_version
    finally:
        db.close()


def initialize_database(
    db_path: Path | str | None = None,
    *,
    migrations: Sequence[Migration] = MIGRATIONS,
    timeout: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> int:
    """Initialize SQLite storage: guard version, enable WAL, and run migrations.

    Checks schema version before mutating ``journal_mode`` so a database created
    by a newer GHOST build is never modified when rejected.
    """
    latest_version = _validate_migrations(migrations)
    path = _resolve_db_path(db_path)

    # Pre-flight version check without altering journal_mode on unsupported DBs.
    if path.exists():
        check_db = _open_connection(
            path,
            timeout=timeout,
            busy_timeout_ms=busy_timeout_ms,
            isolation_level=None,
        )
        try:
            current_version = get_schema_version(check_db)
            if current_version > latest_version:
                raise UnsupportedSchemaVersionError(
                    f"Database schema version {current_version} is newer than "
                    f"supported version {latest_version}."
                )
        finally:
            check_db.close()

    enable_wal_mode(path, timeout=timeout, busy_timeout_ms=busy_timeout_ms)
    return run_migrations(
        path,
        migrations=migrations,
        timeout=timeout,
        busy_timeout_ms=busy_timeout_ms,
    )
