"""Tests for M3.2 SQLite connection lifecycle, WAL, migrations, FKs, and indexes."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sqlite3
import tempfile
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from app.core.config import get_settings
from app.core.database import (
    DEFAULT_BUSY_TIMEOUT_MS,
    MIGRATIONS,
    Migration,
    MigrationError,
    UnsupportedSchemaVersionError,
    connect,
    enable_wal_mode,
    get_journal_mode,
    get_schema_version,
    initialize_database,
    run_migrations,
)
from app.main import app


def _create_legacy_pre_m3_db(path: Path) -> None:
    """Create a pre-M3 database fixture (journal_mode=delete, user_version=0, no indexes)."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            """CREATE TABLE conversations (
                id TEXT PRIMARY KEY, title TEXT NOT NULL DEFAULT 'New conversation',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )"""
        )
        conn.execute(
            """CREATE TABLE messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('user','assistant')),
                content TEXT NOT NULL, provider TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(conversation_id) REFERENCES conversations(id)
            )"""
        )
        conn.execute(
            "INSERT INTO conversations (id, title, created_at, updated_at) "
            "VALUES ('conv-1', 'Legacy Chat 1', '2026-01-01 00:00:00', '2026-01-02 00:00:00')"
        )
        conn.execute(
            "INSERT INTO conversations (id, title, created_at, updated_at) "
            "VALUES ('conv-2', 'Legacy Chat 2', '2026-01-03 00:00:00', '2026-01-04 00:00:00')"
        )
        conn.execute(
            "INSERT INTO messages (conversation_id, role, content, provider) "
            "VALUES ('conv-1', 'user', 'Hello legacy', NULL)"
        )
        conn.execute(
            "INSERT INTO messages (conversation_id, role, content, provider) "
            "VALUES ('conv-1', 'assistant', 'Hi from pre-M3', 'local')"
        )
        conn.execute(
            "INSERT INTO messages (conversation_id, role, content, provider) "
            "VALUES ('conv-2', 'user', 'Second thread', NULL)"
        )
        conn.commit()
    finally:
        conn.close()


def test_connection_closes_after_normal_and_exceptional_exit(tmp_path: Path) -> None:
    db_path = tmp_path / "close.db"
    initialize_database(db_path)

    with connect(db_path) as db:
        captured = db
        assert db.execute("SELECT 1").fetchone()[0] == 1

    with pytest.raises(sqlite3.ProgrammingError):
        captured.execute("SELECT 1")

    with pytest.raises(RuntimeError, match="boom"):
        with connect(db_path) as db:
            captured_err = db
            db.execute("INSERT INTO conversations (id, title) VALUES ('err-conv', 'Fail')")
            raise RuntimeError("boom")

    with pytest.raises(sqlite3.ProgrammingError):
        captured_err.execute("SELECT 1")


def test_transaction_commit_and_rollback_behavior(tmp_path: Path) -> None:
    db_path = tmp_path / "tx.db"
    initialize_database(db_path)

    with connect(db_path) as db:
        db.execute("INSERT INTO conversations (id, title) VALUES ('ok-conv', 'Committed')")

    with pytest.raises(ValueError, match="abort"):
        with connect(db_path) as db:
            db.execute("INSERT INTO conversations (id, title) VALUES ('bad-conv', 'Rolled back')")
            raise ValueError("abort")

    with connect(db_path) as db:
        ids = [row["id"] for row in db.execute("SELECT id FROM conversations").fetchall()]

    assert ids == ["ok-conv"]


def test_connection_pragmas_and_row_factory(tmp_path: Path) -> None:
    db_path = tmp_path / "pragmas.db"
    with connect(db_path) as db:
        assert db.row_factory is sqlite3.Row
        assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert db.execute("PRAGMA busy_timeout").fetchone()[0] == DEFAULT_BUSY_TIMEOUT_MS
        # WAL is intentionally managed separately during initialize_database(), not connect().
        assert get_journal_mode(db) != "wal"


def test_separate_connections_per_call(tmp_path: Path) -> None:
    db_path = tmp_path / "distinct.db"
    initialize_database(db_path)

    with connect(db_path) as conn1:
        with connect(db_path) as conn2:
            assert conn1 is not conn2


def test_foreign_key_enforcement_rejects_invalid_conversation(tmp_path: Path) -> None:
    db_path = tmp_path / "fk.db"
    initialize_database(db_path)

    with pytest.raises(sqlite3.IntegrityError):
        with connect(db_path) as db:
            db.execute(
                "INSERT INTO messages (conversation_id, role, content) "
                "VALUES ('does-not-exist', 'user', 'orphan')"
            )

    with connect(db_path) as db:
        count = db.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
    assert count == 0


def test_wal_mode_enabled_and_verified(tmp_path: Path) -> None:
    db_path = tmp_path / "wal.db"
    assert initialize_database(db_path) == MIGRATIONS[-1].version

    with connect(db_path) as db:
        assert get_journal_mode(db) == "wal"

    # Separate helper call is also idempotent.
    assert enable_wal_mode(db_path) == "wal"


def test_migrate_from_pre_m3_schema_preserves_data_and_routes_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "legacy.db"
    _create_legacy_pre_m3_db(db_path)

    raw = sqlite3.connect(db_path)
    assert get_schema_version(raw) == 0
    assert get_journal_mode(raw) == "delete"
    raw.close()

    latest = MIGRATIONS[-1].version
    version = initialize_database(db_path)
    assert version == latest

    with connect(db_path) as db:
        assert get_schema_version(db) == latest
        assert get_journal_mode(db) == "wal"
        conversations = db.execute(
            "SELECT id, title FROM conversations ORDER BY updated_at DESC"
        ).fetchall()
        messages = db.execute(
            "SELECT conversation_id, role, content, provider FROM messages ORDER BY id"
        ).fetchall()

    assert [dict(row) for row in conversations] == [
        {"id": "conv-2", "title": "Legacy Chat 2"},
        {"id": "conv-1", "title": "Legacy Chat 1"},
    ]
    assert [dict(row) for row in messages] == [
        {"conversation_id": "conv-1", "role": "user", "content": "Hello legacy", "provider": None},
        {
            "conversation_id": "conv-1",
            "role": "assistant",
            "content": "Hi from pre-M3",
            "provider": "local",
        },
        {"conversation_id": "conv-2", "role": "user", "content": "Second thread", "provider": None},
    ]

    # Verify API routes read the migrated legacy records cleanly with auth.
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    get_settings.cache_clear()
    headers = {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}
    try:
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            list_resp = client.get("/api/conversations", headers=headers)
            detail_resp = client.get("/api/conversations/conv-1", headers=headers)
    finally:
        get_settings.cache_clear()

    assert list_resp.status_code == 200
    assert [row["id"] for row in list_resp.json()] == ["conv-2", "conv-1"]
    assert detail_resp.status_code == 200
    assert [m["content"] for m in detail_resp.json()["messages"]] == [
        "Hello legacy",
        "Hi from pre-M3",
    ]


def test_initialize_database_is_idempotent(tmp_path: Path) -> None:
    db_path = tmp_path / "idem.db"
    latest = MIGRATIONS[-1].version
    assert initialize_database(db_path) == latest
    with connect(db_path) as db:
        db.execute("INSERT INTO conversations (id, title) VALUES ('c1', 'Keep me')")
        db.execute(
            "INSERT INTO messages (conversation_id, role, content) "
            "VALUES ('c1', 'user', 'Persisted')"
        )

    assert initialize_database(db_path) == latest
    assert initialize_database(db_path) == latest

    with connect(db_path) as db:
        assert get_schema_version(db) == latest
        assert db.execute("SELECT title FROM conversations WHERE id='c1'").fetchone()[0] == "Keep me"
        assert db.execute("SELECT content FROM messages WHERE conversation_id='c1'").fetchone()[0] == "Persisted"


def test_failed_migration_rolls_back_atomically(tmp_path: Path) -> None:
    db_path = tmp_path / "rollback_mig.db"
    initialize_database(db_path)

    def broken_migration(db: sqlite3.Connection) -> None:
        db.execute("CREATE TABLE should_not_persist (id INTEGER PRIMARY KEY)")
        raise RuntimeError("simulated migration failure")

    latest = MIGRATIONS[-1].version
    extended = MIGRATIONS + (
        Migration(version=latest + 1, name="broken_migration", apply=broken_migration),
    )
    with pytest.raises(MigrationError, match="broken_migration"):
        run_migrations(db_path, migrations=extended)

    with connect(db_path) as db:
        assert get_schema_version(db) == latest
        exists = db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='should_not_persist'"
        ).fetchone()
        assert exists is None


def test_unsupported_future_schema_version_rejected_without_mutating_db(tmp_path: Path) -> None:
    db_path = tmp_path / "future.db"
    raw = sqlite3.connect(db_path)
    raw.execute("CREATE TABLE future_table (id INTEGER PRIMARY KEY)")
    raw.execute("PRAGMA user_version = 999")
    raw.commit()
    assert get_journal_mode(raw) == "delete"
    raw.close()

    with pytest.raises(UnsupportedSchemaVersionError, match="999"):
        initialize_database(db_path)

    # Journal mode and user_version must remain untouched.
    check = sqlite3.connect(db_path)
    try:
        assert get_schema_version(check) == 999
        assert get_journal_mode(check) == "delete"
    finally:
        check.close()


def test_missing_required_column_fails_safely(tmp_path: Path) -> None:
    db_path = tmp_path / "bad_schema.db"
    raw = sqlite3.connect(db_path)
    raw.execute("CREATE TABLE conversations (id TEXT PRIMARY KEY, title TEXT NOT NULL)")
    raw.execute("INSERT INTO conversations (id, title) VALUES ('keep', 'Existing')")
    raw.commit()
    raw.close()

    with pytest.raises(MigrationError, match="missing required columns"):
        initialize_database(db_path)

    check = sqlite3.connect(db_path)
    try:
        assert get_schema_version(check) == 0
        assert check.execute("SELECT id FROM conversations").fetchone()[0] == "keep"
    finally:
        check.close()


def test_indexes_exist_and_query_plans_use_them(tmp_path: Path) -> None:
    db_path = tmp_path / "indexes.db"
    initialize_database(db_path)

    with connect(db_path) as db:
        msg_indexes = [
            row["name"]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='messages'"
            ).fetchall()
        ]
        conv_indexes = [
            row["name"]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='index' "
                "AND tbl_name='conversations' AND name NOT LIKE 'sqlite_autoindex_%'"
            ).fetchall()
        ]
        assert msg_indexes == ["idx_messages_conversation_id_id"]
        assert conv_indexes == ["idx_conversations_updated_at_desc"]

        # Seed rows so query planner evaluates real tables cleanly.
        db.execute("INSERT INTO conversations (id, title) VALUES ('c1', 'T1')")
        db.execute(
            "INSERT INTO messages (conversation_id, role, content) VALUES ('c1', 'user', 'hi')"
        )

        plan_asc = " ".join(
            row["detail"]
            for row in db.execute(
                "EXPLAIN QUERY PLAN SELECT role, content, provider, created_at "
                "FROM messages WHERE conversation_id='c1' ORDER BY id"
            ).fetchall()
        )
        plan_desc = " ".join(
            row["detail"]
            for row in db.execute(
                "EXPLAIN QUERY PLAN SELECT role, content "
                "FROM messages WHERE conversation_id='c1' ORDER BY id DESC LIMIT 20"
            ).fetchall()
        )
        plan_convs = " ".join(
            row["detail"]
            for row in db.execute(
                "EXPLAIN QUERY PLAN SELECT id, title, created_at, updated_at "
                "FROM conversations ORDER BY updated_at DESC"
            ).fetchall()
        )

    assert "idx_messages_conversation_id_id" in plan_asc
    assert "idx_messages_conversation_id_id" in plan_desc
    assert "idx_conversations_updated_at_desc" in plan_convs


def test_concurrent_reads_and_writes_under_wal(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent.db"
    initialize_database(db_path)

    with connect(db_path) as db:
        db.execute("INSERT INTO conversations (id, title) VALUES ('shared', 'Concurrent')")

    def writer(idx: int) -> None:
        with connect(db_path) as db:
            db.execute(
                "INSERT INTO messages (conversation_id, role, content) VALUES (?, 'user', ?)",
                ("shared", f"msg-{idx}"),
            )

    def reader(_: int) -> int:
        with connect(db_path) as db:
            return int(
                db.execute(
                    "SELECT COUNT(*) FROM messages WHERE conversation_id='shared'"
                ).fetchone()[0]
            )

    with ThreadPoolExecutor(max_workers=8) as pool:
        write_futures = [pool.submit(writer, i) for i in range(40)]
        read_futures = [pool.submit(reader, i) for i in range(40)]
        for fut in write_futures:
            fut.result()
        read_counts = [fut.result() for fut in read_futures]

    assert all(count >= 0 for count in read_counts)
    with connect(db_path) as db:
        total = db.execute(
            "SELECT COUNT(*) FROM messages WHERE conversation_id='shared'"
        ).fetchone()[0]
    assert total == 40


def test_conftest_uses_isolated_temp_database() -> None:
    temp_root = Path(tempfile.gettempdir()).resolve()
    configured_db = Path(os.environ["DATABASE_PATH"]).resolve()
    assert configured_db.is_relative_to(temp_root)
    assert "ghost-pytest-" in str(configured_db)


def test_invalid_migration_order_rejected(tmp_path: Path) -> None:
    db_path = tmp_path / "bad_order.db"
    duplicate = (
        Migration(version=1, name="first", apply=lambda db: None),
        Migration(version=1, name="dup", apply=lambda db: None),
    )
    with pytest.raises(MigrationError, match="strictly ascending"):
        run_migrations(db_path, migrations=duplicate)


def test_initialize_database_wal_failure_raises(tmp_path: Path) -> None:
    from app.core.database import DatabaseError

    class _FakeRow:
        def __init__(self, val: object) -> None:
            self._val = val

        def __getitem__(self, idx: int) -> object:
            return self._val

    class _FakeCursor:
        def __init__(self, val: object) -> None:
            self._val = val

        def fetchone(self) -> _FakeRow:
            return _FakeRow(self._val)

    class _FakeConn:
        def __init__(self) -> None:
            self.row_factory = None
            self.closed = False

        def execute(self, sql: str) -> _FakeCursor:
            upper = sql.upper()
            if "FOREIGN_KEYS" in upper and "=" not in upper:
                return _FakeCursor(1)
            if "JOURNAL_MODE" in upper:
                return _FakeCursor("delete")
            return _FakeCursor(0)

        def close(self) -> None:
            self.closed = True

    fake_conn = _FakeConn()
    with patch("app.core.database.sqlite3.connect", return_value=fake_conn):
        with pytest.raises(DatabaseError, match="Expected SQLite journal_mode 'wal'"):
            enable_wal_mode(tmp_path / "wal_fail.db")
    assert fake_conn.closed is True
