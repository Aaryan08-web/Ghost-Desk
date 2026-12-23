"""Comprehensive backend and security tests for GHOST M8.1 persistent memory."""

from __future__ import annotations

import json
import os
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from app.core.database import (
    MIGRATIONS,
    connect,
    get_schema_version,
    initialize_database,
    run_migrations,
)
from app.core.memory import (
    MAX_MEMORY_CONTENT_LENGTH,
    MAX_MEMORY_KEY_LENGTH,
    MemoryCategory,
    MemoryDuplicateError,
    MemoryNotFoundError,
    MemoryService,
    MemoryValidationError,
)
from app.main import app
from app.tools import AuditEventType, AuditService, append_audit_event_in_tx


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}


def test_migration_v10_to_v11_preserves_data_audit_and_is_idempotent(tmp_path: Path) -> None:
    db_path = tmp_path / "m81-mig.db"
    run_migrations(db_path, migrations=MIGRATIONS[:10])
    with connect(db_path) as db:
        assert get_schema_version(db) == 10
        db.execute(
            """INSERT INTO workspaces (
                workspace_id, display_name, canonical_path, normalized_key, enabled, created_at
            ) VALUES ('w1', 'Proj', 'C:\\Proj', 'c:\\proj', 1, '2026-12-23T10:00:00Z')"""
        )
        append_audit_event_in_tx(
            db,
            event_type=AuditEventType.APPROVAL_REQUESTED,
            occurred_at="2026-12-23T10:00:00Z",
            principal_id="local_user",
            session_id="s1",
            approval_id="a1",
        )

    initialize_database(db_path)
    initialize_database(db_path)  # idempotent
    with connect(db_path) as db:
        assert get_schema_version(db) == MIGRATIONS[-1].version
        tables = {
            str(r[0]) for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert "memory_items" in tables
        assert db.execute("SELECT display_name FROM workspaces WHERE workspace_id='w1'").fetchone()[0] == "Proj"
        triggers = {
            str(r[0])
            for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='tool_audit_events'"
            ).fetchall()
        }
        assert "trg_tool_audit_events_no_update" in triggers
        assert "trg_tool_audit_events_no_delete" in triggers
    assert AuditService(db_path=db_path).verify_chain().valid is True


def test_memory_crud_search_filter_and_audit_privacy(tmp_path: Path) -> None:
    db_path = tmp_path / "m81-crud.db"
    initialize_database(db_path)
    svc = MemoryService(db_path=db_path)
    audit = AuditService(db_path=db_path)

    m1 = svc.create_memory(
        principal_id="alice",
        session_id="s1",
        category=MemoryCategory.USER_PREFERENCE,
        memory_key="Response language",
        content="Prefer concise English answers with Hindi summaries when requested.",
    )
    m2 = svc.create_memory(
        principal_id="alice",
        session_id="s1",
        category=MemoryCategory.TECHNICAL_CONTEXT,
        memory_key="Backend stack",
        content="FastAPI, SQLite WAL, and 100% test coverage goals.",
    )

    assert m1.source == "user_manual"
    assert svc.get_memory(principal_id="alice", memory_id=m1.memory_id).content == m1.content

    # Category filter
    tech = svc.list_memories(principal_id="alice", category=MemoryCategory.TECHNICAL_CONTEXT)
    assert len(tech) == 1 and tech[0].memory_id == m2.memory_id

    # Search with LIKE metacharacter escaping & SQL injection safety
    pct = svc.list_memories(principal_id="alice", query="100%")
    assert len(pct) == 1 and pct[0].memory_id == m2.memory_id
    sqli = svc.list_memories(principal_id="alice", query="' OR 1=1 --")
    assert sqli == ()

    # Update
    updated = svc.update_memory(
        principal_id="alice",
        session_id="s2",
        memory_id=m1.memory_id,
        content="Prefer concise English technical responses.",
    )
    assert updated.content == "Prefer concise English technical responses."
    assert updated.memory_id == m1.memory_id

    # Single delete
    assert svc.delete_memory(principal_id="alice", session_id="s2", memory_id=m1.memory_id) is True
    with pytest.raises(MemoryNotFoundError):
        svc.get_memory(principal_id="alice", memory_id=m1.memory_id)

    # Delete all
    deleted_count = svc.delete_all_memories(principal_id="alice", session_id="s2")
    assert deleted_count == 1
    assert svc.list_memories(principal_id="alice") == ()
    assert svc.delete_all_memories(principal_id="alice", session_id="s2") == 0

    # Audit trail has distinct events, valid chain, and ZERO raw memory content!
    assert audit.verify_chain().valid is True
    events = audit.list_events(limit=50)
    types = [e.event_type for e in events]
    assert AuditEventType.MEMORY_CREATED in types
    assert AuditEventType.MEMORY_UPDATED in types
    assert AuditEventType.MEMORY_DELETED in types
    serialized = json.dumps([e.to_public_dict() for e in events])
    assert "Hindi summaries" not in serialized
    assert "FastAPI, SQLite WAL" not in serialized


def test_principal_isolation_and_duplicates(tmp_path: Path) -> None:
    db_path = tmp_path / "m81-iso.db"
    initialize_database(db_path)
    svc = MemoryService(db_path=db_path)

    alice_mem = svc.create_memory(
        principal_id="alice",
        session_id="s1",
        category=MemoryCategory.PROJECT_CONTEXT,
        memory_key="Repo",
        content="Ghost-Desk desktop app.",
    )
    # Same (category, key) is allowed for a different principal
    bob_mem = svc.create_memory(
        principal_id="bob",
        session_id="s2",
        category=MemoryCategory.PROJECT_CONTEXT,
        memory_key="Repo",
        content="Bob's separate repo.",
    )
    assert alice_mem.memory_id != bob_mem.memory_id

    # Duplicate for same principal rejected
    with pytest.raises(MemoryDuplicateError):
        svc.create_memory(
            principal_id="alice",
            session_id="s1",
            category=MemoryCategory.PROJECT_CONTEXT,
            memory_key="Repo",
            content="Duplicate entry.",
        )

    # Cross-principal read/update/delete all rejected
    with pytest.raises(MemoryNotFoundError):
        svc.get_memory(principal_id="bob", memory_id=alice_mem.memory_id)
    with pytest.raises(MemoryNotFoundError):
        svc.update_memory(
            principal_id="bob",
            session_id="s2",
            memory_id=alice_mem.memory_id,
            content="Hijacked!",
        )
    with pytest.raises(MemoryNotFoundError):
        svc.delete_memory(principal_id="bob", session_id="s2", memory_id=alice_mem.memory_id)

    # Bob's delete_all does NOT affect Alice
    assert svc.delete_all_memories(principal_id="bob", session_id="s2") == 1
    assert len(svc.list_memories(principal_id="alice")) == 1


@pytest.mark.parametrize(
    "bad_content",
    [
        "sk-proj-1234567890abcdefghijklmnopqrstuvwxyz",
        "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
        "AKIAIOSFODNN7EXAMPLE",
        "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc123def456",
        "api_key=super_secret_value_12345",
        "password: my_long_password_value",
    ],
)
def test_secret_rejection(tmp_path: Path, bad_content: str) -> None:
    db_path = tmp_path / "m81-sec.db"
    initialize_database(db_path)
    svc = MemoryService(db_path=db_path)
    with pytest.raises(MemoryValidationError):
        svc.create_memory(
            principal_id="local_user",
            session_id="s1",
            category=MemoryCategory.TECHNICAL_CONTEXT,
            memory_key="Note",
            content=bad_content,
        )


def test_ordinary_technical_prose_and_bounds(tmp_path: Path) -> None:
    db_path = tmp_path / "m81-bounds.db"
    initialize_database(db_path)
    svc = MemoryService(db_path=db_path)

    # Must NOT false-positive on ordinary technical discussion
    rec = svc.create_memory(
        principal_id="local_user",
        session_id="s1",
        category=MemoryCategory.TECHNICAL_CONTEXT,
        memory_key="Auth architecture",
        content="GHOST uses per-launch Bearer token auth and Windows Credential Manager for API keys.",
    )
    assert rec.memory_id.startswith("mem_")

    with pytest.raises(MemoryValidationError):
        svc.create_memory(
            principal_id="local_user",
            session_id="s1",
            category=MemoryCategory.USER_PREFERENCE,
            memory_key="   ",
            content="valid",
        )
    with pytest.raises(MemoryValidationError):
        svc.create_memory(
            principal_id="local_user",
            session_id="s1",
            category=MemoryCategory.USER_PREFERENCE,
            memory_key="k" * (MAX_MEMORY_KEY_LENGTH + 1),
            content="valid",
        )
    with pytest.raises(MemoryValidationError):
        svc.create_memory(
            principal_id="local_user",
            session_id="s1",
            category=MemoryCategory.USER_PREFERENCE,
            memory_key="valid",
            content="x" * (MAX_MEMORY_CONTENT_LENGTH + 1),
        )


def test_memory_api_auth_validation_and_crud() -> None:
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        # Unauthenticated requests rejected
        assert client.get("/api/memory").status_code == 401
        assert client.get("/api/memory/m1").status_code == 401
        assert client.post("/api/memory", json={}).status_code == 401
        assert client.patch("/api/memory/m1", json={}).status_code == 401
        assert client.delete("/api/memory/m1").status_code == 401
        assert client.delete("/api/memory").status_code == 401

        # Reject unknown fields including untrusted principal_id
        bad = client.post(
            "/api/memory",
            json={
                "category": "user_preference",
                "memory_key": "Theme",
                "content": "Dark mode",
                "principal_id": "admin",
            },
            headers=_bearer(),
        )
        assert bad.status_code == 422

        # Invalid category rejected
        bad_cat = client.post(
            "/api/memory",
            json={"category": "invalid_cat", "memory_key": "Theme", "content": "Dark"},
            headers=_bearer(),
        )
        assert bad_cat.status_code == 422

        # Full CRUD lifecycle
        created = client.post(
            "/api/memory",
            json={
                "category": "workflow_preference",
                "memory_key": "Editor",
                "content": "Prefer VS Code with PowerShell terminal.",
            },
            headers=_bearer(),
        )
        assert created.status_code == 201
        mid = created.json()["memory_id"]

        listed = client.get("/api/memory?category=workflow_preference&query=VS%20Code", headers=_bearer())
        assert listed.status_code == 200
        assert any(item["memory_id"] == mid for item in listed.json())

        got = client.get(f"/api/memory/{mid}", headers=_bearer())
        assert got.status_code == 200
        assert got.json()["memory_key"] == "Editor"

        updated = client.patch(
            f"/api/memory/{mid}",
            json={"content": "Prefer PowerShell 5.1 safe commands."},
            headers=_bearer(),
        )
        assert updated.status_code == 200
        assert updated.json()["content"] == "Prefer PowerShell 5.1 safe commands."

        deleted = client.delete(f"/api/memory/{mid}", headers=_bearer())
        assert deleted.status_code == 200
        assert client.get(f"/api/memory/{mid}", headers=_bearer()).status_code == 404

        cleared = client.delete("/api/memory", headers=_bearer())
        assert cleared.status_code == 200
        assert "deleted_count" in cleared.json()
