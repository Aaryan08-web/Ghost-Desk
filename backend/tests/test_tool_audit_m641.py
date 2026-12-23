"""Tests for GHOST M6.4.1 append-only, hash-chained safety audit trail."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
from unittest.mock import patch

from fastapi.testclient import TestClient
from pydantic import Field
import pytest

from app.core.database import (
    MIGRATIONS,
    connect,
    get_schema_version,
    initialize_database,
    run_migrations,
)
from app.main import app
from app.tools import (
    GENESIS_PREV_HASH,
    ApprovalService,
    ApprovalStatus,
    AuditEventType,
    AuditService,
    PermissionScope,
    PolicyContext,
    PolicyRules,
    ToolArgumentModel,
    ToolDefinition,
    ToolRegistry,
    ToolRiskLevel,
    compute_audit_event_hash,
)


class _WriteArgs(ToolArgumentModel):
    path: str = Field(min_length=1, max_length=128)
    content: str = Field(min_length=1, max_length=512)


def _registry() -> ToolRegistry:
    return ToolRegistry.from_definitions(
        [
            ToolDefinition(
                name="fs.write",
                version="1.0.0",
                description="Write a reversible edit inside an allowlisted workspace.",
                risk_level=ToolRiskLevel.REVERSIBLE_WRITE,
                required_scopes=frozenset({PermissionScope.FILESYSTEM_WRITE}),
                input_model=_WriteArgs,
            )
        ]
    )


def _ctx() -> PolicyContext:
    return PolicyContext(
        principal_id="local_user",
        session_id="sess-audit",
        granted_scopes=frozenset({PermissionScope.FILESYSTEM_WRITE}),
        rules=PolicyRules.default_ghost_policy(),
    )


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}


def test_migration_v4_preserves_existing_records_and_creates_triggers(tmp_path: Path) -> None:
    db_path = tmp_path / "m641-mig.db"
    run_migrations(db_path, migrations=MIGRATIONS[:3])
    with connect(db_path) as db:
        assert get_schema_version(db) == 3
        db.execute("INSERT INTO conversations (id, title) VALUES ('c1', 'Keep chat')")
        db.execute("INSERT INTO messages (conversation_id, role, content) VALUES ('c1', 'user', 'hi')")
        db.execute("INSERT INTO app_settings (key, value) VALUES ('default_provider', 'local')")
        db.execute(
            """INSERT INTO tool_approvals (
                approval_id, tool_name, tool_version, tool_description,
                risk_level, required_scopes_json, principal_id, session_id,
                canonical_arguments_json, action_digest, status, created_at, expires_at
            ) VALUES (
                'a1', 'fs.write', '1.0.0', 'desc', 'reversible_write',
                '["filesystem.write"]', 'local_user', 'sess-1',
                '{"content":"x","path":"p"}', ?, 'pending',
                '2026-12-22T10:00:00Z', '2026-12-22T10:05:00Z'
            )""",
            ("a" * 64,),
        )

    initialize_database(db_path)
    with connect(db_path) as db:
        assert get_schema_version(db) == MIGRATIONS[-1].version
        assert db.execute("SELECT title FROM conversations WHERE id='c1'").fetchone()[0] == "Keep chat"
        assert db.execute("SELECT content FROM messages WHERE conversation_id='c1'").fetchone()[0] == "hi"
        assert db.execute("SELECT value FROM app_settings WHERE key='default_provider'").fetchone()[0] == "local"
        assert db.execute("SELECT approval_id FROM tool_approvals WHERE approval_id='a1'").fetchone()[0] == "a1"
        triggers = {
            row[0]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='tool_audit_events'"
            ).fetchall()
        }
        assert "trg_tool_audit_events_no_update" in triggers
        assert "trg_tool_audit_events_no_delete" in triggers
        indexes = {
            row[0]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='tool_audit_events'"
            ).fetchall()
        }
        assert {
            "idx_tool_audit_events_occurred_at",
            "idx_tool_audit_events_event_type",
            "idx_tool_audit_events_approval_id",
            "idx_tool_audit_events_principal_session",
        }.issubset(indexes)


def test_deterministic_hash_chain_persistence_and_lifecycle_events(tmp_path: Path) -> None:
    db_path = tmp_path / "m641-chain.db"
    initialize_database(db_path)
    reg = _registry()
    approvals = ApprovalService(reg, db_path=db_path)
    audit = AuditService(db_path=db_path)
    t0 = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)

    # Full lifecycle across multiple approvals
    r1 = approvals.create_approval_request("fs.write", {"path": "a.txt", "content": "1"}, _ctx(), now=t0)
    approvals.approve(r1.approval_id, now=t0 + timedelta(seconds=1))
    res = approvals.consume_approved_action(
        approval_id=r1.approval_id,
        expected_action_digest=r1.action_digest,
        principal_id="local_user",
        session_id="sess-audit",
        now=t0 + timedelta(seconds=2),
    )
    assert res.ok is True

    r2 = approvals.create_approval_request("fs.write", {"path": "b.txt", "content": "2"}, _ctx(), now=t0)
    approvals.deny(r2.approval_id, now=t0 + timedelta(seconds=3))

    r3 = approvals.create_approval_request("fs.write", {"path": "c.txt", "content": "3"}, _ctx(), now=t0)
    approvals.revoke(r3.approval_id, now=t0 + timedelta(seconds=4))

    r4 = approvals.create_approval_request("fs.write", {"path": "d.txt", "content": "4"}, _ctx(), ttl_seconds=10, now=t0)
    approvals.expire_overdue_approvals(now=t0 + timedelta(seconds=11))

    # Restart simulation with fresh AuditService
    restarted_audit = AuditService(db_path=db_path)
    events = list(reversed(restarted_audit.list_events(limit=50)))
    assert [e.event_type for e in events] == [
        AuditEventType.APPROVAL_REQUESTED,
        AuditEventType.APPROVAL_APPROVED,
        AuditEventType.APPROVAL_CONSUMED,
        AuditEventType.APPROVAL_REQUESTED,
        AuditEventType.APPROVAL_DENIED,
        AuditEventType.APPROVAL_REQUESTED,
        AuditEventType.APPROVAL_REVOKED,
        AuditEventType.APPROVAL_REQUESTED,
        AuditEventType.APPROVAL_EXPIRED,
    ]
    assert events[0].prev_event_hash == GENESIS_PREV_HASH
    for idx in range(1, len(events)):
        assert events[idx].seq == events[idx - 1].seq + 1
        assert events[idx].prev_event_hash == events[idx - 1].event_hash

    verification = restarted_audit.verify_chain()
    assert verification.valid is True
    assert verification.checked_events == len(events)
    assert verification.head_hash == events[-1].event_hash

    # Deterministic hash recomputation
    first = events[0]
    recomputed = compute_audit_event_hash(
        event_id=first.event_id,
        event_type=first.event_type,
        occurred_at=first.occurred_at.isoformat().replace("+00:00", "Z"),
        principal_id=first.principal_id,
        session_id=first.session_id,
        approval_id=first.approval_id,
        tool_name=first.tool_name,
        tool_version=first.tool_version,
        risk_level=first.risk_level,
        required_scopes=first.required_scopes,
        action_digest=first.action_digest,
        prev_event_hash=first.prev_event_hash,
    )
    assert recomputed == first.event_hash


def test_triggers_reject_update_delete_and_chain_detects_tampering(tmp_path: Path) -> None:
    db_path = tmp_path / "m641-tamper.db"
    initialize_database(db_path)
    approvals = ApprovalService(_registry(), db_path=db_path)
    audit = AuditService(db_path=db_path)
    t0 = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)

    r1 = approvals.create_approval_request("fs.write", {"path": "a.txt", "content": "1"}, _ctx(), now=t0)
    approvals.approve(r1.approval_id, now=t0 + timedelta(seconds=1))
    assert audit.verify_chain().valid is True

    # SQLite triggers must reject UPDATE and DELETE directly
    raw = sqlite3.connect(db_path)
    try:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            raw.execute("UPDATE tool_audit_events SET principal_id = 'attacker' WHERE seq = 1")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            raw.execute("DELETE FROM tool_audit_events WHERE seq = 1")

        # Simulate privileged out-of-band tampering: drop trigger, alter row
        raw.execute("DROP TRIGGER trg_tool_audit_events_no_update")
        raw.execute("UPDATE tool_audit_events SET principal_id = 'attacker' WHERE seq = 1")
        raw.commit()
    finally:
        raw.close()

    broken = audit.verify_chain()
    assert broken.valid is False
    assert broken.error_seq == 1
    assert broken.reason == "event_hash_mismatch"

    # Simulate missing sequence / deleted middle row
    db_path_2 = tmp_path / "m641-gap.db"
    initialize_database(db_path_2)
    approvals_2 = ApprovalService(_registry(), db_path=db_path_2)
    audit_2 = AuditService(db_path=db_path_2)
    r2 = approvals_2.create_approval_request("fs.write", {"path": "x.txt", "content": "1"}, _ctx(), now=t0)
    approvals_2.approve(r2.approval_id, now=t0 + timedelta(seconds=1))
    raw2 = sqlite3.connect(db_path_2)
    try:
        raw2.execute("DROP TRIGGER trg_tool_audit_events_no_delete")
        raw2.execute("DELETE FROM tool_audit_events WHERE seq = 1")
        raw2.commit()
    finally:
        raw2.close()
    gap = audit_2.verify_chain()
    assert gap.valid is False
    assert gap.error_seq == 2
    assert gap.checked_events == 0
    assert gap.reason == "sequence_gap_or_reorder"


def test_atomic_rollback_when_audit_insert_fails(tmp_path: Path) -> None:
    db_path = tmp_path / "m641-rollback.db"
    initialize_database(db_path)
    approvals = ApprovalService(_registry(), db_path=db_path)
    audit = AuditService(db_path=db_path)
    t0 = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)

    # Failure during creation leaves NO approval row
    with patch("app.tools.approvals.append_audit_event_in_tx", side_effect=RuntimeError("audit boom")):
        with pytest.raises(RuntimeError, match="audit boom"):
            approvals.create_approval_request("fs.write", {"path": "a.txt", "content": "1"}, _ctx(), now=t0)
    with connect(db_path) as db:
        assert db.execute("SELECT COUNT(*) FROM tool_approvals").fetchone()[0] == 0
    assert audit.list_events() == ()

    # Create legitimately, then fail audit during approve -> status must remain PENDING
    rec = approvals.create_approval_request("fs.write", {"path": "a.txt", "content": "1"}, _ctx(), now=t0)
    with patch("app.tools.approvals.append_audit_event_in_tx", side_effect=RuntimeError("audit boom")):
        with pytest.raises(RuntimeError, match="audit boom"):
            approvals.approve(rec.approval_id, now=t0 + timedelta(seconds=1))
    assert approvals.get_approval(rec.approval_id, now=t0 + timedelta(seconds=2)).status is ApprovalStatus.PENDING
    assert len(audit.list_events()) == 1


def test_concurrent_consume_records_single_audit_event_and_no_secrets(tmp_path: Path) -> None:
    db_path = tmp_path / "m641-concurrent.db"
    initialize_database(db_path)
    approvals = ApprovalService(_registry(), db_path=db_path)
    audit = AuditService(db_path=db_path)
    t0 = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)

    secret = "sk-audit-must-never-store-this-secret-99999"
    rec = approvals.create_approval_request(
        "fs.write",
        {"path": "secret.txt", "content": secret},
        _ctx(),
        now=t0,
    )
    approvals.approve(rec.approval_id, now=t0 + timedelta(seconds=1))

    def _consume(_: int):
        return approvals.consume_approved_action(
            approval_id=rec.approval_id,
            expected_action_digest=rec.action_digest,
            principal_id="local_user",
            session_id="sess-audit",
            now=t0 + timedelta(seconds=2),
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(_consume, (1, 2)))
    assert sum(1 for r in results if r.ok) == 1

    consumed_events = audit.list_events(event_type=AuditEventType.APPROVAL_CONSUMED)
    assert len(consumed_events) == 1
    assert audit.verify_chain().valid is True

    # Secret argument content must never appear in any audit event
    all_events_json = json.dumps([e.to_public_dict() for e in audit.list_events()])
    assert secret not in all_events_json


def test_audit_api_read_only_auth_filters_and_pagination(tmp_path: Path) -> None:
    db_path = tmp_path / "m641-api.db"
    initialize_database(db_path)
    approvals = ApprovalService(_registry(), db_path=db_path)
    audit = AuditService(db_path=db_path)
    t0 = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)

    r1 = approvals.create_approval_request("fs.write", {"path": "a.txt", "content": "1"}, _ctx(), now=t0)
    approvals.approve(r1.approval_id, now=t0 + timedelta(seconds=1))
    r2 = approvals.create_approval_request("fs.write", {"path": "b.txt", "content": "2"}, _ctx(), now=t0 + timedelta(seconds=2))
    approvals.deny(r2.approval_id, now=t0 + timedelta(seconds=3))

    with patch("app.api.routes.get_audit_service", return_value=audit):
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            assert client.get("/api/audit/events").status_code == 401

            page = client.get("/api/audit/events?limit=2&offset=0", headers=_bearer())
            assert page.status_code == 200
            body = page.json()
            assert len(body["events"]) == 2
            assert body["chain"]["valid"] is True
            assert body["chain"]["checked_events"] == 4

            filtered = client.get(
                f"/api/audit/events?event_type=approval_denied&approval_id={r2.approval_id}",
                headers=_bearer(),
            )
            assert filtered.status_code == 200
            assert len(filtered.json()["events"]) == 1
            assert filtered.json()["events"][0]["event_type"] == "approval_denied"

            # Read-only boundaries: no mutation endpoints allowed
            assert client.post("/api/audit/events", headers=_bearer(), json={}).status_code == 405
            assert client.patch("/api/audit/events", headers=_bearer(), json={}).status_code == 405
            assert client.delete("/api/audit/events", headers=_bearer()).status_code == 405


def test_verify_chain_enforces_genesis_sequence_starts_at_one(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)

    # Empty audit table remains valid with 0 checked events.
    empty_db = tmp_path / "m6411-empty.db"
    initialize_database(empty_db)
    empty_audit = AuditService(db_path=empty_db)
    empty_res = empty_audit.verify_chain()
    assert empty_res.valid is True
    assert empty_res.checked_events == 0
    assert empty_res.head_hash == GENESIS_PREV_HASH

    # Normal chain starting at seq 1 passes verification.
    seq_db = tmp_path / "m6411-seq.db"
    initialize_database(seq_db)
    approvals = ApprovalService(_registry(), db_path=seq_db)
    audit = AuditService(db_path=seq_db)
    r1 = approvals.create_approval_request("fs.write", {"path": "a.txt", "content": "1"}, _ctx(), now=t0)
    approvals.approve(r1.approval_id, now=t0 + timedelta(seconds=1))
    assert audit.verify_chain().valid is True

    # Changing first event seq from 1 -> 5 (trigger temporarily dropped) must fail.
    raw = sqlite3.connect(seq_db)
    try:
        raw.execute("DROP TRIGGER trg_tool_audit_events_no_update")
        raw.execute("UPDATE tool_audit_events SET seq = 6 WHERE seq = 2")
        raw.execute("UPDATE tool_audit_events SET seq = 5 WHERE seq = 1")
        raw.commit()
    finally:
        raw.close()

    res_bad_first = audit.verify_chain()
    assert res_bad_first.valid is False
    assert res_bad_first.checked_events == 0
    assert res_bad_first.error_seq == 5
    assert res_bad_first.reason == "sequence_gap_or_reorder"

    # A later sequence gap (seq 1, then seq 3) must also fail.
    gap_db = tmp_path / "m6411-later-gap.db"
    initialize_database(gap_db)
    approvals_g = ApprovalService(_registry(), db_path=gap_db)
    audit_g = AuditService(db_path=gap_db)
    rg = approvals_g.create_approval_request("fs.write", {"path": "b.txt", "content": "2"}, _ctx(), now=t0)
    approvals_g.approve(rg.approval_id, now=t0 + timedelta(seconds=1))
    raw_g = sqlite3.connect(gap_db)
    try:
        raw_g.execute("DROP TRIGGER trg_tool_audit_events_no_update")
        raw_g.execute("UPDATE tool_audit_events SET seq = 3 WHERE seq = 2")
        raw_g.commit()
    finally:
        raw_g.close()

    res_gap = audit_g.verify_chain()
    assert res_gap.valid is False
    assert res_gap.checked_events == 1
    assert res_gap.error_seq == 3
    assert res_gap.reason == "sequence_gap_or_reorder"
