"""Security and regression tests for GHOST M6.4.2 persistent emergency stop."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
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
    CLEAR_EMERGENCY_STOP_PHRASE,
    ApprovalService,
    ApprovalStatus,
    AuditEventType,
    AuditService,
    EmergencyStopActiveError,
    EmergencyStopConfirmationError,
    EmergencyStopService,
    EmergencyStopStateError,
    PermissionScope,
    PolicyContext,
    PolicyRules,
    ToolArgumentModel,
    ToolDefinition,
    ToolRegistry,
    ToolRiskLevel,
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
        session_id="sess-stop",
        granted_scopes=frozenset({PermissionScope.FILESYSTEM_WRITE}),
        rules=PolicyRules.default_ghost_policy(),
    )


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}


def test_migration_v5_preserves_data_and_audit_hashes(tmp_path: Path) -> None:
    db_path = tmp_path / "m642-mig.db"
    run_migrations(db_path, migrations=MIGRATIONS[:4])
    reg = _registry()
    t0 = datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc)

    # Create pre-v5 data and audit events
    with connect(db_path) as db:
        assert get_schema_version(db) == 4
        db.execute("INSERT INTO conversations (id, title) VALUES ('c1', 'Keep chat')")
        db.execute("INSERT INTO messages (conversation_id, role, content) VALUES ('c1', 'user', 'hello')")
        db.execute("INSERT INTO app_settings (key, value) VALUES ('default_provider', 'local')")

    # Manually insert an approval + audit event at v4
    from app.tools.audit import append_audit_event_in_tx

    with connect(db_path) as db:
        db.execute(
            """INSERT INTO tool_approvals (
                approval_id, tool_name, tool_version, tool_description,
                risk_level, required_scopes_json, principal_id, session_id,
                canonical_arguments_json, action_digest, status, created_at, expires_at
            ) VALUES (
                'a1', 'fs.write', '1.0.0', 'desc', 'reversible_write',
                '["filesystem.write"]', 'local_user', 'sess-stop',
                '{"content":"x","path":"p"}', ?, 'pending',
                '2026-12-23T10:00:00Z', '2026-12-23T10:05:00Z'
            )""",
            ("a" * 64,),
        )
        ev_before = append_audit_event_in_tx(
            db,
            event_type=AuditEventType.APPROVAL_REQUESTED,
            occurred_at="2026-12-23T10:00:00Z",
            principal_id="local_user",
            session_id="sess-stop",
            approval_id="a1",
            tool_name="fs.write",
            tool_version="1.0.0",
            risk_level=ToolRiskLevel.REVERSIBLE_WRITE,
            required_scopes=(PermissionScope.FILESYSTEM_WRITE,),
            action_digest="a" * 64,
        )

    # Migrate to v5
    initialize_database(db_path)
    audit = AuditService(db_path=db_path)
    stop_svc = EmergencyStopService(db_path=db_path)

    with connect(db_path) as db:
        assert get_schema_version(db) == MIGRATIONS[-1].version
        assert db.execute("SELECT title FROM conversations WHERE id='c1'").fetchone()[0] == "Keep chat"
        assert db.execute("SELECT content FROM messages WHERE conversation_id='c1'").fetchone()[0] == "hello"
        assert db.execute("SELECT value FROM app_settings WHERE key='default_provider'").fetchone()[0] == "local"
        assert db.execute("SELECT approval_id FROM tool_approvals WHERE approval_id='a1'").fetchone()[0] == "a1"
        triggers = {
            r[0]
            for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='tool_audit_events'"
            ).fetchall()
        }
        assert {"trg_tool_audit_events_no_update", "trg_tool_audit_events_no_delete"}.issubset(triggers)

    # Existing event seq, event_id, hash, and chain validity must survive verbatim
    events_after = audit.list_events()
    assert len(events_after) == 1
    assert events_after[0].seq == ev_before.seq
    assert events_after[0].event_id == ev_before.event_id
    assert events_after[0].event_hash == ev_before.event_hash
    assert audit.verify_chain().valid is True

    # Initial emergency-stop state is inactive
    st = stop_svc.get_status()
    assert st.active is False
    assert st.generation == 0


def test_activate_revokes_expires_persists_and_blocks_approvals(tmp_path: Path) -> None:
    db_path = tmp_path / "m642-activate.db"
    initialize_database(db_path)
    reg = _registry()
    approvals = ApprovalService(reg, db_path=db_path)
    stop_svc = EmergencyStopService(db_path=db_path)
    audit = AuditService(db_path=db_path)
    t0 = datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc)

    r_expired = approvals.create_approval_request("fs.write", {"path": "exp.txt", "content": "1"}, _ctx(), ttl_seconds=10, now=t0)
    r_pending = approvals.create_approval_request("fs.write", {"path": "pend.txt", "content": "2"}, _ctx(), now=t0)
    r_approved = approvals.create_approval_request("fs.write", {"path": "app.txt", "content": "3"}, _ctx(), now=t0)
    approvals.approve(r_approved.approval_id, now=t0 + timedelta(seconds=1))

    t_stop = t0 + timedelta(seconds=15)
    res = stop_svc.activate(principal_id="local_user", session_id="sess-stop", now=t_stop)
    assert res.ok is True and res.changed is True
    assert res.expired_approvals == 1
    assert res.revoked_approvals == 2
    assert res.status.active is True
    assert res.status.generation == 1

    # Expired gets expired, pending/approved get revoked (no duplicate revocation for expired)
    assert approvals.get_approval(r_expired.approval_id, now=t_stop).status is ApprovalStatus.EXPIRED
    assert approvals.get_approval(r_pending.approval_id, now=t_stop).status is ApprovalStatus.REVOKED
    assert approvals.get_approval(r_approved.approval_id, now=t_stop).status is ApprovalStatus.REVOKED

    # Activation is idempotent (no duplicate activation event)
    res2 = stop_svc.activate(principal_id="local_user", session_id="sess-stop", now=t_stop + timedelta(seconds=1))
    assert res2.ok is True and res2.changed is False
    assert len(audit.list_events(event_type=AuditEventType.EMERGENCY_STOP_ACTIVATED)) == 1
    assert len(audit.list_events(event_type=AuditEventType.APPROVAL_EXPIRED)) == 1
    assert len(audit.list_events(event_type=AuditEventType.APPROVAL_REVOKED)) == 2

    # Persists across service restart
    stop_restarted = EmergencyStopService(db_path=db_path)
    assert stop_restarted.is_active() is True

    # New approval creation blocked while stopped
    with pytest.raises(EmergencyStopActiveError):
        approvals.create_approval_request("fs.write", {"path": "new.txt", "content": "4"}, _ctx(), now=t_stop + timedelta(seconds=2))

    # Approval consumption blocked while stopped
    consume_res = approvals.consume_approved_action(
        approval_id=r_approved.approval_id,
        expected_action_digest=r_approved.action_digest,
        principal_id="local_user",
        session_id="sess-stop",
        now=t_stop + timedelta(seconds=2),
    )
    assert consume_res.ok is False
    assert consume_res.reason_code == "emergency_stop_active"

    # Full audit chain remains valid
    assert audit.verify_chain().valid is True


def test_clear_requires_exact_phrase_and_does_not_restore_revoked(tmp_path: Path) -> None:
    db_path = tmp_path / "m642-clear.db"
    initialize_database(db_path)
    reg = _registry()
    approvals = ApprovalService(reg, db_path=db_path)
    stop_svc = EmergencyStopService(db_path=db_path)
    audit = AuditService(db_path=db_path)
    t0 = datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc)

    # Clearing while inactive is a safe no-op
    noop = stop_svc.clear(
        principal_id="local_user",
        session_id="sess-stop",
        confirmation=CLEAR_EMERGENCY_STOP_PHRASE,
        now=t0,
    )
    assert noop.ok is True and noop.changed is False

    r1 = approvals.create_approval_request("fs.write", {"path": "a.txt", "content": "1"}, _ctx(), now=t0)
    approvals.approve(r1.approval_id, now=t0 + timedelta(seconds=1))
    stop_svc.activate(principal_id="local_user", session_id="sess-stop", now=t0 + timedelta(seconds=2))

    # Wrong or missing phrase rejected
    for bad in ("", "clear", CLEAR_EMERGENCY_STOP_PHRASE.lower(), f" {CLEAR_EMERGENCY_STOP_PHRASE} "):
        with pytest.raises(EmergencyStopConfirmationError):
            stop_svc.clear(
                principal_id="local_user",
                session_id="sess-stop",
                confirmation=bad,
                now=t0 + timedelta(seconds=3),
            )
    assert stop_svc.is_active() is True

    # Exact phrase clears and persists across restart
    cleared = stop_svc.clear(
        principal_id="local_user",
        session_id="sess-stop",
        confirmation=CLEAR_EMERGENCY_STOP_PHRASE,
        now=t0 + timedelta(seconds=4),
    )
    assert cleared.ok is True and cleared.changed is True
    assert EmergencyStopService(db_path=db_path).is_active() is False

    # Previously revoked approval remains unusable after clearing
    assert approvals.get_approval(r1.approval_id, now=t0 + timedelta(seconds=5)).status is ApprovalStatus.REVOKED
    res = approvals.consume_approved_action(
        approval_id=r1.approval_id,
        expected_action_digest=r1.action_digest,
        principal_id="local_user",
        session_id="sess-stop",
        now=t0 + timedelta(seconds=5),
    )
    assert res.ok is False and res.reason_code == "invalid_status_revoked"
    assert audit.verify_chain().valid is True


def test_atomic_rollback_and_concurrent_activation(tmp_path: Path) -> None:
    db_path = tmp_path / "m642-atomic.db"
    initialize_database(db_path)
    approvals = ApprovalService(_registry(), db_path=db_path)
    stop_svc = EmergencyStopService(db_path=db_path)
    audit = AuditService(db_path=db_path)
    t0 = datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc)

    r1 = approvals.create_approval_request("fs.write", {"path": "a.txt", "content": "1"}, _ctx(), now=t0)

    # Audit failure rolls back activation and approval revocation
    with patch("app.tools.emergency_stop.append_audit_event_in_tx", side_effect=RuntimeError("audit fail")):
        with pytest.raises(RuntimeError, match="audit fail"):
            stop_svc.activate(principal_id="local_user", session_id="sess-stop", now=t0 + timedelta(seconds=1))
    assert stop_svc.is_active() is False
    assert approvals.get_approval(r1.approval_id, now=t0 + timedelta(seconds=2)).status is ApprovalStatus.PENDING

    # Concurrent activation produces exactly ONE activation audit event
    def _act(_: int):
        return stop_svc.activate(principal_id="local_user", session_id="sess-stop", now=t0 + timedelta(seconds=3))

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(_act, (1, 2)))
    assert sum(1 for r in results if r.changed) == 1
    assert len(audit.list_events(event_type=AuditEventType.EMERGENCY_STOP_ACTIVATED)) == 1

    # Audit failure rolls back clearing
    with patch("app.tools.emergency_stop.append_audit_event_in_tx", side_effect=RuntimeError("audit fail")):
        with pytest.raises(RuntimeError, match="audit fail"):
            stop_svc.clear(
                principal_id="local_user",
                session_id="sess-stop",
                confirmation=CLEAR_EMERGENCY_STOP_PHRASE,
                now=t0 + timedelta(seconds=4),
            )
    assert stop_svc.is_active() is True
    assert audit.verify_chain().valid is True


def test_fail_closed_when_safety_state_row_missing(tmp_path: Path) -> None:
    db_path = tmp_path / "m642-missing.db"
    initialize_database(db_path)
    raw = sqlite3.connect(db_path)
    try:
        raw.execute("DELETE FROM ghost_safety_state WHERE id = 1")
        raw.commit()
    finally:
        raw.close()

    with pytest.raises(EmergencyStopStateError):
        EmergencyStopService(db_path=db_path).is_active()


def test_emergency_stop_api_auth_and_boundaries(tmp_path: Path) -> None:
    db_path = tmp_path / "m642-api.db"
    initialize_database(db_path)
    stop_svc = EmergencyStopService(db_path=db_path)
    audit = AuditService(db_path=db_path)

    with (
        patch("app.api.routes.get_emergency_stop_service", return_value=stop_svc),
        patch("app.api.routes.get_audit_service", return_value=audit),
        patch("app.api.routes._build_trusted_request_context", return_value=_ctx()),
    ):
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            assert client.get("/api/safety/emergency-stop").status_code == 401
            assert client.post("/api/safety/emergency-stop/activate").status_code == 401
            assert client.post("/api/safety/emergency-stop/clear", json={"confirmation": CLEAR_EMERGENCY_STOP_PHRASE}).status_code == 401

            # Initial status inactive
            s0 = client.get("/api/safety/emergency-stop", headers=_bearer())
            assert s0.status_code == 200 and s0.json()["active"] is False

            # Activate
            act = client.post("/api/safety/emergency-stop/activate", headers=_bearer())
            assert act.status_code == 200 and act.json()["status"]["active"] is True

            # Wrong confirmation rejected
            bad_clear = client.post(
                "/api/safety/emergency-stop/clear",
                headers=_bearer(),
                json={"confirmation": "nope"},
            )
            assert bad_clear.status_code == 400

            # Extra fields rejected (no client-supplied principal/session/generation)
            extra = client.post(
                "/api/safety/emergency-stop/clear",
                headers=_bearer(),
                json={"confirmation": CLEAR_EMERGENCY_STOP_PHRASE, "principal_id": "attacker"},
            )
            assert extra.status_code == 422

            # No arbitrary PATCH endpoint
            assert client.patch("/api/safety/emergency-stop", headers=_bearer(), json={"active": False}).status_code == 405

            # Valid clear succeeds
            ok_clear = client.post(
                "/api/safety/emergency-stop/clear",
                headers=_bearer(),
                json={"confirmation": CLEAR_EMERGENCY_STOP_PHRASE},
            )
            assert ok_clear.status_code == 200 and ok_clear.json()["status"]["active"] is False
            assert audit.verify_chain().valid is True
