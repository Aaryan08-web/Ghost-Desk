"""Comprehensive security, atomicity, and recovery tests for GHOST M7.4."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
import pytest

from app.core.config import Settings
from app.core.database import (
    MIGRATIONS,
    connect,
    get_schema_version,
    initialize_database,
    run_migrations,
)
from app.main import app
from app.tools import (
    ApprovalService,
    AuditEventType,
    AuditService,
    EmergencyStopActiveError,
    EmergencyStopService,
    ExecutionConflictError,
    ExecutionVerificationError,
    PermissionScope,
    PolicyContext,
    PolicyRules,
    ProposalService,
    ProposalStaleError,
    ProposalStateError,
    WorkspaceExecutionService,
    WorkspaceService,
    append_audit_event_in_tx,
    build_default_registry,
)


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _ctx(
    *,
    principal_id: str = "local_user",
    session_id: str = "sess-m74",
) -> PolicyContext:
    return PolicyContext(
        principal_id=principal_id,
        session_id=session_id,
        granted_scopes=frozenset(
            {
                PermissionScope.PROJECT_MODIFY,
                PermissionScope.FILESYSTEM_WRITE,
            }
        ),
        rules=PolicyRules.default_ghost_policy(),
    )


def _setup_env(
    tmp_path: Path,
    *,
    rel_path: str = "app.py",
    initial_content: str | None = "print('old')\n",
    proposed_content: str = "print('new')\n",
    operation: str = "modify",
    accept: bool = True,
    approve: bool = True,
    session_id: str = "sess-m74",
):
    db_path = tmp_path / "m74.db"
    initialize_database(db_path)
    root = tmp_path / "proj"
    root.mkdir(exist_ok=True)
    target = root / rel_path
    if initial_content is not None:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(initial_content.encode("utf-8"))

    registry = build_default_registry()
    ws_svc = WorkspaceService(db_path=db_path)
    ws = ws_svc.add_workspace(str(root))
    prop_svc = ProposalService(db_path=db_path, workspace_service=ws_svc)
    appr_svc = ApprovalService(registry, db_path=db_path)
    exec_svc = WorkspaceExecutionService(
        registry=registry,
        approval_service=appr_svc,
        workspace_service=ws_svc,
        proposal_service=prop_svc,
        db_path=db_path,
    )
    audit_svc = AuditService(db_path=db_path)
    stop_svc = EmergencyStopService(db_path=db_path)

    selected_file = "seed.txt"
    if operation == "modify":
        selected_file = rel_path
    else:
        (root / selected_file).write_text("seed\n", encoding="utf-8", newline="\n")

    plan_json = json.dumps(
        {
            "title": "M7.4 Change",
            "summary": "Apply one approved change.",
            "files_examined": [selected_file],
            "changes": [
                {
                    "path": rel_path,
                    "operation": operation,
                    "explanation": "Update target.",
                    "proposed_content": proposed_content,
                }
            ],
            "risks": [],
            "assumptions": [],
            "dependencies": [],
            "unresolved_questions": [],
        }
    )

    settings = Settings(ghost_default_provider="local", ollama_model="qwen2.5:3b")
    with patch("app.tools.proposals.ModelRouter.generate", new=AsyncMock(return_value=(plan_json, "local"))):
        prop = asyncio.run(
            prop_svc.generate_proposal(
                workspace_id=ws.workspace_id,
                objective="Test M7.4",
                selected_files=[selected_file],
                settings=settings,
                provider="local",
            )
        )

    if accept:
        prop = prop_svc.accept_proposal(prop.proposal_id)

    ctx = _ctx(session_id=session_id)
    approval = None
    if accept:
        approval = prop_svc.request_change_approval(
            proposal_id=prop.proposal_id,
            change_index=0,
            approval_service=appr_svc,
            context=ctx,
        )
        if approve:
            approval = appr_svc.approve(approval.approval_id)

    return {
        "db_path": db_path,
        "root": root,
        "target": target,
        "ws": ws,
        "prop": prop,
        "approval": approval,
        "ctx": ctx,
        "ws_svc": ws_svc,
        "prop_svc": prop_svc,
        "appr_svc": appr_svc,
        "exec_svc": exec_svc,
        "audit_svc": audit_svc,
        "stop_svc": stop_svc,
    }


def test_migration_v7_to_v8_preserves_data_audit_chain_and_triggers(tmp_path: Path) -> None:
    db_path = tmp_path / "m74-mig.db"
    run_migrations(db_path, migrations=MIGRATIONS[:7])
    with connect(db_path) as db:
        assert get_schema_version(db) == 7
        db.execute(
            """INSERT INTO workspaces (
                workspace_id, display_name, canonical_path, normalized_key, enabled, created_at
            ) VALUES ('w1', 'Proj', 'C:\\Proj', 'c:\\proj', 1, '2026-12-23T10:00:00Z')"""
        )

    # Insert a valid audit event before upgrading to v8.
    with connect(db_path) as db:
        append_audit_event_in_tx(
            db,
            event_type=AuditEventType.APPROVAL_REQUESTED,
            occurred_at="2026-12-23T10:00:00Z",
            principal_id="local_user",
            session_id="s1",
            approval_id="a1",
        )
    assert AuditService(db_path=db_path).verify_chain().valid is True

    initialize_database(db_path)
    with connect(db_path) as db:
        assert get_schema_version(db) == MIGRATIONS[-1].version
        tables = {
            r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert "workspace_change_executions" in tables
        assert "tool_audit_events" in tables
        assert db.execute("SELECT display_name FROM workspaces WHERE workspace_id='w1'").fetchone()[0] == "Proj"
        triggers = {
            r[0]
            for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='tool_audit_events'"
            ).fetchall()
        }
        assert "trg_tool_audit_events_no_update" in triggers
        assert "trg_tool_audit_events_no_delete" in triggers

    assert AuditService(db_path=db_path).verify_chain().valid is True


def test_apply_modify_exact_bytes_and_distinct_audit_events(tmp_path: Path) -> None:
    env = _setup_env(tmp_path, operation="modify", initial_content="print('old')\n", proposed_content="print('new')\n")
    rec = env["exec_svc"].apply_approved_change(
        proposal_id=env["prop"].proposal_id,
        change_index=0,
        approval_id=env["approval"].approval_id,
        principal_id=env["ctx"].principal_id,
        session_id=env["ctx"].session_id,
    )
    assert rec.state == "applied"
    assert rec.operation == "modify"
    assert env["target"].read_bytes() == b"print('new')\n"
    assert _sha256_file(env["target"]) == rec.proposed_sha256

    # Approval must be consumed; no leftover staging files.
    refreshed = env["appr_svc"].get_approval(env["approval"].approval_id)
    assert refreshed.status.value == "consumed"
    assert not any(p.name.startswith(".ghost-stage-") for p in env["root"].iterdir())

    # Audit chain valid and contains distinct approval_consumed + workspace_change_applied, no raw file content.
    audit_svc: AuditService = env["audit_svc"]
    assert audit_svc.verify_chain().valid is True
    events = audit_svc.list_events(limit=50)
    event_types = [e.event_type for e in events]
    assert AuditEventType.APPROVAL_CONSUMED in event_types
    assert AuditEventType.WORKSPACE_CHANGE_APPLIED in event_types
    serialized = json.dumps([e.to_public_dict() for e in events])
    assert "print('new')" not in serialized
    assert "print('old')" not in serialized


def test_apply_create_atomic_no_overwrite(tmp_path: Path) -> None:
    env = _setup_env(
        tmp_path,
        rel_path="created.txt",
        initial_content=None,
        proposed_content="hello world\n",
        operation="create",
    )
    rec = env["exec_svc"].apply_approved_change(
        proposal_id=env["prop"].proposal_id,
        change_index=0,
        approval_id=env["approval"].approval_id,
        principal_id=env["ctx"].principal_id,
        session_id=env["ctx"].session_id,
    )
    assert rec.state == "applied"
    assert env["target"].read_bytes() == b"hello world\n"
    assert _sha256_file(env["target"]) == rec.proposed_sha256


def test_apply_create_fails_when_target_already_exists(tmp_path: Path) -> None:
    env = _setup_env(
        tmp_path,
        rel_path="created.txt",
        initial_content=None,
        proposed_content="hello world\n",
        operation="create",
    )
    env["target"].write_bytes(b"user file\n")
    with pytest.raises((ProposalStaleError, ExecutionConflictError)):
        env["exec_svc"].apply_approved_change(
            proposal_id=env["prop"].proposal_id,
            change_index=0,
            approval_id=env["approval"].approval_id,
            principal_id=env["ctx"].principal_id,
            session_id=env["ctx"].session_id,
        )
    assert env["target"].read_bytes() == b"user file\n"


def test_reject_pending_wrong_context_wrong_change_and_replay(tmp_path: Path) -> None:
    env = _setup_env(tmp_path, approve=False)
    with pytest.raises(ExecutionVerificationError) as exc:
        env["exec_svc"].apply_approved_change(
            proposal_id=env["prop"].proposal_id,
            change_index=0,
            approval_id=env["approval"].approval_id,
            principal_id=env["ctx"].principal_id,
            session_id=env["ctx"].session_id,
        )
    assert "pending" in exc.value.reason_code

    env["appr_svc"].approve(env["approval"].approval_id)

    # Wrong principal/session
    with pytest.raises(ExecutionVerificationError) as exc2:
        env["exec_svc"].apply_approved_change(
            proposal_id=env["prop"].proposal_id,
            change_index=0,
            approval_id=env["approval"].approval_id,
            principal_id="other_user",
            session_id=env["ctx"].session_id,
        )
    assert exc2.value.reason_code == "context_mismatch"

    # Wrong change_index
    with pytest.raises(ExecutionVerificationError) as exc3:
        env["exec_svc"].apply_approved_change(
            proposal_id=env["prop"].proposal_id,
            change_index=1,
            approval_id=env["approval"].approval_id,
            principal_id=env["ctx"].principal_id,
            session_id=env["ctx"].session_id,
        )
    assert exc3.value.reason_code == "route_binding_mismatch"

    # Valid apply succeeds once; replay fails.
    rec = env["exec_svc"].apply_approved_change(
        proposal_id=env["prop"].proposal_id,
        change_index=0,
        approval_id=env["approval"].approval_id,
        principal_id=env["ctx"].principal_id,
        session_id=env["ctx"].session_id,
    )
    assert rec.state == "applied"
    with pytest.raises(ExecutionVerificationError):
        env["exec_svc"].apply_approved_change(
            proposal_id=env["prop"].proposal_id,
            change_index=0,
            approval_id=env["approval"].approval_id,
            principal_id=env["ctx"].principal_id,
            session_id=env["ctx"].session_id,
        )


def test_reject_stale_source_file_on_apply(tmp_path: Path) -> None:
    env = _setup_env(tmp_path, operation="modify", initial_content="v1\n", proposed_content="v2\n")
    env["target"].write_bytes(b"externally modified\n")
    with pytest.raises(ProposalStaleError):
        env["exec_svc"].apply_approved_change(
            proposal_id=env["prop"].proposal_id,
            change_index=0,
            approval_id=env["approval"].approval_id,
            principal_id=env["ctx"].principal_id,
            session_id=env["ctx"].session_id,
        )
    assert env["target"].read_bytes() == b"externally modified\n"


def test_concurrent_duplicate_apply_writes_strictly_once(tmp_path: Path) -> None:
    env = _setup_env(tmp_path, operation="modify", initial_content="old\n", proposed_content="new\n")

    def _attempt(_: int):
        return env["exec_svc"].apply_approved_change(
            proposal_id=env["prop"].proposal_id,
            change_index=0,
            approval_id=env["approval"].approval_id,
            principal_id=env["ctx"].principal_id,
            session_id=env["ctx"].session_id,
        )

    successes = []
    failures = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(_attempt, i) for i in range(2)]
        for f in futures:
            try:
                successes.append(f.result())
            except (ExecutionConflictError, ExecutionVerificationError, ProposalStaleError) as exc:
                failures.append(exc)

    assert len(successes) == 1
    assert len(failures) == 1
    assert env["target"].read_bytes() == b"new\n"


def test_emergency_stop_blocks_before_reservation_and_after_staging(tmp_path: Path) -> None:
    env = _setup_env(tmp_path, operation="modify", initial_content="old\n", proposed_content="new\n")
    env["stop_svc"].activate(principal_id="local_user", session_id="sess-m74")

    with pytest.raises((EmergencyStopActiveError, ExecutionVerificationError)):
        env["exec_svc"].apply_approved_change(
            proposal_id=env["prop"].proposal_id,
            change_index=0,
            approval_id=env["approval"].approval_id,
            principal_id=env["ctx"].principal_id,
            session_id=env["ctx"].session_id,
        )
    assert env["target"].read_bytes() == b"old\n"

    # Second scenario: emergency stop activated right after staging file is written.
    env2 = _setup_env(tmp_path / "s2", operation="modify", initial_content="old\n", proposed_content="new\n")
    from app.tools import execution as exec_mod

    orig_stage = exec_mod._write_staging_file

    def _stage_then_stop(*args, **kwargs):
        result = orig_stage(*args, **kwargs)
        env2["stop_svc"].activate(principal_id="local_user", session_id="sess-m74")
        return result

    with patch.object(exec_mod, "_write_staging_file", side_effect=_stage_then_stop):
        with pytest.raises(EmergencyStopActiveError):
            env2["exec_svc"].apply_approved_change(
                proposal_id=env2["prop"].proposal_id,
                change_index=0,
                approval_id=env2["approval"].approval_id,
                principal_id=env2["ctx"].principal_id,
                session_id=env2["ctx"].session_id,
            )
    assert env2["target"].read_bytes() == b"old\n"
    assert not any(p.name.startswith(".ghost-stage-") for p in env2["root"].iterdir())
    assert env2["audit_svc"].verify_chain().valid is True


def test_crash_recovery_reconciles_applied_interrupted_and_conflict(tmp_path: Path) -> None:
    # 1. Already applied on disk -> recovered as applied.
    env1 = _setup_env(tmp_path / "r1", operation="modify", initial_content="old\n", proposed_content="new\n")
    proposed_hash = _sha256_bytes(b"new\n")
    base_hash = _sha256_bytes(b"old\n")
    env1["target"].write_bytes(b"new\n")
    now_str = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    eid1 = "exec_recovery_0000001"
    sname1 = f".ghost-stage-{eid1}.tmp"
    from app.tools.execution import _Win32ExclusiveFileHandle

    with _Win32ExclusiveFileHandle(env1["target"], 1024) as th1:
        t1_id = th1.identity
    assert t1_id is not None
    with connect(env1["db_path"]) as db:
        db.execute(
            """INSERT INTO workspace_change_executions (
                execution_id, approval_id, tool_name, tool_version, action_digest,
                workspace_id, proposal_id, change_index, relative_path, operation,
                base_sha256, proposed_sha256, staging_name,
                staging_vol_serial, staging_file_index_high, staging_file_index_low,
                state, created_at, updated_at
            ) VALUES (?, ?, 'workspace.apply_proposal_change', '1.0', ?, ?, ?, 0, 'app.py', 'modify', ?, ?, ?, ?, ?, ?, 'staged', ?, ?)""",
            (
                eid1,
                env1["approval"].approval_id,
                env1["approval"].action_digest,
                env1["ws"].workspace_id,
                env1["prop"].proposal_id,
                base_hash,
                proposed_hash,
                sname1,
                t1_id[0],
                t1_id[1],
                t1_id[2],
                now_str,
                now_str,
            ),
        )
    res1 = env1["exec_svc"].recover_incomplete_executions()
    assert len(res1) == 1 and res1[0].state == "applied"
    assert res1[0].reason_code == "recovered_applied"
    # Idempotent second pass.
    assert env1["exec_svc"].recover_incomplete_executions() == ()

    # 2. Interrupted modify with base hash intact -> interrupted (does NOT auto-apply).
    env2 = _setup_env(tmp_path / "r2", operation="modify", initial_content="old\n", proposed_content="new\n")
    eid2 = "exec_recovery_0000002"
    sname2 = f".ghost-stage-{eid2}.tmp"
    stage_file = env2["root"] / sname2
    stage_file.write_bytes(b"new\n")
    from app.tools.execution import _Win32ExclusiveFileHandle

    with _Win32ExclusiveFileHandle(stage_file, 1024) as sh:
        s_id = sh.identity
    assert s_id is not None
    with connect(env2["db_path"]) as db:
        db.execute(
            """INSERT INTO workspace_change_executions (
                execution_id, approval_id, tool_name, tool_version, action_digest,
                workspace_id, proposal_id, change_index, relative_path, operation,
                base_sha256, proposed_sha256, staging_name,
                staging_vol_serial, staging_file_index_high, staging_file_index_low,
                state, created_at, updated_at
            ) VALUES (?, ?, 'workspace.apply_proposal_change', '1.0', ?, ?, ?, 0, 'app.py', 'modify', ?, ?, ?, ?, ?, ?, 'staged', ?, ?)""",
            (
                eid2,
                env2["approval"].approval_id,
                env2["approval"].action_digest,
                env2["ws"].workspace_id,
                env2["prop"].proposal_id,
                base_hash,
                proposed_hash,
                sname2,
                s_id[0],
                s_id[1],
                s_id[2],
                now_str,
                now_str,
            ),
        )
    res2 = env2["exec_svc"].recover_incomplete_executions()
    assert len(res2) == 1 and res2[0].state == "interrupted"
    assert env2["target"].read_bytes() == b"old\n"
    assert not stage_file.exists()

    # 3. Interrupted create absent -> interrupted.
    env3 = _setup_env(tmp_path / "r3", rel_path="new.txt", initial_content=None, proposed_content="hi\n", operation="create")
    eid3 = "exec_recovery_0000003"
    sname3 = f".ghost-stage-{eid3}.tmp"
    with connect(env3["db_path"]) as db:
        db.execute(
            """INSERT INTO workspace_change_executions (
                execution_id, approval_id, tool_name, tool_version, action_digest,
                workspace_id, proposal_id, change_index, relative_path, operation,
                base_sha256, proposed_sha256, staging_name, state, created_at, updated_at
            ) VALUES (?, ?, 'workspace.apply_proposal_change', '1.0', ?, ?, ?, 0, 'new.txt', 'create', NULL, ?, ?, 'reserved', ?, ?)""",
            (
                eid3,
                env3["approval"].approval_id,
                env3["approval"].action_digest,
                env3["ws"].workspace_id,
                env3["prop"].proposal_id,
                _sha256_bytes(b"hi\n"),
                sname3,
                now_str,
                now_str,
            ),
        )
    res3 = env3["exec_svc"].recover_incomplete_executions()
    assert len(res3) == 1 and res3[0].state == "interrupted"
    assert not env3["target"].exists()

    # 4. Unexpected target content -> conflict without overwriting.
    env4 = _setup_env(tmp_path / "r4", operation="modify", initial_content="old\n", proposed_content="new\n")
    env4["target"].write_bytes(b"user edited meanwhile\n")
    eid4 = "exec_recovery_0000004"
    sname4 = f".ghost-stage-{eid4}.tmp"
    with connect(env4["db_path"]) as db:
        db.execute(
            """INSERT INTO workspace_change_executions (
                execution_id, approval_id, tool_name, tool_version, action_digest,
                workspace_id, proposal_id, change_index, relative_path, operation,
                base_sha256, proposed_sha256, staging_name, state, created_at, updated_at
            ) VALUES (?, ?, 'workspace.apply_proposal_change', '1.0', ?, ?, ?, 0, 'app.py', 'modify', ?, ?, ?, 'staged', ?, ?)""",
            (
                eid4,
                env4["approval"].approval_id,
                env4["approval"].action_digest,
                env4["ws"].workspace_id,
                env4["prop"].proposal_id,
                base_hash,
                proposed_hash,
                sname4,
                now_str,
                now_str,
            ),
        )
    res4 = env4["exec_svc"].recover_incomplete_executions()
    assert len(res4) == 1 and res4[0].state == "conflict"
    assert env4["target"].read_bytes() == b"user edited meanwhile\n"


def test_apply_api_auth_and_extra_forbid() -> None:
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        r_unauth = client.post("/api/workspaces/proposals/p1/changes/0/apply", json={"approval_id": "a1"})
        assert r_unauth.status_code == 401

        r_extra = client.post(
            "/api/workspaces/proposals/p1/changes/0/apply",
            json={"approval_id": "a1", "proposed_content": "evil"},
            headers=_bearer(),
        )
        assert r_extra.status_code == 422

        r_list_unauth = client.get("/api/workspaces/executions")
        assert r_list_unauth.status_code == 401

        r_list = client.get("/api/workspaces/executions", headers=_bearer())
        assert r_list.status_code == 200
        assert isinstance(r_list.json(), list)
