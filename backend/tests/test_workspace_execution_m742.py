"""Native Windows handle-bound operation and migration v9 tests (GHOST M7.4.2)."""

from __future__ import annotations

import asyncio
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from app.core.config import Settings
from app.core.database import (
    MIGRATIONS,
    connect,
    get_schema_version,
    initialize_database,
    run_migrations,
)
from app.tools import (
    ApprovalService,
    AuditEventType,
    AuditService,
    PermissionScope,
    PolicyContext,
    PolicyRules,
    ProposalService,
    WorkspaceExecutionService,
    WorkspaceService,
    append_audit_event_in_tx,
    build_default_registry,
)
from app.tools import execution as exec_mod


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _ctx() -> PolicyContext:
    return PolicyContext(
        principal_id="local_user",
        session_id="sess-m742",
        granted_scopes=frozenset(
            {
                PermissionScope.PROJECT_MODIFY,
                PermissionScope.FILESYSTEM_WRITE,
            }
        ),
        rules=PolicyRules.default_ghost_policy(),
    )


def _setup(
    tmp_path: Path,
    *,
    rel_path: str = "app.py",
    initial_content: str | None = "print('old')\n",
    proposed_content: str = "print('new')\n",
    operation: str = "modify",
):
    db_path = tmp_path / "m742.db"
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
    selected = rel_path if operation == "modify" else "seed.txt"
    if operation == "create":
        (root / selected).write_text("seed\n", encoding="utf-8", newline="\n")

    plan_json = json.dumps(
        {
            "title": "M7.4.2 Change",
            "summary": "Handle-bound test.",
            "files_examined": [selected],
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
                objective="Test M7.4.2",
                selected_files=[selected],
                settings=settings,
                provider="local",
            )
        )
    prop = prop_svc.accept_proposal(prop.proposal_id)
    ctx = _ctx()
    approval = prop_svc.request_change_approval(
        proposal_id=prop.proposal_id,
        change_index=0,
        approval_service=appr_svc,
        context=ctx,
    )
    approval = appr_svc.approve(approval.approval_id)
    return {
        "db_path": db_path,
        "root": root,
        "target": target,
        "ws": ws,
        "prop": prop,
        "approval": approval,
        "ctx": ctx,
        "exec_svc": exec_svc,
        "audit_svc": AuditService(db_path=db_path),
    }


def test_migration_v8_to_v9_preserves_rows_and_adds_nullable_identity_columns(tmp_path: Path) -> None:
    db_path = tmp_path / "m742-mig.db"
    run_migrations(db_path, migrations=MIGRATIONS[:8])
    with connect(db_path) as db:
        assert get_schema_version(db) == 8
        db.execute(
            """INSERT INTO workspaces (
                workspace_id, display_name, canonical_path, normalized_key, enabled, created_at
            ) VALUES ('w1', 'Proj', 'C:\\Proj', 'c:\\proj', 1, '2026-12-23T10:00:00Z')"""
        )
        db.execute(
            """INSERT INTO workspace_proposals (
                proposal_id, workspace_id, provider, model_name, objective, title,
                status, plan_json, base_hashes_json, created_at, updated_at
            ) VALUES ('p1', 'w1', 'local', 'qwen2.5:3b', 'obj', 't', 'accepted', '{}', '{}', '2026-12-23T10:00:00Z', '2026-12-23T10:00:00Z')"""
        )
        db.execute(
            """INSERT INTO tool_approvals (
                approval_id, tool_name, tool_version, tool_description, risk_level,
                required_scopes_json, principal_id, session_id, canonical_arguments_json,
                action_digest, status, created_at, expires_at
            ) VALUES ('a1', 'workspace.apply_proposal_change', '1.0', 'd', 'reversible_write',
                '[]', 'local_user', 's1', '{}', 'deadbeef', 'consumed', '2026-12-23T10:00:00Z', '2026-12-23T10:05:00Z')"""
        )
        db.execute(
            """INSERT INTO workspace_change_executions (
                execution_id, approval_id, tool_name, tool_version, action_digest,
                workspace_id, proposal_id, change_index, relative_path, operation,
                base_sha256, proposed_sha256, staging_name, state, created_at, updated_at
            ) VALUES ('exec_legacy_v8_00001', 'a1', 'workspace.apply_proposal_change', '1.0', 'deadbeef',
                'w1', 'p1', 0, 'app.py', 'modify', ?, ?, '.ghost-stage-exec_legacy_v8_00001.tmp',
                'staged', '2026-12-23T10:00:00Z', '2026-12-23T10:00:00Z')""",
            (_sha256(b"old"), _sha256(b"new")),
        )
        append_audit_event_in_tx(
            db,
            event_type=AuditEventType.APPROVAL_CONSUMED,
            occurred_at="2026-12-23T10:00:00Z",
            principal_id="local_user",
            session_id="s1",
            approval_id="a1",
        )

    initialize_database(db_path)
    with connect(db_path) as db:
        assert get_schema_version(db) == MIGRATIONS[-1].version
        cols = {
            str(r[1]) for r in db.execute("PRAGMA table_info(workspace_change_executions)").fetchall()
        }
        assert "staging_vol_serial" in cols
        assert "staging_file_index_high" in cols
        assert "staging_file_index_low" in cols
        row = db.execute(
            "SELECT state, staging_vol_serial, staging_file_index_high, staging_file_index_low FROM workspace_change_executions WHERE execution_id='exec_legacy_v8_00001'"
        ).fetchone()
        assert row["state"] == "staged"
        assert row["staging_vol_serial"] is None
        assert row["staging_file_index_high"] is None
        assert row["staging_file_index_low"] is None
    assert AuditService(db_path=db_path).verify_chain().valid is True


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS exclusive handle semantics")
def test_exclusive_handle_blocks_delete_rename_write_and_read(tmp_path: Path) -> None:
    target = tmp_path / "app.py"
    target.write_bytes(b"original\n")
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
    INVALID = ctypes.c_void_p(-1).value

    with exec_mod._Win32ExclusiveFileHandle(target, 1024) as handle:
        # Concurrent DELETE, WRITE, and READ opens must all fail with ERROR_SHARING_VIOLATION (32).
        for access in (0x00010000, 0x40000000, 0x80000000):
            h = k32.CreateFileW(str(target), access, 7, None, 3, 0, None)
            assert h in (None, 0, INVALID)
            assert ctypes.get_last_error() == 32
        # Attempting to rename the pathname from outside the handle must fail.
        with pytest.raises(PermissionError):
            os.rename(target, tmp_path / "renamed.py")
        # Handle-bound identity & hash remain intact.
        assert handle.reverify_sha256() == _sha256(b"original\n")


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS staging identity semantics")
def test_recovery_preserves_legacy_v8_row_without_identity_even_if_hash_matches(tmp_path: Path) -> None:
    env = _setup(tmp_path, operation="modify", initial_content="print('old')\n", proposed_content="print('new')\n")
    eid = "exec_v8_ambig_000001"
    sname = f".ghost-stage-{eid}.tmp"
    stage_file = env["root"] / sname
    stage_file.write_bytes(b"print('new')\n")  # identical content hash!
    with connect(env["db_path"]) as db:
        db.execute(
            """INSERT INTO workspace_change_executions (
                execution_id, approval_id, tool_name, tool_version, action_digest,
                workspace_id, proposal_id, change_index, relative_path, operation,
                base_sha256, proposed_sha256, staging_name,
                staging_vol_serial, staging_file_index_high, staging_file_index_low,
                state, created_at, updated_at
            ) VALUES (?, ?, 'workspace.apply_proposal_change', '1.0', ?, ?, ?, 0, 'app.py', 'modify', ?, ?, ?, NULL, NULL, NULL, 'staged', '2026-12-23T12:00:00Z', '2026-12-23T12:00:00Z')""",
            (
                eid,
                env["approval"].approval_id,
                env["approval"].action_digest,
                env["ws"].workspace_id,
                env["prop"].proposal_id,
                _sha256(b"print('old')\n"),
                _sha256(b"print('new')\n"),
                sname,
            ),
        )
    res = env["exec_svc"].recover_incomplete_executions()
    assert len(res) == 1
    assert res[0].state == "recovery_required"
    assert res[0].reason_code == "staging_unverified_preserved"
    # Ambiguous file MUST NOT be deleted!
    assert stage_file.exists()
    assert stage_file.read_bytes() == b"print('new')\n"


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS staging identity semantics")
def test_handle_bound_cleanup_refuses_substituted_file_with_same_content(tmp_path: Path) -> None:
    eid = "exec_cleanup_sub_0001"
    sname = f".ghost-stage-{eid}.tmp"
    stage_file = tmp_path / sname
    stage_file.write_bytes(b"same-bytes\n")
    with exec_mod._Win32ExclusiveFileHandle(stage_file, 1024) as orig:
        orig_identity = orig.identity
    assert orig_identity is not None

    # Replace the pathname with a brand-new regular file having IDENTICAL bytes!
    os.unlink(stage_file)
    stage_file.write_bytes(b"same-bytes\n")
    with exec_mod._Win32ExclusiveFileHandle(stage_file, 1024) as sub:
        sub_identity = sub.identity

    if sub_identity == orig_identity:
        pytest.skip("NTFS reused the exact same file index immediately")

    cleaned = exec_mod._safe_remove_verified_staging(
        tmp_path, sname, eid, _sha256(b"same-bytes\n"), orig_identity
    )
    assert cleaned is False
    assert stage_file.exists()
    assert stage_file.read_bytes() == b"same-bytes\n"


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS handle-bound operations")
def test_modify_and_create_leave_no_stage_or_backup_artifacts(tmp_path: Path) -> None:
    env_m = _setup(tmp_path / "m", operation="modify", initial_content="old\n", proposed_content="new\n")
    rec_m = env_m["exec_svc"].apply_approved_change(
        proposal_id=env_m["prop"].proposal_id,
        change_index=0,
        approval_id=env_m["approval"].approval_id,
        principal_id=env_m["ctx"].principal_id,
        session_id=env_m["ctx"].session_id,
    )
    assert rec_m.state == "applied"
    assert env_m["target"].read_bytes() == b"new\n"
    assert not any(p.name.startswith((".ghost-stage-", ".ghost-backup-")) for p in env_m["root"].iterdir())
    assert env_m["audit_svc"].verify_chain().valid is True

    env_c = _setup(tmp_path / "c", rel_path="new.txt", initial_content=None, proposed_content="hi\n", operation="create")
    rec_c = env_c["exec_svc"].apply_approved_change(
        proposal_id=env_c["prop"].proposal_id,
        change_index=0,
        approval_id=env_c["approval"].approval_id,
        principal_id=env_c["ctx"].principal_id,
        session_id=env_c["ctx"].session_id,
    )
    assert rec_c.state == "applied"
    assert env_c["target"].read_bytes() == b"hi\n"
    assert not any(p.name.startswith((".ghost-stage-", ".ghost-backup-")) for p in env_c["root"].iterdir())
    assert env_c["audit_svc"].verify_chain().valid is True
