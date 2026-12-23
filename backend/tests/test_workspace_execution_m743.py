"""Native Windows crash-consistent modify recovery and metadata tests (GHOST M7.4.3)."""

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
    ExecutionError,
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
        session_id="sess-m743",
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
    initial_content: str = "print('old')\n",
    proposed_content: str = "print('new')\n",
):
    db_path = tmp_path / "m743.db"
    initialize_database(db_path)
    root = tmp_path / "proj"
    root.mkdir(exist_ok=True)
    target = root / rel_path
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
    plan_json = json.dumps(
        {
            "title": "M7.4.3 Test",
            "summary": "Recovery & metadata check.",
            "files_examined": [rel_path],
            "changes": [
                {
                    "path": rel_path,
                    "operation": "modify",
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
                objective="Test M7.4.3",
                selected_files=[rel_path],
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
        "appr_svc": appr_svc,
        "exec_svc": exec_svc,
        "audit_svc": AuditService(db_path=db_path),
    }


def test_single_v9_definition_and_migration_v9_to_v10(tmp_path: Path) -> None:
    db_src = Path(__file__).resolve().parent.parent / "app" / "core" / "database.py"
    assert db_src.read_text(encoding="utf-8").count("def _apply_staging_identity_v9(") == 1

    db_path = tmp_path / "m743-mig.db"
    run_migrations(db_path, migrations=MIGRATIONS[:9])
    with connect(db_path) as db:
        assert get_schema_version(db) == 9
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
                base_sha256, proposed_sha256, staging_name,
                staging_vol_serial, staging_file_index_high, staging_file_index_low,
                state, created_at, updated_at
            ) VALUES ('exec_legacy_v9_00001', 'a1', 'workspace.apply_proposal_change', '1.0', 'deadbeef',
                'w1', 'p1', 0, 'app.py', 'modify', ?, ?, '.ghost-stage-exec_legacy_v9_00001.tmp',
                1, 2, 3, 'staged', '2026-12-23T10:00:00Z', '2026-12-23T10:00:00Z')""",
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
        assert {"backup_name", "target_vol_serial", "target_file_index_high", "target_file_index_low"}.issubset(cols)
        row = db.execute(
            "SELECT state, backup_name, target_vol_serial FROM workspace_change_executions WHERE execution_id='exec_legacy_v9_00001'"
        ).fetchone()
        assert row["state"] == "staged"
        assert row["backup_name"] is None
        assert row["target_vol_serial"] is None
    assert AuditService(db_path=db_path).verify_chain().valid is True


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS crash recovery semantics")
def test_case_b_restores_verified_backup_and_cleans_staging(tmp_path: Path) -> None:
    env = _setup(tmp_path)
    eid = "exec_m743_caseb_0001"
    sname = f".ghost-stage-{eid}.tmp"
    bname = f".ghost-backup-{eid}.tmp"
    stage_path = env["root"] / sname
    backup_path = env["root"] / bname
    os.rename(env["target"], backup_path)  # target missing; original is at backup!
    stage_path.write_bytes(b"print('new')\n")

    with exec_mod._Win32ExclusiveFileHandle(backup_path, 1024) as bh:
        t_id = bh.identity
    with exec_mod._Win32ExclusiveFileHandle(stage_path, 1024) as sh:
        s_id = sh.identity
    assert t_id is not None and s_id is not None

    with connect(env["db_path"]) as db:
        db.execute(
            """INSERT INTO workspace_change_executions (
                execution_id, approval_id, tool_name, tool_version, action_digest,
                workspace_id, proposal_id, change_index, relative_path, operation,
                base_sha256, proposed_sha256, staging_name,
                staging_vol_serial, staging_file_index_high, staging_file_index_low,
                backup_name, target_vol_serial, target_file_index_high, target_file_index_low,
                state, created_at, updated_at
            ) VALUES (?, ?, 'workspace.apply_proposal_change', '1.0', ?, ?, ?, 0, 'app.py', 'modify',
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'staged', '2026-12-23T12:00:00Z', '2026-12-23T12:00:00Z')""",
            (
                eid,
                env["approval"].approval_id,
                env["approval"].action_digest,
                env["ws"].workspace_id,
                env["prop"].proposal_id,
                _sha256(b"print('old')\n"),
                _sha256(b"print('new')\n"),
                sname,
                s_id[0],
                s_id[1],
                s_id[2],
                bname,
                t_id[0],
                t_id[1],
                t_id[2],
            ),
        )

    res = env["exec_svc"].recover_incomplete_executions()
    assert len(res) == 1
    assert res[0].state == "interrupted"
    assert res[0].reason_code == "restored_from_backup"
    assert env["target"].read_bytes() == b"print('old')\n"
    assert not backup_path.exists()
    assert not stage_path.exists()
    assert env["exec_svc"].recover_incomplete_executions() == ()
    assert env["audit_svc"].verify_chain().valid is True


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS crash recovery semantics")
def test_case_c_deletes_verified_backup_and_marks_applied(tmp_path: Path) -> None:
    env = _setup(tmp_path)
    eid = "exec_m743_casec_0001"
    sname = f".ghost-stage-{eid}.tmp"
    bname = f".ghost-backup-{eid}.tmp"
    backup_path = env["root"] / bname
    os.rename(env["target"], backup_path)
    env["target"].write_bytes(b"print('new')\n")  # staged already installed!

    with exec_mod._Win32ExclusiveFileHandle(backup_path, 1024) as bh:
        t_id = bh.identity
    with exec_mod._Win32ExclusiveFileHandle(env["target"], 1024) as sh:
        s_id = sh.identity
    assert t_id is not None and s_id is not None

    with connect(env["db_path"]) as db:
        db.execute(
            """INSERT INTO workspace_change_executions (
                execution_id, approval_id, tool_name, tool_version, action_digest,
                workspace_id, proposal_id, change_index, relative_path, operation,
                base_sha256, proposed_sha256, staging_name,
                staging_vol_serial, staging_file_index_high, staging_file_index_low,
                backup_name, target_vol_serial, target_file_index_high, target_file_index_low,
                state, created_at, updated_at
            ) VALUES (?, ?, 'workspace.apply_proposal_change', '1.0', ?, ?, ?, 0, 'app.py', 'modify',
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'staged', '2026-12-23T12:00:00Z', '2026-12-23T12:00:00Z')""",
            (
                eid,
                env["approval"].approval_id,
                env["approval"].action_digest,
                env["ws"].workspace_id,
                env["prop"].proposal_id,
                _sha256(b"print('old')\n"),
                _sha256(b"print('new')\n"),
                sname,
                s_id[0],
                s_id[1],
                s_id[2],
                bname,
                t_id[0],
                t_id[1],
                t_id[2],
            ),
        )

    res = env["exec_svc"].recover_incomplete_executions()
    assert len(res) == 1
    assert res[0].state == "applied"
    assert res[0].reason_code == "recovered_applied"
    assert not backup_path.exists()
    assert env["target"].read_bytes() == b"print('new')\n"
    assert env["audit_svc"].verify_chain().valid is True


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS crash recovery semantics")
def test_backup_identity_mismatch_preserves_artifact(tmp_path: Path) -> None:
    env = _setup(tmp_path)
    eid = "exec_m743_bsub_00001"
    sname = f".ghost-stage-{eid}.tmp"
    bname = f".ghost-backup-{eid}.tmp"
    backup_path = env["root"] / bname
    os.rename(env["target"], backup_path)
    env["target"].write_bytes(b"print('new')\n")

    with exec_mod._Win32ExclusiveFileHandle(backup_path, 1024) as bh:
        orig_id = bh.identity
    assert orig_id is not None

    # Substitute backup with a different file having IDENTICAL bytes.
    os.unlink(backup_path)
    backup_path.write_bytes(b"print('old')\n")
    with exec_mod._Win32ExclusiveFileHandle(backup_path, 1024) as bh2:
        new_id = bh2.identity
    if new_id == orig_id:
        pytest.skip("NTFS reused the same file index immediately")

    with exec_mod._Win32ExclusiveFileHandle(env["target"], 1024) as sh:
        s_id = sh.identity
    assert s_id is not None

    with connect(env["db_path"]) as db:
        db.execute(
            """INSERT INTO workspace_change_executions (
                execution_id, approval_id, tool_name, tool_version, action_digest,
                workspace_id, proposal_id, change_index, relative_path, operation,
                base_sha256, proposed_sha256, staging_name,
                staging_vol_serial, staging_file_index_high, staging_file_index_low,
                backup_name, target_vol_serial, target_file_index_high, target_file_index_low,
                state, created_at, updated_at
            ) VALUES (?, ?, 'workspace.apply_proposal_change', '1.0', ?, ?, ?, 0, 'app.py', 'modify',
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'staged', '2026-12-23T12:00:00Z', '2026-12-23T12:00:00Z')""",
            (
                eid,
                env["approval"].approval_id,
                env["approval"].action_digest,
                env["ws"].workspace_id,
                env["prop"].proposal_id,
                _sha256(b"print('old')\n"),
                _sha256(b"print('new')\n"),
                sname,
                s_id[0],
                s_id[1],
                s_id[2],
                bname,
                orig_id[0],
                orig_id[1],
                orig_id[2],
            ),
        )

    res = env["exec_svc"].recover_incomplete_executions()
    assert len(res) == 1
    assert res[0].state == "recovery_required"
    assert res[0].reason_code == "backup_unverified_preserved"
    assert backup_path.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS metadata preservation")
def test_modify_preserves_hidden_attribute(tmp_path: Path) -> None:
    env = _setup(tmp_path)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.SetFileAttributesW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    k32.SetFileAttributesW.restype = wintypes.BOOL
    k32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
    k32.GetFileAttributesW.restype = wintypes.DWORD
    FILE_ATTRIBUTE_HIDDEN = 0x02
    FILE_ATTRIBUTE_ARCHIVE = 0x20
    assert k32.SetFileAttributesW(str(env["target"]), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE)

    rec = env["exec_svc"].apply_approved_change(
        proposal_id=env["prop"].proposal_id,
        change_index=0,
        approval_id=env["approval"].approval_id,
        principal_id=env["ctx"].principal_id,
        session_id=env["ctx"].session_id,
    )
    assert rec.state == "applied"
    assert env["target"].read_bytes() == b"print('new')\n"
    attrs = k32.GetFileAttributesW(str(env["target"]))
    assert attrs & FILE_ATTRIBUTE_HIDDEN


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS alternate data streams")
def test_modify_fails_closed_when_target_has_ads(tmp_path: Path) -> None:
    env = _setup(tmp_path)
    ads_path = f"{env['target']}:secretstream"
    with open(ads_path, "wb") as fh:
        fh.write(b"important-ads-data")

    with pytest.raises(ExecutionError) as exc:
        env["exec_svc"].apply_approved_change(
            proposal_id=env["prop"].proposal_id,
            change_index=0,
            approval_id=env["approval"].approval_id,
            principal_id=env["ctx"].principal_id,
            session_id=env["ctx"].session_id,
        )
    assert exc.value.reason_code == "target_has_ads"
    assert env["target"].read_bytes() == b"print('old')\n"
    with open(ads_path, "rb") as fh:
        assert fh.read() == b"important-ads-data"


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS rollback collision test")
def test_rollback_collision_preserves_backup_and_staging_as_recovery_required(tmp_path: Path) -> None:
    env = _setup(tmp_path)
    orig_rename = exec_mod._Win32ExclusiveFileHandle.rename_to
    call_count = {"n": 0}

    def _inject_collision(self, dest_path, *, replace_if_exists=False):
        call_count["n"] += 1
        if call_count["n"] == 1:
            # Target -> backup succeeds!
            orig_rename(self, dest_path, replace_if_exists=replace_if_exists)
            # Another process creates a file at the target pathname!
            env["target"].write_bytes(b"colliding user file\n")
            return
        # Both staging -> target AND rollback backup -> target fail!
        orig_rename(self, dest_path, replace_if_exists=replace_if_exists)

    with patch.object(exec_mod._Win32ExclusiveFileHandle, "rename_to", _inject_collision):
        with pytest.raises(FileExistsError):
            env["exec_svc"].apply_approved_change(
                proposal_id=env["prop"].proposal_id,
                change_index=0,
                approval_id=env["approval"].approval_id,
                principal_id=env["ctx"].principal_id,
                session_id=env["ctx"].session_id,
            )

    # Colliding user file must NOT be overwritten; journal stays `staged` with backup & staging identities!
    assert env["target"].read_bytes() == b"colliding user file\n"
    rec = env["exec_svc"].list_executions()[0]
    assert rec.state == "staged"
    assert rec.backup_name is not None
    assert rec.staging_name is not None
    assert rec.target_identity is not None
    assert rec.staging_identity is not None
    assert (env["root"] / rec.backup_name).exists()
    assert (env["root"] / rec.staging_name).exists()
    # Approval remains consumed (never restored).
    assert env["appr_svc"].get_approval(env["approval"].approval_id).status.value == "consumed"
