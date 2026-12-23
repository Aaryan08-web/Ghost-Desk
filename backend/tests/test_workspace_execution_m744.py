"""Native Windows M7.4.4 recovery identity, revalidation, ADS, and metadata tests."""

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
from app.core.database import connect, initialize_database
from app.tools import (
    ApprovalService,
    AuditService,
    EmergencyStopActiveError,
    EmergencyStopService,
    ExecutionError,
    PermissionScope,
    PolicyContext,
    PolicyRules,
    ProposalService,
    WorkspaceExecutionService,
    WorkspaceService,
    build_default_registry,
)
from app.tools import execution as exec_mod


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _ctx() -> PolicyContext:
    return PolicyContext(
        principal_id="local_user",
        session_id="sess-m744",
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
    db_path = tmp_path / "m744.db"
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
    stop_svc = EmergencyStopService(db_path=db_path)
    plan_json = json.dumps(
        {
            "title": "M7.4.4 Test",
            "summary": "Recovery identity & revalidation.",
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
                objective="Test M7.4.4",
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
        "stop_svc": stop_svc,
        "audit_svc": AuditService(db_path=db_path),
    }


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS identity semantics")
def test_case_c_rejects_different_file_with_identical_proposed_bytes(tmp_path: Path) -> None:
    env = _setup(tmp_path)
    eid = "exec_m744_casec_neg1"
    sname = f".ghost-stage-{eid}.tmp"
    bname = f".ghost-backup-{eid}.tmp"
    stage_path = env["root"] / sname
    backup_path = env["root"] / bname
    os.rename(env["target"], backup_path)
    stage_path.write_bytes(b"print('new')\n")
    # Put a DIFFERENT file with IDENTICAL proposed bytes at the target pathname!
    env["target"].write_bytes(b"print('new')\n")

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
    assert res[0].state == "recovery_required"
    assert res[0].reason_code == "target_identity_mismatch"
    assert backup_path.exists()
    assert stage_path.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS handle-bound ADS test")
def test_ads_added_between_validation_and_lock_is_rejected_on_handle(tmp_path: Path) -> None:
    env = _setup(tmp_path)
    orig_copy = exec_mod._Win32ExclusiveFileHandle.copy_metadata_from
    orig_pre = env["exec_svc"]._verify_target_precondition

    def _pre_then_add_ads(target_path, operation, base_sha256):
        orig_pre(target_path, operation, base_sha256)
        if not hasattr(_pre_then_add_ads, "done"):
            _pre_then_add_ads.done = True
            with open(f"{target_path}:late_stream", "wb") as fh:
                fh.write(b"late-ads-payload")

    with patch.object(env["exec_svc"], "_verify_target_precondition", side_effect=_pre_then_add_ads):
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
    assert orig_copy is not None


@pytest.mark.skipif(os.name != "nt", reason="Windows emergency-stop second tx test")
def test_emergency_stop_after_backup_metadata_commit_blocks_rename(tmp_path: Path) -> None:
    env = _setup(tmp_path)
    orig_revalidate = env["exec_svc"]._revalidate_db_state_in_tx
    calls = {"n": 0}

    def _activate_on_second_check(db, **kwargs):
        calls["n"] += 1
        if calls["n"] == 2:
            # Simulate emergency stop activated right after backup metadata commit!
            db.execute("UPDATE ghost_safety_state SET emergency_stop_active = 1 WHERE id = 1")
        return orig_revalidate(db, **kwargs)

    with patch.object(env["exec_svc"], "_revalidate_db_state_in_tx", side_effect=_activate_on_second_check):
        with pytest.raises(EmergencyStopActiveError):
            env["exec_svc"].apply_approved_change(
                proposal_id=env["prop"].proposal_id,
                change_index=0,
                approval_id=env["approval"].approval_id,
                principal_id=env["ctx"].principal_id,
                session_id=env["ctx"].session_id,
            )

    assert calls["n"] == 2
    assert env["target"].read_bytes() == b"print('old')\n"
    assert env["exec_svc"].list_executions()[0].state == "interrupted"
    assert env["appr_svc"].get_approval(env["approval"].approval_id).status.value == "consumed"


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS metadata preservation test")
def test_modify_preserves_timestamps_attributes_and_metadata_failure_is_safe(tmp_path: Path) -> None:
    env = _setup(tmp_path)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.GetFileInformationByHandleEx.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    k32.GetFileInformationByHandleEx.restype = wintypes.BOOL
    k32.SetFileAttributesW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    k32.SetFileAttributesW.restype = wintypes.BOOL

    k32.SetFileAttributesW(str(env["target"]), 0x02 | 0x20)  # HIDDEN | ARCHIVE
    with exec_mod._Win32ExclusiveFileHandle(env["target"], 1024) as th:
        before_basic = exec_mod._FILE_BASIC_INFO()
        assert k32.GetFileInformationByHandleEx(th._handle, 0, ctypes.byref(before_basic), ctypes.sizeof(before_basic))

    rec = env["exec_svc"].apply_approved_change(
        proposal_id=env["prop"].proposal_id,
        change_index=0,
        approval_id=env["approval"].approval_id,
        principal_id=env["ctx"].principal_id,
        session_id=env["ctx"].session_id,
    )
    assert rec.state == "applied"
    with exec_mod._Win32ExclusiveFileHandle(env["target"], 1024) as th_after:
        after_basic = exec_mod._FILE_BASIC_INFO()
        assert k32.GetFileInformationByHandleEx(th_after._handle, 0, ctypes.byref(after_basic), ctypes.sizeof(after_basic))
    assert after_basic.CreationTime == before_basic.CreationTime
    assert after_basic.LastWriteTime == before_basic.LastWriteTime
    assert (after_basic.FileAttributes & 0x02) == 0x02

    # Second scenario: metadata copy failure leaves original target intact.
    env2 = _setup(tmp_path / "mfail")
    with patch.object(
        exec_mod._Win32ExclusiveFileHandle,
        "copy_metadata_from",
        side_effect=ExecutionError("metadata_write_failed", "Injected DACL copy failure."),
    ):
        with pytest.raises(ExecutionError) as exc:
            env2["exec_svc"].apply_approved_change(
                proposal_id=env2["prop"].proposal_id,
                change_index=0,
                approval_id=env2["approval"].approval_id,
                principal_id=env2["ctx"].principal_id,
                session_id=env2["ctx"].session_id,
            )
    assert exc.value.reason_code == "metadata_write_failed"
    assert env2["target"].read_bytes() == b"print('old')\n"
