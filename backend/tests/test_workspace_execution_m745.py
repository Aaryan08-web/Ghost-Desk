"""Native Windows M7.4.5 recovery handle lifetime, Case B outcomes, and DACL equivalence tests."""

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
        session_id="sess-m745",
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
    db_path = tmp_path / "m745.db"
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
            "title": "M7.4.5 Test",
            "summary": "Handle lifetime & DACL check.",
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
                objective="Test M7.4.5",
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


def _assert_target_exclusively_locked(target: Path) -> None:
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
    invalid = ctypes.c_void_p(-1).value
    for access in (0x00010000, 0x40000000):  # DELETE, GENERIC_WRITE
        h = k32.CreateFileW(str(target), access, 7, None, 3, 0, None)
        assert h in (None, 0, invalid)
        assert ctypes.get_last_error() == 32  # ERROR_SHARING_VIOLATION


def _get_dacl_sddl(path: Path) -> str:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    adv.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    adv.GetNamedSecurityInfoW.restype = wintypes.DWORD
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(wintypes.ULONG),
    ]
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL

    sd = ctypes.c_void_p()
    rc = adv.GetNamedSecurityInfoW(str(path), 1, 0x4, None, None, None, None, ctypes.byref(sd))
    assert rc == 0
    sddl_ptr = wintypes.LPWSTR()
    try:
        ok = adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd, 1, 0x4, ctypes.byref(sddl_ptr), None
        )
        assert ok
        return str(sddl_ptr.value)
    finally:
        if sddl_ptr:
            k32.LocalFree(sddl_ptr)
        if sd.value:
            k32.LocalFree(sd)


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS exclusive handle semantics")
def test_case_c_keeps_target_handle_locked_during_backup_cleanup(tmp_path: Path) -> None:
    env = _setup(tmp_path)
    eid = "exec_m745_casec_lk01"
    sname = f".ghost-stage-{eid}.tmp"
    bname = f".ghost-backup-{eid}.tmp"
    backup_path = env["root"] / bname
    os.rename(env["target"], backup_path)
    env["target"].write_bytes(b"print('new')\n")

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

    observed = {"locked": False}
    orig_rm = exec_mod._safe_remove_verified_backup

    def _assert_locked_then_rm(*args, **kwargs):
        _assert_target_exclusively_locked(env["target"])
        observed["locked"] = True
        return orig_rm(*args, **kwargs)

    with patch.object(exec_mod, "_safe_remove_verified_backup", side_effect=_assert_locked_then_rm):
        res = env["exec_svc"].recover_incomplete_executions()

    assert observed["locked"] is True
    assert len(res) == 1 and res[0].state == "applied"
    assert not backup_path.exists()
    assert env["exec_svc"].recover_incomplete_executions() == ()
    assert env["audit_svc"].verify_chain().valid is True


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS exclusive handle semantics")
def test_case_a_keeps_target_handle_locked_during_staging_cleanup(tmp_path: Path) -> None:
    env = _setup(tmp_path)
    eid = "exec_m745_casea_lk01"
    sname = f".ghost-stage-{eid}.tmp"
    stage_path = env["root"] / sname
    stage_path.write_bytes(b"print('new')\n")
    with exec_mod._Win32ExclusiveFileHandle(stage_path, 1024) as sh:
        s_id = sh.identity
    assert s_id is not None

    with connect(env["db_path"]) as db:
        db.execute(
            """INSERT INTO workspace_change_executions (
                execution_id, approval_id, tool_name, tool_version, action_digest,
                workspace_id, proposal_id, change_index, relative_path, operation,
                base_sha256, proposed_sha256, staging_name,
                staging_vol_serial, staging_file_index_high, staging_file_index_low,
                state, created_at, updated_at
            ) VALUES (?, ?, 'workspace.apply_proposal_change', '1.0', ?, ?, ?, 0, 'app.py', 'modify',
                ?, ?, ?, ?, ?, ?, 'staged', '2026-12-23T12:00:00Z', '2026-12-23T12:00:00Z')""",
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
            ),
        )

    observed = {"locked": False}
    orig_rm = exec_mod._safe_remove_verified_staging

    def _assert_locked_then_rm(*args, **kwargs):
        _assert_target_exclusively_locked(env["target"])
        observed["locked"] = True
        return orig_rm(*args, **kwargs)

    with patch.object(exec_mod, "_safe_remove_verified_staging", side_effect=_assert_locked_then_rm):
        res = env["exec_svc"].recover_incomplete_executions()

    assert observed["locked"] is True
    assert len(res) == 1 and res[0].state == "interrupted"
    assert not stage_path.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS Case B recovery outcomes")
def test_case_b_restore_collision_and_missing_backup_record_recovery_required(tmp_path: Path) -> None:
    # 1. Restore target collision -> recovery_required / restore_target_collision
    env1 = _setup(tmp_path / "coll")
    eid1 = "exec_m745_caseb_col1"
    sname1 = f".ghost-stage-{eid1}.tmp"
    bname1 = f".ghost-backup-{eid1}.tmp"
    backup_path = env1["root"] / bname1
    stage_path = env1["root"] / sname1
    os.rename(env1["target"], backup_path)
    stage_path.write_bytes(b"print('new')\n")
    with exec_mod._Win32ExclusiveFileHandle(backup_path, 1024) as bh:
        t_id = bh.identity
    with exec_mod._Win32ExclusiveFileHandle(stage_path, 1024) as sh:
        s_id = sh.identity
    assert t_id is not None and s_id is not None

    with connect(env1["db_path"]) as db:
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
                eid1,
                env1["approval"].approval_id,
                env1["approval"].action_digest,
                env1["ws"].workspace_id,
                env1["prop"].proposal_id,
                _sha256(b"print('old')\n"),
                _sha256(b"print('new')\n"),
                sname1,
                s_id[0],
                s_id[1],
                s_id[2],
                bname1,
                t_id[0],
                t_id[1],
                t_id[2],
            ),
        )

    orig_rename = exec_mod._Win32ExclusiveFileHandle.rename_to

    def _collide(self, dest_path, *, replace_if_exists=False):
        env1["target"].write_bytes(b"colliding file\n")
        return orig_rename(self, dest_path, replace_if_exists=replace_if_exists)

    with patch.object(exec_mod._Win32ExclusiveFileHandle, "rename_to", _collide):
        res1 = env1["exec_svc"].recover_incomplete_executions()

    assert len(res1) == 1
    assert res1[0].state == "recovery_required"
    assert res1[0].reason_code == "restore_target_collision"
    assert res1[0].backup_name == bname1
    assert res1[0].target_identity == t_id
    assert res1[0].staging_identity == s_id
    assert env1["target"].read_bytes() == b"colliding file\n"
    assert backup_path.exists()
    assert stage_path.exists()

    # 2. Missing backup -> recovery_required / backup_missing (NOT conflict!)
    env2 = _setup(tmp_path / "miss")
    eid2 = "exec_m745_caseb_mis1"
    sname2 = f".ghost-stage-{eid2}.tmp"
    bname2 = f".ghost-backup-{eid2}.tmp"
    os.unlink(env2["target"])
    with connect(env2["db_path"]) as db:
        db.execute(
            """INSERT INTO workspace_change_executions (
                execution_id, approval_id, tool_name, tool_version, action_digest,
                workspace_id, proposal_id, change_index, relative_path, operation,
                base_sha256, proposed_sha256, staging_name,
                backup_name, target_vol_serial, target_file_index_high, target_file_index_low,
                state, created_at, updated_at
            ) VALUES (?, ?, 'workspace.apply_proposal_change', '1.0', ?, ?, ?, 0, 'app.py', 'modify',
                ?, ?, ?, ?, 1, 2, 3, 'staged', '2026-12-23T12:00:00Z', '2026-12-23T12:00:00Z')""",
            (
                eid2,
                env2["approval"].approval_id,
                env2["approval"].action_digest,
                env2["ws"].workspace_id,
                env2["prop"].proposal_id,
                _sha256(b"print('old')\n"),
                _sha256(b"print('new')\n"),
                sname2,
                bname2,
            ),
        )
    res2 = env2["exec_svc"].recover_incomplete_executions()
    assert len(res2) == 1
    assert res2[0].state == "recovery_required"
    assert res2[0].reason_code == "backup_missing"
    assert res2[0].backup_name == bname2


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS DACL preservation test")
def test_modify_preserves_dacl_equivalence(tmp_path: Path) -> None:
    env = _setup(tmp_path)
    before_sddl = _get_dacl_sddl(env["target"])
    assert before_sddl.startswith("D:")

    rec = env["exec_svc"].apply_approved_change(
        proposal_id=env["prop"].proposal_id,
        change_index=0,
        approval_id=env["approval"].approval_id,
        principal_id=env["ctx"].principal_id,
        session_id=env["ctx"].session_id,
    )
    assert rec.state == "applied"
    after_sddl = _get_dacl_sddl(env["target"])
    # Compare ACE entries/permissions (control flags such as AI are explicitly
    # documented as outside guaranteed preservation).
    before_aces = before_sddl[before_sddl.index("(") :]
    after_aces = after_sddl[after_sddl.index("(") :]
    assert after_aces == before_aces
