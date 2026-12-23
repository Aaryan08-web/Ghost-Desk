"""Hardening tests for GHOST M7.4.1 execution integrity, concurrency, and recovery."""

from __future__ import annotations

import asyncio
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
    AuditEventType,
    AuditService,
    ExecutionVerificationError,
    PermissionScope,
    PolicyContext,
    PolicyRules,
    ProposalNotFoundError,
    ProposalService,
    ProposalStaleError,
    ProposalStateError,
    WorkspaceDisabledError,
    WorkspaceExecutionService,
    WorkspaceService,
    build_default_registry,
)
from app.tools import execution as exec_mod


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _ctx(session_id: str = "sess-m741") -> PolicyContext:
    return PolicyContext(
        principal_id="local_user",
        session_id=session_id,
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
    db_path = tmp_path / "m741.db"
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

    selected = rel_path if operation == "modify" else "seed.txt"
    if operation == "create":
        (root / selected).write_text("seed\n", encoding="utf-8", newline="\n")

    plan_json = json.dumps(
        {
            "title": "M7.4.1 Test",
            "summary": "Hardening check.",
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
                objective="Test M7.4.1",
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
        "registry": registry,
        "ws_svc": ws_svc,
        "prop_svc": prop_svc,
        "appr_svc": appr_svc,
        "exec_svc": exec_svc,
        "audit_svc": audit_svc,
    }


def test_registry_identity_mismatch_rejected(tmp_path: Path) -> None:
    db_path = tmp_path / "reg.db"
    initialize_database(db_path)
    reg_a = build_default_registry()
    reg_b = build_default_registry()
    assert reg_a is not reg_b
    appr = ApprovalService(reg_a, db_path=db_path)
    with pytest.raises(ValueError, match="exact same ToolRegistry instance"):
        WorkspaceExecutionService(
            registry=reg_b,
            approval_service=appr,
            db_path=db_path,
        )


def test_post_replace_audit_failure_preserves_staged_journal_and_recovers_applied(tmp_path: Path) -> None:
    env = _setup(tmp_path, operation="modify", initial_content="old\n", proposed_content="new\n")

    def _fail_audit(db, **kwargs):
        if kwargs.get("event_type") == AuditEventType.WORKSPACE_CHANGE_APPLIED:
            raise RuntimeError("injected audit failure after ReplaceFileW")
        return orig_append(db, **kwargs)

    orig_append = exec_mod.append_audit_event_in_tx
    with patch.object(exec_mod, "append_audit_event_in_tx", side_effect=_fail_audit):
        with pytest.raises(RuntimeError, match="injected audit failure"):
            env["exec_svc"].apply_approved_change(
                proposal_id=env["prop"].proposal_id,
                change_index=0,
                approval_id=env["approval"].approval_id,
                principal_id=env["ctx"].principal_id,
                session_id=env["ctx"].session_id,
            )

    # Target already contains the new bytes; journal must remain `staged` (NOT `failed`!).
    assert env["target"].read_bytes() == b"new\n"
    execs = env["exec_svc"].list_executions()
    assert len(execs) == 1
    assert execs[0].state == "staged"
    assert execs[0].staging_name is not None
    # Approval remains consumed (never restored).
    assert env["appr_svc"].get_approval(env["approval"].approval_id).status.value == "consumed"

    # Recovery reconciles to `applied` with `workspace_change_recovered`, idempotently.
    recovered = env["exec_svc"].recover_incomplete_executions()
    assert len(recovered) == 1
    assert recovered[0].state == "applied"
    assert recovered[0].reason_code == "recovered_applied"
    assert env["exec_svc"].recover_incomplete_executions() == ()

    events = env["audit_svc"].list_events(limit=50)
    assert any(e.event_type == AuditEventType.WORKSPACE_CHANGE_RECOVERED for e in events)
    assert not any(e.event_type == AuditEventType.WORKSPACE_CHANGE_FAILED for e in events)
    assert env["audit_svc"].verify_chain().valid is True


def test_post_create_failure_preserves_staged_journal_and_recovers_applied(tmp_path: Path) -> None:
    env = _setup(
        tmp_path,
        rel_path="created.txt",
        initial_content=None,
        proposed_content="created-bytes\n",
        operation="create",
    )
    orig_append = exec_mod.append_audit_event_in_tx

    def _fail_applied(db, **kwargs):
        if kwargs.get("event_type") == AuditEventType.WORKSPACE_CHANGE_APPLIED:
            raise RuntimeError("injected post-create failure")
        return orig_append(db, **kwargs)

    with patch.object(exec_mod, "append_audit_event_in_tx", side_effect=_fail_applied):
        with pytest.raises(RuntimeError, match="injected post-create failure"):
            env["exec_svc"].apply_approved_change(
                proposal_id=env["prop"].proposal_id,
                change_index=0,
                approval_id=env["approval"].approval_id,
                principal_id=env["ctx"].principal_id,
                session_id=env["ctx"].session_id,
            )

    assert env["target"].read_bytes() == b"created-bytes\n"
    assert env["exec_svc"].list_executions()[0].state == "staged"
    rec = env["exec_svc"].recover_incomplete_executions()
    assert len(rec) == 1 and rec[0].state == "applied"
    assert env["audit_svc"].verify_chain().valid is True


def test_staging_tampered_before_final_apply_is_blocked(tmp_path: Path) -> None:
    env = _setup(tmp_path, operation="modify", initial_content="old\n", proposed_content="new\n")
    orig_stage = exec_mod._write_staging_file

    def _stage_then_tamper(parent_dir, execution_id, staging_name, data):
        ident = orig_stage(parent_dir, execution_id, staging_name, data)
        # Tamper with the staging file content after initial creation.
        (parent_dir / staging_name).write_bytes(b"TAMPERED!\n")
        return ident

    with patch.object(exec_mod, "_write_staging_file", side_effect=_stage_then_tamper):
        with pytest.raises(Exception):
            env["exec_svc"].apply_approved_change(
                proposal_id=env["prop"].proposal_id,
                change_index=0,
                approval_id=env["approval"].approval_id,
                principal_id=env["ctx"].principal_id,
                session_id=env["ctx"].session_id,
            )
    # Target must NOT have been modified, and tampered staging file must be preserved (recovery_required).
    assert env["target"].read_bytes() == b"old\n"
    exec_rec = env["exec_svc"].list_executions()[0]
    assert exec_rec.state == "recovery_required"
    assert exec_rec.staging_name is not None
    assert (env["root"] / exec_rec.staging_name).exists()


def test_target_modified_before_final_apply_is_not_overwritten(tmp_path: Path) -> None:
    env = _setup(tmp_path, operation="modify", initial_content="old\n", proposed_content="new\n")
    orig_stage = exec_mod._write_staging_file

    def _stage_then_edit_target(parent_dir, execution_id, staging_name, data):
        ident = orig_stage(parent_dir, execution_id, staging_name, data)
        env["target"].write_bytes(b"concurrent user edit\n")
        return ident

    with patch.object(exec_mod, "_write_staging_file", side_effect=_stage_then_edit_target):
        with pytest.raises(ProposalStaleError):
            env["exec_svc"].apply_approved_change(
                proposal_id=env["prop"].proposal_id,
                change_index=0,
                approval_id=env["approval"].approval_id,
                principal_id=env["ctx"].principal_id,
                session_id=env["ctx"].session_id,
            )
    assert env["target"].read_bytes() == b"concurrent user edit\n"


def test_workspace_disabled_and_proposal_rejected_during_staging_block_apply(tmp_path: Path) -> None:
    # 1. Workspace disabled during staging
    env1 = _setup(tmp_path / "ws_dis", operation="modify", initial_content="old\n", proposed_content="new\n")
    orig_stage = exec_mod._write_staging_file

    def _stage_then_disable(parent_dir, execution_id, staging_name, data):
        ident = orig_stage(parent_dir, execution_id, staging_name, data)
        env1["ws_svc"].set_enabled(env1["ws"].workspace_id, False)
        return ident

    with patch.object(exec_mod, "_write_staging_file", side_effect=_stage_then_disable):
        with pytest.raises(WorkspaceDisabledError):
            env1["exec_svc"].apply_approved_change(
                proposal_id=env1["prop"].proposal_id,
                change_index=0,
                approval_id=env1["approval"].approval_id,
                principal_id=env1["ctx"].principal_id,
                session_id=env1["ctx"].session_id,
            )
    assert env1["target"].read_bytes() == b"old\n"
    assert env1["exec_svc"].list_executions()[0].state == "interrupted"

    # 2. Proposal rejected during staging
    env2 = _setup(tmp_path / "prop_rej", operation="modify", initial_content="old\n", proposed_content="new\n")

    def _stage_then_reject(parent_dir, execution_id, staging_name, data):
        ident = orig_stage(parent_dir, execution_id, staging_name, data)
        env2["prop_svc"].reject_proposal(env2["prop"].proposal_id)
        return ident

    with patch.object(exec_mod, "_write_staging_file", side_effect=_stage_then_reject):
        with pytest.raises(ProposalStateError):
            env2["exec_svc"].apply_approved_change(
                proposal_id=env2["prop"].proposal_id,
                change_index=0,
                approval_id=env2["approval"].approval_id,
                principal_id=env2["ctx"].principal_id,
                session_id=env2["ctx"].session_id,
            )
    assert env2["target"].read_bytes() == b"old\n"
    assert env2["exec_svc"].list_executions()[0].state == "interrupted"

    # 3. Proposal discarded during staging
    env3 = _setup(tmp_path / "prop_disc", operation="modify", initial_content="old\n", proposed_content="new\n")

    def _stage_then_discard(parent_dir, execution_id, staging_name, data):
        ident = orig_stage(parent_dir, execution_id, staging_name, data)
        env3["prop_svc"].discard_proposal(env3["prop"].proposal_id)
        return ident

    with patch.object(exec_mod, "_write_staging_file", side_effect=_stage_then_discard):
        with pytest.raises(ProposalNotFoundError):
            env3["exec_svc"].apply_approved_change(
                proposal_id=env3["prop"].proposal_id,
                change_index=0,
                approval_id=env3["approval"].approval_id,
                principal_id=env3["ctx"].principal_id,
                session_id=env3["ctx"].session_id,
            )
    assert env3["target"].read_bytes() == b"old\n"
    assert env3["exec_svc"].list_executions()[0].state == "interrupted"


def test_unverified_mismatched_staging_file_is_never_deleted_by_recovery(tmp_path: Path) -> None:
    env = _setup(tmp_path, operation="modify", initial_content="old\n", proposed_content="new\n")
    user_file = env["root"] / ".ghost-stage-unrelated-user-file.tmp"
    user_file.write_bytes(b"important user data\n")
    eid = "exec_m741_recovery_01"
    with connect(env["db_path"]) as db:
        db.execute(
            """INSERT INTO workspace_change_executions (
                execution_id, approval_id, tool_name, tool_version, action_digest,
                workspace_id, proposal_id, change_index, relative_path, operation,
                base_sha256, proposed_sha256, staging_name, state, created_at, updated_at
            ) VALUES (?, ?, 'workspace.apply_proposal_change', '1.0', ?, ?, ?, 0, 'app.py', 'modify', ?, ?, '.ghost-stage-unrelated-user-file.tmp', 'staged', '2026-12-23T12:00:00Z', '2026-12-23T12:00:00Z')""",
            (
                eid,
                env["approval"].approval_id,
                env["approval"].action_digest,
                env["ws"].workspace_id,
                env["prop"].proposal_id,
                _sha256_bytes(b"old\n"),
                _sha256_bytes(b"new\n"),
            ),
        )
    res = env["exec_svc"].recover_incomplete_executions()
    assert len(res) == 1
    assert res[0].state == "recovery_required"
    assert user_file.exists()
    assert user_file.read_bytes() == b"important user data\n"


def test_win32_read_lease_blocks_concurrent_writer(tmp_path: Path) -> None:
    if os.name != "nt":
        pytest.skip("Windows-specific handle sharing test")
    import ctypes

    target = tmp_path / "locked.txt"
    target.write_bytes(b"original\n")
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = ctypes.c_void_p
    GENERIC_WRITE = 0x40000000
    DELETE = 0x00010000
    FILE_SHARE_ALL = 1 | 2 | 4
    OPEN_EXISTING = 3
    INVALID = ctypes.c_void_p(-1).value

    with exec_mod._Win32ExclusiveFileHandle(target, 1024) as lease:
        assert lease.sha256 == _sha256_bytes(b"original\n")
        assert lease.identity is not None
        wh = k32.CreateFileW(str(target), GENERIC_WRITE, FILE_SHARE_ALL, None, OPEN_EXISTING, 0, None)
        assert wh in (None, 0, INVALID)
        assert ctypes.get_last_error() == 32  # ERROR_SHARING_VIOLATION
        dh = k32.CreateFileW(str(target), DELETE, FILE_SHARE_ALL, None, OPEN_EXISTING, 0, None)
        assert dh in (None, 0, INVALID)
        assert ctypes.get_last_error() == 32  # ERROR_SHARING_VIOLATION
