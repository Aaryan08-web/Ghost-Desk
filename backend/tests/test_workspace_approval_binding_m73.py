"""Security and regression tests for GHOST M7.3 exact-action approval binding."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.core.config import Settings
from app.core.database import initialize_database
from app.main import app
from app.tools import (
    WORKSPACE_APPLY_TOOL_NAME,
    ApprovalDuplicateError,
    ApprovalService,
    ApprovalStatus,
    ApplyProposalChangeArgs,
    AuditEventType,
    AuditService,
    EmergencyStopActiveError,
    EmergencyStopService,
    PermissionScope,
    PolicyContext,
    PolicyRules,
    ProposalService,
    ProposalStaleError,
    ProposalStateError,
    ProposalValidationError,
    ToolRiskLevel,
    WorkspaceService,
    build_default_registry,
)


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _ctx() -> PolicyContext:
    return PolicyContext(
        principal_id="local_user",
        session_id="sess-m73",
        granted_scopes=frozenset(
            {PermissionScope.PROJECT_MODIFY, PermissionScope.FILESYSTEM_WRITE}
        ),
        rules=PolicyRules.default_ghost_policy(),
    )


def _plan_json(changes: list[dict]) -> str:
    return json.dumps(
        {
            "title": "Plan title",
            "summary": "Plan summary",
            "files_examined": ["app.py"],
            "changes": changes,
            "risks": [],
            "assumptions": [],
            "dependencies": [],
            "unresolved_questions": [],
        }
    )


def test_workspace_apply_tool_contract_and_strict_schema() -> None:
    reg = build_default_registry()
    assert reg.is_frozen is True
    defn = reg.get(WORKSPACE_APPLY_TOOL_NAME)
    assert defn.risk_level is ToolRiskLevel.REVERSIBLE_WRITE
    assert defn.required_scopes == frozenset(
        {PermissionScope.PROJECT_MODIFY, PermissionScope.FILESYSTEM_WRITE}
    )
    assert defn.enabled is True

    h = "a" * 64
    # Valid modify & create
    m_args = ApplyProposalChangeArgs(
        workspace_id="w1",
        proposal_id="p1",
        change_index=0,
        relative_path="app.py",
        operation="modify",
        base_sha256=h,
        proposed_sha256=h,
    )
    assert m_args.operation == "modify"
    c_args = ApplyProposalChangeArgs(
        workspace_id="w1",
        proposal_id="p1",
        change_index=1,
        relative_path="new.py",
        operation="create",
        base_sha256=None,
        proposed_sha256=h,
    )
    assert c_args.base_sha256 is None

    # Modify without base_sha256 rejected; create with base_sha256 rejected
    with pytest.raises(ValidationError):
        ApplyProposalChangeArgs(
            workspace_id="w1",
            proposal_id="p1",
            change_index=0,
            relative_path="app.py",
            operation="modify",
            base_sha256=None,
            proposed_sha256=h,
        )
    with pytest.raises(ValidationError):
        ApplyProposalChangeArgs(
            workspace_id="w1",
            proposal_id="p1",
            change_index=0,
            relative_path="new.py",
            operation="create",
            base_sha256=h,
            proposed_sha256=h,
        )
    # Invalid proposed hash rejected
    with pytest.raises(ValidationError):
        ApplyProposalChangeArgs(
            workspace_id="w1",
            proposal_id="p1",
            change_index=0,
            relative_path="new.py",
            operation="create",
            base_sha256=None,
            proposed_sha256="not-a-hash",
        )


def test_request_approval_binding_duplicates_staleness_and_no_writes(tmp_path: Path) -> None:
    db_path = tmp_path / "m73-bind.db"
    initialize_database(db_path)
    root = tmp_path / "proj"
    root.mkdir()
    app_file = root / "app.py"
    app_file.write_text("print('v1')\n", encoding="utf-8", newline="\n")
    orig_hash = _sha256(app_file)

    ws_svc = WorkspaceService(db_path=db_path)
    ws = ws_svc.add_workspace(str(root))
    prop_svc = ProposalService(db_path=db_path, workspace_service=ws_svc)
    reg = build_default_registry()
    approval_svc = ApprovalService(reg, db_path=db_path)
    audit_svc = AuditService(db_path=db_path)
    settings = Settings(ghost_default_provider="local", ollama_model="qwen2.5:3b")

    reply = _plan_json(
        [
            {
                "path": "app.py",
                "operation": "modify",
                "explanation": "Update print",
                "proposed_content": "print('v2')\n",
            },
            {
                "path": "helper.py",
                "operation": "create",
                "explanation": "Add helper",
                "proposed_content": "def helper(): return 42\n",
            },
        ]
    )
    with patch("app.tools.proposals.ModelRouter.generate", new=AsyncMock(return_value=(reply, "local"))):
        prop = asyncio.run(
            prop_svc.generate_proposal(
                workspace_id=ws.workspace_id,
                objective="Update and add helper",
                selected_files=["app.py"],
                settings=settings,
                provider="local",
            )
        )

    # Unaccepted proposal cannot request approval
    with pytest.raises(ProposalStateError):
        prop_svc.request_change_approval(
            proposal_id=prop.proposal_id,
            change_index=0,
            approval_service=approval_svc,
            context=_ctx(),
        )

    # Accept plan (still NO disk write)
    accepted = prop_svc.accept_proposal(prop.proposal_id)
    assert accepted.status == "accepted"
    assert _sha256(app_file) == orig_hash
    assert not (root / "helper.py").exists()

    # Request exact-action approval for modify change (index 0)
    a0 = prop_svc.request_change_approval(
        proposal_id=prop.proposal_id,
        change_index=0,
        approval_service=approval_svc,
        context=_ctx(),
    )
    assert a0.status is ApprovalStatus.PENDING
    assert a0.tool_name == WORKSPACE_APPLY_TOOL_NAME
    args0 = a0.arguments_copy()
    assert args0["workspace_id"] == ws.workspace_id
    assert args0["proposal_id"] == prop.proposal_id
    assert args0["relative_path"] == "app.py"
    assert args0["operation"] == "modify"
    assert args0["base_sha256"] == orig_hash
    assert args0["proposed_sha256"] == hashlib.sha256(b"print('v2')\n").hexdigest()

    # Duplicate active approval for the same file change is rejected atomically
    with pytest.raises(ApprovalDuplicateError, match="already exists"):
        prop_svc.request_change_approval(
            proposal_id=prop.proposal_id,
            change_index=0,
            approval_service=approval_svc,
            context=_ctx(),
        )

    # Separate approval for create change (index 1) succeeds with base_sha256=None
    a1 = prop_svc.request_change_approval(
        proposal_id=prop.proposal_id,
        change_index=1,
        approval_service=approval_svc,
        context=_ctx(),
    )
    assert a1.approval_id != a0.approval_id
    assert a1.action_digest != a0.action_digest
    assert a1.arguments_copy()["base_sha256"] is None

    # Approving still does NOT modify or create any files on disk
    approval_svc.approve(a0.approval_id)
    approval_svc.approve(a1.approval_id)
    assert _sha256(app_file) == orig_hash
    assert not (root / "helper.py").exists()

    # Audit trail records all events cleanly with valid hash chain
    assert audit_svc.verify_chain().valid is True
    assert len(audit_svc.list_events(event_type=AuditEventType.APPROVAL_REQUESTED)) == 2
    assert len(audit_svc.list_events(event_type=AuditEventType.APPROVAL_APPROVED)) == 2

    # If file changes on disk, new approval request is rejected as stale
    app_file.write_text("print('mutated')\n", encoding="utf-8", newline="\n")
    with pytest.raises(ProposalStaleError):
        prop_svc.request_change_approval(
            proposal_id=prop.proposal_id,
            change_index=0,
            approval_service=approval_svc,
            context=_ctx(),
        )


def test_emergency_stop_blocks_workspace_change_approval(tmp_path: Path) -> None:
    db_path = tmp_path / "m73-stop.db"
    initialize_database(db_path)
    root = tmp_path / "proj"
    root.mkdir()
    (root / "app.py").write_text("x = 1\n", encoding="utf-8", newline="\n")

    ws_svc = WorkspaceService(db_path=db_path)
    ws = ws_svc.add_workspace(str(root))
    prop_svc = ProposalService(db_path=db_path, workspace_service=ws_svc)
    approval_svc = ApprovalService(build_default_registry(), db_path=db_path)
    stop_svc = EmergencyStopService(db_path=db_path)
    settings = Settings(ghost_default_provider="local", ollama_model="qwen2.5:3b")

    reply = _plan_json(
        [{"path": "app.py", "operation": "modify", "explanation": "Edit", "proposed_content": "x = 2\n"}]
    )
    with patch("app.tools.proposals.ModelRouter.generate", new=AsyncMock(return_value=(reply, "local"))):
        prop = asyncio.run(
            prop_svc.generate_proposal(
                workspace_id=ws.workspace_id,
                objective="Edit x",
                selected_files=["app.py"],
                settings=settings,
                provider="local",
            )
        )
    prop_svc.accept_proposal(prop.proposal_id)

    stop_svc.activate(principal_id="local_user", session_id="sess-m73")
    with pytest.raises(EmergencyStopActiveError):
        prop_svc.request_change_approval(
            proposal_id=prop.proposal_id,
            change_index=0,
            approval_service=approval_svc,
            context=_ctx(),
        )


def test_workspace_approval_api_auth_and_no_execution(tmp_path: Path) -> None:
    db_path = tmp_path / "m73-api.db"
    initialize_database(db_path)
    root = tmp_path / "proj"
    root.mkdir()
    app_file = root / "app.py"
    app_file.write_text("x = 1\n", encoding="utf-8", newline="\n")
    orig_hash = _sha256(app_file)

    ws_svc = WorkspaceService(db_path=db_path)
    ws = ws_svc.add_workspace(str(root))
    prop_svc = ProposalService(db_path=db_path, workspace_service=ws_svc)
    approval_svc = ApprovalService(build_default_registry(), db_path=db_path)
    settings = Settings(ghost_default_provider="local", ollama_model="qwen2.5:3b")

    reply = _plan_json(
        [{"path": "app.py", "operation": "modify", "explanation": "Edit", "proposed_content": "x = 2\n"}]
    )
    with patch("app.tools.proposals.ModelRouter.generate", new=AsyncMock(return_value=(reply, "local"))):
        prop = asyncio.run(
            prop_svc.generate_proposal(
                workspace_id=ws.workspace_id,
                objective="Edit x",
                selected_files=["app.py"],
                settings=settings,
                provider="local",
            )
        )
    prop_svc.accept_proposal(prop.proposal_id)

    with (
        patch("app.api.routes.get_proposal_service", return_value=prop_svc),
        patch("app.api.routes.get_approval_service", return_value=approval_svc),
        patch("app.api.routes._build_trusted_proposal_approval_context", return_value=_ctx()),
    ):
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            assert (
                client.post(f"/api/workspaces/proposals/{prop.proposal_id}/changes/0/approval").status_code
                == 401
            )
            resp = client.post(
                f"/api/workspaces/proposals/{prop.proposal_id}/changes/0/approval",
                headers=_bearer(),
            )
            assert resp.status_code == 201
            assert resp.json()["tool_name"] == WORKSPACE_APPLY_TOOL_NAME
            assert resp.json()["status"] == "pending"

            # Verify no apply/execute endpoint exists
            assert client.post(f"/api/workspaces/proposals/{prop.proposal_id}/apply", headers=_bearer()).status_code == 404
            assert _sha256(app_file) == orig_hash


def test_m731_atomic_concurrent_duplicates_beyond_200_and_inactive_states(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from datetime import datetime, timedelta, timezone
    from app.core.database import connect

    db_path = tmp_path / "m731-dup.db"
    initialize_database(db_path)
    root = tmp_path / "proj"
    root.mkdir()
    app_file = root / "app.py"
    app_file.write_text("x = 1\n", encoding="utf-8", newline="\n")
    orig_hash = _sha256(app_file)

    ws_svc = WorkspaceService(db_path=db_path)
    ws = ws_svc.add_workspace(str(root))
    prop_svc = ProposalService(db_path=db_path, workspace_service=ws_svc)
    approval_svc = ApprovalService(build_default_registry(), db_path=db_path)
    audit_svc = AuditService(db_path=db_path)
    settings = Settings(ghost_default_provider="local", ollama_model="qwen2.5:3b")

    reply = _plan_json(
        [{"path": "app.py", "operation": "modify", "explanation": "Edit", "proposed_content": "x = 2\n"}]
    )
    with patch("app.tools.proposals.ModelRouter.generate", new=AsyncMock(return_value=(reply, "local"))):
        prop = asyncio.run(
            prop_svc.generate_proposal(
                workspace_id=ws.workspace_id,
                objective="Edit x",
                selected_files=["app.py"],
                settings=settings,
                provider="local",
            )
        )
    prop_svc.accept_proposal(prop.proposal_id)

    # 1. Two concurrent requests must yield strictly 1 success & 1 ApprovalDuplicateError
    def _attempt(_: int):
        try:
            return ("ok", prop_svc.request_change_approval(
                proposal_id=prop.proposal_id,
                change_index=0,
                approval_service=approval_svc,
                context=_ctx(),
            ))
        except ApprovalDuplicateError:
            return ("dup", None)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(_attempt, (1, 2)))
    oks = [r[1] for r in results if r[0] == "ok"]
    dups = [r for r in results if r[0] == "dup"]
    assert len(oks) == 1 and len(dups) == 1
    first = oks[0]
    assert first is not None
    assert len(audit_svc.list_events(event_type=AuditEventType.APPROVAL_REQUESTED)) == 1

    # 2. Approved status still blocks duplicate
    approval_svc.approve(first.approval_id)
    with pytest.raises(ApprovalDuplicateError):
        prop_svc.request_change_approval(
            proposal_id=prop.proposal_id,
            change_index=0,
            approval_service=approval_svc,
            context=_ctx(),
        )

    # 3. Duplicate older than newest 200 rows is STILL detected
    with connect(db_path) as db:
        for i in range(205):
            db.execute(
                """INSERT INTO tool_approvals (
                    approval_id, tool_name, tool_version, tool_description,
                    risk_level, required_scopes_json, principal_id, session_id,
                    canonical_arguments_json, action_digest, status, created_at, expires_at
                ) VALUES (?, 'other.tool', '1.0.0', 'filler', 'reversible_write',
                    '[]', 'local_user', 'sess-m73', '{}', ?, 'denied',
                    '2099-01-01T00:00:00Z', '2099-01-01T00:05:00Z')""",
                (f"filler-{i}", f"{i:064x}"),
            )
    with pytest.raises(ApprovalDuplicateError):
        prop_svc.request_change_approval(
            proposal_id=prop.proposal_id,
            change_index=0,
            approval_service=approval_svc,
            context=_ctx(),
        )

    # 4. Revoked / denied / consumed / expired do NOT block a new request
    approval_svc.revoke(first.approval_id)
    second = prop_svc.request_change_approval(
        proposal_id=prop.proposal_id,
        change_index=0,
        approval_service=approval_svc,
        context=_ctx(),
    )
    approval_svc.deny(second.approval_id)
    third = prop_svc.request_change_approval(
        proposal_id=prop.proposal_id,
        change_index=0,
        approval_service=approval_svc,
        context=_ctx(),
    )
    approval_svc.approve(third.approval_id)
    consumed = approval_svc.consume_approved_action(
        approval_id=third.approval_id,
        expected_action_digest=third.action_digest,
        principal_id="local_user",
        session_id="sess-m73",
    )
    assert consumed.ok is True
    fourth = prop_svc.request_change_approval(
        proposal_id=prop.proposal_id,
        change_index=0,
        approval_service=approval_svc,
        context=_ctx(),
        ttl_seconds=10,
    )
    # Force expiration via future clock check inside create_approval_request
    future = datetime.now(timezone.utc) + timedelta(seconds=60)
    with patch("app.tools.approvals.utc_now", return_value=future):
        fifth = prop_svc.request_change_approval(
            proposal_id=prop.proposal_id,
            change_index=0,
            approval_service=approval_svc,
            context=_ctx(),
        )
    assert fifth.approval_id != fourth.approval_id
    assert _sha256(app_file) == orig_hash


def test_m731_requires_valid_stored_proposed_sha256(tmp_path: Path) -> None:
    from app.core.database import connect

    db_path = tmp_path / "m731-hash.db"
    initialize_database(db_path)
    root = tmp_path / "proj"
    root.mkdir()
    app_file = root / "app.py"
    app_file.write_text("x = 1\n", encoding="utf-8", newline="\n")

    ws_svc = WorkspaceService(db_path=db_path)
    ws = ws_svc.add_workspace(str(root))
    prop_svc = ProposalService(db_path=db_path, workspace_service=ws_svc)
    approval_svc = ApprovalService(build_default_registry(), db_path=db_path)
    settings = Settings(ghost_default_provider="local", ollama_model="qwen2.5:3b")

    reply = _plan_json(
        [{"path": "app.py", "operation": "modify", "explanation": "Edit", "proposed_content": "x = 2\n"}]
    )
    with patch("app.tools.proposals.ModelRouter.generate", new=AsyncMock(return_value=(reply, "local"))):
        prop = asyncio.run(
            prop_svc.generate_proposal(
                workspace_id=ws.workspace_id,
                objective="Edit x",
                selected_files=["app.py"],
                settings=settings,
                provider="local",
            )
        )
    prop_svc.accept_proposal(prop.proposal_id)

    for bad_hash in (None, "not-a-sha256", "A" * 64, "0" * 64):
        mutated_plan = json.loads(json.dumps(prop.plan))
        if bad_hash is None:
            mutated_plan["changes"][0].pop("proposed_sha256", None)
        else:
            mutated_plan["changes"][0]["proposed_sha256"] = bad_hash
        with connect(db_path) as db:
            db.execute(
                "UPDATE workspace_proposals SET plan_json = ? WHERE proposal_id = ?",
                (json.dumps(mutated_plan), prop.proposal_id),
            )
        with pytest.raises(ProposalValidationError):
            prop_svc.request_change_approval(
                proposal_id=prop.proposal_id,
                change_index=0,
                approval_service=approval_svc,
                context=_ctx(),
            )
