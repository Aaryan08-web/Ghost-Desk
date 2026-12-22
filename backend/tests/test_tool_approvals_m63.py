"""Security and regression tests for GHOST M6.3 exact-action approvals."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from pydantic import Field
import pytest

from app.core.database import (
    connect,
    get_schema_version,
    initialize_database,
    run_migrations,
    MIGRATIONS,
)
from app.main import app
from app.tools import (
    MAX_APPROVAL_TTL_SECONDS,
    ApprovalNotFoundError,
    ApprovalPolicyRejectedError,
    ApprovalService,
    ApprovalStatus,
    ApprovalTransitionError,
    PermissionScope,
    PolicyContext,
    PolicyDecisionStatus,
    PolicyGateway,
    PolicyRules,
    ToolArgumentModel,
    ToolDefinition,
    ToolRegistry,
    ToolRiskLevel,
    ValidatedToolCall,
    compute_action_digest,
)


class _WriteArgs(ToolArgumentModel):
    path: str = Field(min_length=1, max_length=128)
    content: str = Field(min_length=1, max_length=512)


def _registry() -> ToolRegistry:
    return ToolRegistry.from_definitions(
        [
            ToolDefinition(
                name="fs.read",
                version="1.0.0",
                description="Read a file inside an allowlisted workspace.",
                risk_level=ToolRiskLevel.READ_ONLY,
                required_scopes=frozenset({PermissionScope.FILESYSTEM_READ}),
                input_model=_WriteArgs,
            ),
            ToolDefinition(
                name="fs.write",
                version="1.0.0",
                description="Write a reversible file edit inside an allowlisted workspace.",
                risk_level=ToolRiskLevel.REVERSIBLE_WRITE,
                required_scopes=frozenset({PermissionScope.FILESYSTEM_WRITE}),
                input_model=_WriteArgs,
            ),
            ToolDefinition(
                name="fs.disabled",
                version="1.0.0",
                description="Disabled write tool.",
                risk_level=ToolRiskLevel.REVERSIBLE_WRITE,
                required_scopes=frozenset({PermissionScope.FILESYSTEM_WRITE}),
                input_model=_WriteArgs,
                enabled=False,
            ),
        ]
    )


def _ctx(
    scopes: frozenset[PermissionScope] = frozenset({PermissionScope.FILESYSTEM_WRITE}),
    *,
    principal_id: str = "local_user",
    session_id: str = "sess-1",
    rules: PolicyRules | None = None,
) -> PolicyContext:
    return PolicyContext(
        principal_id=principal_id,
        session_id=session_id,
        granted_scopes=scopes,
        rules=rules if rules is not None else PolicyRules.default_ghost_policy(),
    )


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}


def test_creation_requires_approval_policy_outcome(tmp_path: Path) -> None:
    db_path = tmp_path / "m63-create.db"
    initialize_database(db_path)
    reg = _registry()
    svc = ApprovalService(reg, db_path=db_path)
    t0 = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)

    # REQUIRE_APPROVAL creates pending record bound to trusted metadata
    rec = svc.create_approval_request(
        "fs.write",
        {"path": "notes.md", "content": "hello"},
        _ctx(),
        now=t0,
    )
    assert rec.status is ApprovalStatus.PENDING
    assert rec.tool_name == "fs.write"
    assert rec.tool_version == "1.0.0"
    assert rec.risk_level is ToolRiskLevel.REVERSIBLE_WRITE
    assert rec.required_scopes == (PermissionScope.FILESYSTEM_WRITE,)
    assert rec.principal_id == "local_user"
    assert rec.session_id == "sess-1"
    assert rec.expires_at == t0 + timedelta(seconds=300)
    assert len(rec.action_digest) == 64

    # ALLOW does NOT create an approval record
    with pytest.raises(ApprovalPolicyRejectedError) as exc_allow:
        svc.create_approval_request(
            "fs.read",
            {"path": "notes.md", "content": "ignored"},
            _ctx(frozenset({PermissionScope.FILESYSTEM_READ})),
            now=t0,
        )
    assert exc_allow.value.decision.status is PolicyDecisionStatus.ALLOW

    # DENY (missing scope, unknown, disabled, invalid args) cannot create approvals
    with pytest.raises(ApprovalPolicyRejectedError):
        svc.create_approval_request("fs.write", {"path": "a", "content": "b"}, _ctx(frozenset()), now=t0)
    with pytest.raises(ApprovalPolicyRejectedError):
        svc.create_approval_request("missing.tool", {"path": "a", "content": "b"}, _ctx(), now=t0)
    with pytest.raises(ApprovalPolicyRejectedError):
        svc.create_approval_request("fs.disabled", {"path": "a", "content": "b"}, _ctx(), now=t0)
    with pytest.raises(ApprovalPolicyRejectedError):
        svc.create_approval_request("fs.write", {"path": "a"}, _ctx(), now=t0)

    # Forged ValidatedToolCall cannot bypass re-evaluation
    forged = ValidatedToolCall(
        name="fs.write",
        version="1.0.0",
        risk_level=ToolRiskLevel.REVERSIBLE_WRITE,
        required_scopes=(PermissionScope.FILESYSTEM_WRITE,),
        canonical_arguments_json='{"content":"b","path":"a"}',
    )
    with pytest.raises(ApprovalPolicyRejectedError):
        svc.create_approval_request("fs.write", forged, _ctx(), now=t0)


def test_exact_action_digest_changes_on_every_binding_field() -> None:
    base = dict(
        tool_name="fs.write",
        tool_version="1.0.0",
        risk_level=ToolRiskLevel.REVERSIBLE_WRITE,
        required_scopes=(PermissionScope.FILESYSTEM_WRITE,),
        canonical_arguments_json='{"path":"a.txt","content":"hello"}',
        principal_id="local_user",
        session_id="sess-1",
    )
    d_base = compute_action_digest(**base)
    # Key ordering in JSON produces identical canonical digest
    d_reordered = compute_action_digest(
        **{**base, "canonical_arguments_json": '{"content":"hello","path":"a.txt"}'}
    )
    assert d_reordered == d_base

    # Changing any single binding field produces a different digest
    assert compute_action_digest(**{**base, "tool_name": "fs.other"}) != d_base
    assert compute_action_digest(**{**base, "tool_version": "1.0.1"}) != d_base
    assert compute_action_digest(**{**base, "risk_level": ToolRiskLevel.DESTRUCTIVE}) != d_base
    assert (
        compute_action_digest(
            **{**base, "required_scopes": (PermissionScope.PROJECT_MODIFY,)}
        )
        != d_base
    )
    assert (
        compute_action_digest(
            **{**base, "canonical_arguments_json": '{"path":"a.txt","content":"tampered"}'}
        )
        != d_base
    )
    assert compute_action_digest(**{**base, "principal_id": "other_user"}) != d_base
    assert compute_action_digest(**{**base, "session_id": "sess-2"}) != d_base


def test_expiration_policy_and_restart_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "m63-expiry.db"
    initialize_database(db_path)
    reg = _registry()
    svc = ApprovalService(reg, db_path=db_path)
    t0 = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)

    # Reject invalid / unlimited TTL and naive timestamps
    for bad_ttl in (0, -10, MAX_APPROVAL_TTL_SECONDS + 1, True):
        with pytest.raises(ValueError):
            svc.create_approval_request("fs.write", {"path": "a", "content": "b"}, _ctx(), ttl_seconds=bad_ttl, now=t0)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        svc.create_approval_request(
            "fs.write",
            {"path": "a", "content": "b"},
            _ctx(),
            now=datetime(2026, 12, 22, 10, 0),  # naive
        )

    rec = svc.create_approval_request("fs.write", {"path": "a", "content": "b"}, _ctx(), ttl_seconds=60, now=t0)

    # Simulate restart by creating a brand new ApprovalService pointing at the same SQLite DB
    svc_restarted = ApprovalService(reg, db_path=db_path)
    after_expiry = t0 + timedelta(seconds=61)
    assert svc_restarted.get_approval(rec.approval_id, now=after_expiry).status is ApprovalStatus.EXPIRED

    with pytest.raises(ApprovalTransitionError) as exc_info:
        svc_restarted.approve(rec.approval_id, now=after_expiry)
    assert exc_info.value.reason_code == "invalid_status_expired"

    consume_res = svc_restarted.consume_approved_action(
        approval_id=rec.approval_id,
        expected_action_digest=rec.action_digest,
        principal_id="local_user",
        session_id="sess-1",
        now=after_expiry,
    )
    assert consume_res.ok is False
    assert consume_res.reason_code == "invalid_status_expired"


def test_lifecycle_transitions_and_conflicts(tmp_path: Path) -> None:
    db_path = tmp_path / "m63-lifecycle.db"
    initialize_database(db_path)
    svc = ApprovalService(_registry(), db_path=db_path)
    t0 = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)

    # pending -> denied (cannot be approved again)
    r_deny = svc.create_approval_request("fs.write", {"path": "1", "content": "a"}, _ctx(), now=t0)
    assert svc.deny(r_deny.approval_id, now=t0 + timedelta(seconds=1)).status is ApprovalStatus.DENIED
    with pytest.raises(ApprovalTransitionError):
        svc.approve(r_deny.approval_id, now=t0 + timedelta(seconds=2))

    # pending -> revoked
    r_rev_p = svc.create_approval_request("fs.write", {"path": "2", "content": "a"}, _ctx(), now=t0)
    assert svc.revoke(r_rev_p.approval_id, now=t0 + timedelta(seconds=1)).status is ApprovalStatus.REVOKED
    with pytest.raises(ApprovalTransitionError):
        svc.approve(r_rev_p.approval_id, now=t0 + timedelta(seconds=2))

    # pending -> approved -> revoked (cannot be consumed)
    r_rev_a = svc.create_approval_request("fs.write", {"path": "3", "content": "a"}, _ctx(), now=t0)
    assert svc.approve(r_rev_a.approval_id, now=t0 + timedelta(seconds=1)).status is ApprovalStatus.APPROVED
    assert svc.revoke(r_rev_a.approval_id, now=t0 + timedelta(seconds=2)).status is ApprovalStatus.REVOKED
    res = svc.consume_approved_action(
        approval_id=r_rev_a.approval_id,
        expected_action_digest=r_rev_a.action_digest,
        principal_id="local_user",
        session_id="sess-1",
        now=t0 + timedelta(seconds=3),
    )
    assert res.ok is False and res.reason_code == "invalid_status_revoked"

    with pytest.raises(ApprovalNotFoundError):
        svc.get_approval("does-not-exist", now=t0)


def test_single_use_consumption_and_concurrency(tmp_path: Path) -> None:
    db_path = tmp_path / "m63-consume.db"
    initialize_database(db_path)
    svc = ApprovalService(_registry(), db_path=db_path)
    t0 = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)

    rec = svc.create_approval_request("fs.write", {"path": "x", "content": "y"}, _ctx(), now=t0)
    svc.approve(rec.approval_id, now=t0 + timedelta(seconds=1))

    # Wrong digest / principal / session must fail WITHOUT consuming the approval
    bad_digest = svc.consume_approved_action(
        approval_id=rec.approval_id,
        expected_action_digest="0" * 64,
        principal_id="local_user",
        session_id="sess-1",
        now=t0 + timedelta(seconds=2),
    )
    assert bad_digest.ok is False and bad_digest.reason_code == "action_digest_mismatch"

    bad_principal = svc.consume_approved_action(
        approval_id=rec.approval_id,
        expected_action_digest=rec.action_digest,
        principal_id="attacker",
        session_id="sess-1",
        now=t0 + timedelta(seconds=2),
    )
    assert bad_principal.ok is False and bad_principal.reason_code == "context_mismatch"

    bad_session = svc.consume_approved_action(
        approval_id=rec.approval_id,
        expected_action_digest=rec.action_digest,
        principal_id="local_user",
        session_id="other-sess",
        now=t0 + timedelta(seconds=2),
    )
    assert bad_session.ok is False and bad_session.reason_code == "context_mismatch"

    # Approval must still be APPROVED after failed attempts
    assert svc.get_approval(rec.approval_id, now=t0 + timedelta(seconds=3)).status is ApprovalStatus.APPROVED

    # Two concurrent consume attempts must yield strictly ONE success
    def _attempt(_: int):
        return svc.consume_approved_action(
            approval_id=rec.approval_id,
            expected_action_digest=rec.action_digest,
            principal_id="local_user",
            session_id="sess-1",
            now=t0 + timedelta(seconds=4),
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(_attempt, (1, 2)))

    successes = [r for r in results if r.ok]
    failures = [r for r in results if not r.ok]
    assert len(successes) == 1
    assert len(failures) == 1
    assert successes[0].approval is not None
    assert successes[0].approval.status is ApprovalStatus.CONSUMED

    # Cannot approve again after consumption
    with pytest.raises(ApprovalTransitionError):
        svc.approve(rec.approval_id, now=t0 + timedelta(seconds=5))


def test_migration_v3_preserves_existing_data(tmp_path: Path) -> None:
    db_path = tmp_path / "m63-migrate.db"
    # Migrate only up to v2 first
    run_migrations(db_path, migrations=MIGRATIONS[:2])
    with connect(db_path) as db:
        assert get_schema_version(db) == 2
        db.execute("INSERT INTO conversations (id, title) VALUES ('c1', 'Keep me')")
        db.execute("INSERT INTO messages (conversation_id, role, content) VALUES ('c1', 'user', 'hello')")
        db.execute("INSERT INTO app_settings (key, value) VALUES ('default_provider', 'local')")

    # Now migrate to latest (v4 includes v3 tool_approvals + v4 tool_audit_events)
    initialize_database(db_path)
    with connect(db_path) as db:
        assert get_schema_version(db) == MIGRATIONS[-1].version
        assert db.execute("SELECT title FROM conversations WHERE id='c1'").fetchone()[0] == "Keep me"
        assert db.execute("SELECT content FROM messages WHERE conversation_id='c1'").fetchone()[0] == "hello"
        assert db.execute("SELECT value FROM app_settings WHERE key='default_provider'").fetchone()[0] == "local"
        indexes = {
            row[0]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='tool_approvals'"
            ).fetchall()
        }
        assert "idx_tool_approvals_status_expires_at" in indexes
        assert "idx_tool_approvals_action_digest" in indexes


def test_approval_api_auth_boundaries_and_no_privilege_override(tmp_path: Path) -> None:
    db_path = tmp_path / "m63-api.db"
    initialize_database(db_path)
    reg = _registry()
    svc = ApprovalService(reg, db_path=db_path)

    with (
        patch("app.api.routes.get_approval_service", return_value=svc),
        patch("app.api.routes._build_trusted_request_context", return_value=_ctx()),
    ):
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            # Auth required
            assert client.get("/api/approvals").status_code == 401
            assert client.post("/api/approvals/requests", json={"tool_name": "fs.write", "arguments": {"path": "a", "content": "b"}}).status_code == 401

            # Client cannot submit permission grants, risk levels, scopes, or digests
            for bad_field in (
                {"granted_scopes": ["filesystem.write"]},
                {"risk_level": "read_only"},
                {"required_scopes": []},
                {"principal_id": "admin"},
                {"session_id": "forged"},
                {"action_digest": "0" * 64},
            ):
                resp = client.post(
                    "/api/approvals/requests",
                    headers=_bearer(),
                    json={"tool_name": "fs.write", "arguments": {"path": "a", "content": "b"}, **bad_field},
                )
                assert resp.status_code == 422

            # Valid create -> list -> get -> approve
            created = client.post(
                "/api/approvals/requests",
                headers=_bearer(),
                json={"tool_name": "fs.write", "arguments": {"path": "a.txt", "content": "ok"}},
            )
            assert created.status_code == 201
            approval_id = created.json()["approval_id"]
            assert created.json()["status"] == "pending"

            listed = client.get("/api/approvals?status=pending", headers=_bearer())
            assert listed.status_code == 200
            assert len(listed.json()) == 1

            approved = client.post(f"/api/approvals/{approval_id}/approve", headers=_bearer())
            assert approved.status_code == 200
            assert approved.json()["status"] == "approved"

            # No generic PATCH and no consume/execute endpoint
            assert client.patch(f"/api/approvals/{approval_id}", headers=_bearer(), json={"status": "pending"}).status_code == 405
            assert client.post(f"/api/approvals/{approval_id}/consume", headers=_bearer()).status_code == 404
            assert client.post(f"/api/approvals/{approval_id}/execute", headers=_bearer()).status_code == 404


def test_approval_service_requires_same_registry_instance_as_gateway(tmp_path: Path) -> None:
    db_path = tmp_path / "m631-identity.db"
    initialize_database(db_path)

    registry_a = ToolRegistry.from_definitions(
        [
            ToolDefinition(
                name="fs.write",
                version="1.0.0",
                description="Description A (service registry).",
                risk_level=ToolRiskLevel.REVERSIBLE_WRITE,
                required_scopes=frozenset({PermissionScope.FILESYSTEM_WRITE}),
                input_model=_WriteArgs,
            )
        ]
    )
    registry_b = ToolRegistry.from_definitions(
        [
            ToolDefinition(
                name="fs.write",
                version="2.0.0",
                description="Description B (gateway registry).",
                risk_level=ToolRiskLevel.DESTRUCTIVE,
                required_scopes=frozenset({PermissionScope.PROJECT_MODIFY}),
                input_model=_WriteArgs,
            )
        ]
    )

    # Matching registry and gateway succeed.
    matching_gw = PolicyGateway(registry_a)
    svc_ok = ApprovalService(registry_a, gateway=matching_gw, db_path=db_path)
    assert svc_ok is not None

    # Default gateway construction still succeeds.
    svc_default = ApprovalService(registry_a, db_path=db_path)
    assert svc_default is not None

    # Mismatched frozen registries with the same tool name must raise ValueError.
    mismatched_gw = PolicyGateway(registry_b)
    with pytest.raises(ValueError, match="same ToolRegistry"):
        ApprovalService(registry_a, gateway=mismatched_gw, db_path=db_path)

    # No approval records should have been created.
    with connect(db_path) as db:
        assert db.execute("SELECT COUNT(*) FROM tool_approvals").fetchone()[0] == 0
