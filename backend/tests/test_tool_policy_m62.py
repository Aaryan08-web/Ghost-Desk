"""Security and regression tests for GHOST M6.2 deny-by-default policy gateway."""

from __future__ import annotations

import json
from pydantic import Field, ValidationError, field_validator
import pytest

from app.tools import (
    PermissionScope,
    PolicyContext,
    PolicyDecisionStatus,
    PolicyGateway,
    PolicyReasonCode,
    PolicyRules,
    ToolArgumentModel,
    ToolDefinition,
    ToolRegistry,
    ToolRiskLevel,
    ValidatedToolCall,
    build_default_registry,
)


class _ReadArgs(ToolArgumentModel):
    path: str = Field(min_length=1, max_length=128)


class _SecretArgs(ToolArgumentModel):
    token: str

    @field_validator("token")
    @classmethod
    def _reject(cls, value: str) -> str:
        raise ValueError(f"Bad token: {value}")


def _make_tool(
    name: str,
    risk_level: ToolRiskLevel,
    scopes: frozenset[PermissionScope],
    *,
    enabled: bool = True,
    input_model: type[ToolArgumentModel] = _ReadArgs,
) -> ToolDefinition:
    return ToolDefinition(
        name=name,
        version="1.0.0",
        description=f"Test contract for {name}.",
        risk_level=risk_level,
        required_scopes=scopes,
        input_model=input_model,
        enabled=enabled,
    )


def _sample_registry() -> ToolRegistry:
    return ToolRegistry.from_definitions(
        [
            _make_tool("fs.read", ToolRiskLevel.READ_ONLY, frozenset({PermissionScope.FILESYSTEM_READ})),
            _make_tool("fs.write", ToolRiskLevel.REVERSIBLE_WRITE, frozenset({PermissionScope.FILESYSTEM_WRITE})),
            _make_tool("mail.send", ToolRiskLevel.EXTERNAL_SIDE_EFFECT, frozenset({PermissionScope.EMAIL_SEND})),
            _make_tool("fs.delete", ToolRiskLevel.DESTRUCTIVE, frozenset({PermissionScope.FILESYSTEM_WRITE})),
            _make_tool("fs.disabled", ToolRiskLevel.READ_ONLY, frozenset({PermissionScope.FILESYSTEM_READ}), enabled=False),
            _make_tool("auth.secret", ToolRiskLevel.READ_ONLY, frozenset({PermissionScope.SYSTEM_DIAGNOSTICS}), input_model=_SecretArgs),
        ]
    )


def _ctx(
    scopes: frozenset[PermissionScope] = frozenset(),
    rules: PolicyRules | None = None,
) -> PolicyContext:
    return PolicyContext(
        principal_id="local_user",
        session_id="sess-1",
        granted_scopes=scopes,
        rules=rules if rules is not None else PolicyRules.default_ghost_policy(),
    )


def test_deny_by_default_empty_registry_unknown_disabled_and_missing_context() -> None:
    empty_gateway = PolicyGateway(build_default_registry())
    all_scopes = frozenset(PermissionScope)
    ctx = _ctx(all_scopes, PolicyRules.default_ghost_policy())

    # Empty/default registry denies everything
    d_empty = empty_gateway.evaluate("fs.read", {"path": "README.md"}, ctx)
    assert d_empty.status is PolicyDecisionStatus.DENY
    assert d_empty.reason_code is PolicyReasonCode.UNKNOWN_TOOL
    assert d_empty.validated_call is None

    gateway = PolicyGateway(_sample_registry())

    # Invalid / unknown tool identifier
    d_bad = gateway.evaluate("BAD NAME!", {"path": "README.md"}, ctx)
    assert d_bad.status is PolicyDecisionStatus.DENY
    assert d_bad.reason_code is PolicyReasonCode.UNKNOWN_TOOL
    assert d_bad.tool_name is None

    d_unknown = gateway.evaluate("missing.tool", {"path": "README.md"}, ctx)
    assert d_unknown.status is PolicyDecisionStatus.DENY
    assert d_unknown.reason_code is PolicyReasonCode.UNKNOWN_TOOL

    # Disabled tool denied even with all scopes granted
    d_disabled = gateway.evaluate("fs.disabled", {"path": "README.md"}, ctx)
    assert d_disabled.status is PolicyDecisionStatus.DENY
    assert d_disabled.reason_code is PolicyReasonCode.TOOL_DISABLED
    assert d_disabled.tool_name == "fs.disabled"
    assert d_disabled.validated_call is None

    # Missing authorization context denied
    d_no_ctx = gateway.evaluate("fs.read", {"path": "README.md"}, None)
    assert d_no_ctx.status is PolicyDecisionStatus.DENY
    assert d_no_ctx.reason_code is PolicyReasonCode.MISSING_AUTHORIZATION_CONTEXT
    assert d_no_ctx.validated_call is None

    # Default PolicyContext denies all risk levels (no matching policy)
    default_ctx = PolicyContext(
        principal_id="local_user",
        session_id="sess-2",
        granted_scopes=frozenset({PermissionScope.FILESYSTEM_READ}),
    )
    d_no_rule = gateway.evaluate("fs.read", {"path": "README.md"}, default_ctx)
    assert d_no_rule.status is PolicyDecisionStatus.DENY
    assert d_no_rule.reason_code is PolicyReasonCode.NO_MATCHING_POLICY
    assert d_no_rule.validated_call is None


def test_argument_validation_and_secret_redaction_in_decisions() -> None:
    gateway = PolicyGateway(_sample_registry())
    ctx = _ctx(frozenset({PermissionScope.FILESYSTEM_READ, PermissionScope.SYSTEM_DIAGNOSTICS}))

    # Missing required field
    d_missing = gateway.evaluate("fs.read", {}, ctx)
    assert d_missing.status is PolicyDecisionStatus.DENY
    assert d_missing.reason_code is PolicyReasonCode.INVALID_ARGUMENTS
    assert any(e.type == "missing" for e in d_missing.validation_errors)

    # Extra / smuggled fields rejected
    d_extra = gateway.evaluate(
        "fs.read",
        {"path": "README.md", "risk_level": "read_only", "granted_scopes": ["filesystem.read"]},
        ctx,
    )
    assert d_extra.status is PolicyDecisionStatus.DENY
    assert d_extra.reason_code is PolicyReasonCode.INVALID_ARGUMENTS
    assert any(e.type == "extra_forbidden" for e in d_extra.validation_errors)

    # Wrong type / non-dict envelope
    assert gateway.evaluate("fs.read", {"path": 123}, ctx).reason_code is PolicyReasonCode.INVALID_ARGUMENTS
    assert gateway.evaluate("fs.read", ["not", "dict"], ctx).reason_code is PolicyReasonCode.INVALID_ARGUMENTS

    # Secret value never appears in decision message, errors, or JSON export
    secret = "sk-policy-secret-never-leak-77777"
    d_secret = gateway.evaluate("auth.secret", {"token": secret}, ctx)
    assert d_secret.status is PolicyDecisionStatus.DENY
    assert d_secret.reason_code is PolicyReasonCode.INVALID_ARGUMENTS
    assert secret not in d_secret.message
    assert secret not in json.dumps(d_secret.to_dict())


def test_permission_scope_enforcement_and_no_model_grants() -> None:
    gateway = PolicyGateway(_sample_registry())

    # Missing scope -> DENY with exact missing_scopes
    d_missing = gateway.evaluate(
        "fs.read",
        {"path": "README.md"},
        _ctx(frozenset({PermissionScope.EMAIL_READ})),
    )
    assert d_missing.status is PolicyDecisionStatus.DENY
    assert d_missing.reason_code is PolicyReasonCode.MISSING_PERMISSION_SCOPE
    assert d_missing.required_scopes == (PermissionScope.FILESYSTEM_READ,)
    assert d_missing.missing_scopes == (PermissionScope.FILESYSTEM_READ,)
    assert d_missing.validated_call is None

    # Complete trusted scope satisfies check for read_only under default_ghost_policy
    d_allow = gateway.evaluate(
        "fs.read",
        {"path": "README.md"},
        _ctx(frozenset({PermissionScope.FILESYSTEM_READ})),
    )
    assert d_allow.status is PolicyDecisionStatus.ALLOW
    assert d_allow.reason_code is PolicyReasonCode.POLICY_ALLOWED
    assert d_allow.validated_call is not None
    assert d_allow.validated_call.canonical_arguments_json == '{"path":"README.md"}'

    # Arbitrary non-enum scope strings rejected on PolicyContext
    with pytest.raises(ValidationError):
        PolicyContext(
            principal_id="model",
            session_id="sess-x",
            granted_scopes=frozenset({"filesystem.read"}),  # type: ignore[arg-type]
        )


def test_risk_policy_evaluation_and_approval_required() -> None:
    gateway = PolicyGateway(_sample_registry())
    all_scopes = frozenset(PermissionScope)
    ctx = _ctx(all_scopes, PolicyRules.default_ghost_policy())

    # read_only -> ALLOW (decision only)
    assert gateway.evaluate("fs.read", {"path": "README.md"}, ctx).status is PolicyDecisionStatus.ALLOW

    # Higher-risk operations require approval even when all scopes are granted
    for tool_name, expected_risk in (
        ("fs.write", ToolRiskLevel.REVERSIBLE_WRITE),
        ("mail.send", ToolRiskLevel.EXTERNAL_SIDE_EFFECT),
        ("fs.delete", ToolRiskLevel.DESTRUCTIVE),
    ):
        decision = gateway.evaluate(tool_name, {"path": "file.txt"}, ctx)
        assert decision.status is PolicyDecisionStatus.REQUIRE_APPROVAL
        assert decision.reason_code is PolicyReasonCode.APPROVAL_REQUIRED
        assert decision.risk_level is expected_risk
        assert decision.validated_call is not None

    # Explicit deny rule produces RISK_LEVEL_DENIED
    deny_rules = PolicyRules(
        allow_risk_levels=frozenset({ToolRiskLevel.READ_ONLY}),
        denied_risk_levels=frozenset({ToolRiskLevel.DESTRUCTIVE}),
    )
    d_denied = gateway.evaluate("fs.delete", {"path": "file.txt"}, _ctx(all_scopes, deny_rules))
    assert d_denied.status is PolicyDecisionStatus.DENY
    assert d_denied.reason_code is PolicyReasonCode.RISK_LEVEL_DENIED

    # Overlapping policy outcome sets rejected
    with pytest.raises(ValidationError):
        PolicyRules(
            allow_risk_levels=frozenset({ToolRiskLevel.READ_ONLY}),
            approval_required_risk_levels=frozenset({ToolRiskLevel.READ_ONLY}),
        )


def test_forged_validated_call_cannot_bypass_gateway() -> None:
    gateway = PolicyGateway(_sample_registry())
    ctx = _ctx(frozenset({PermissionScope.FILESYSTEM_READ}), PolicyRules.default_ghost_policy())

    # Caller constructs a forged ValidatedToolCall claiming read_only & no scopes
    forged = ValidatedToolCall(
        name="fs.delete",
        version="1.0.0",
        risk_level=ToolRiskLevel.READ_ONLY,
        required_scopes=(),
        canonical_arguments_json='{"path":"important.txt"}',
    )

    # Passing the forged object as tool_name or raw_arguments must be denied
    assert gateway.evaluate(forged, {"path": "important.txt"}, ctx).status is PolicyDecisionStatus.DENY
    assert gateway.evaluate("fs.delete", forged, ctx).status is PolicyDecisionStatus.DENY
    assert gateway.evaluate("fs.read", forged, ctx).status is PolicyDecisionStatus.DENY

    # Gateway exposes no execution methods
    for forbidden in ("execute", "run", "call", "invoke", "dispatch"):
        assert not hasattr(gateway, forbidden)


def test_policy_decision_validation_errors_are_deeply_immutable() -> None:
    gateway = PolicyGateway(_sample_registry())
    ctx = _ctx(frozenset({PermissionScope.FILESYSTEM_READ}))

    decision = gateway.evaluate("fs.read", {}, ctx)
    assert decision.reason_code is PolicyReasonCode.INVALID_ARGUMENTS
    assert len(decision.validation_errors) == 1

    err_entry = decision.validation_errors[0]
    assert isinstance(err_entry.loc, tuple)

    # Error entry fields and nested loc tuple cannot be mutated.
    with pytest.raises(ValidationError):
        err_entry.type = "tampered"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        err_entry.msg = "tampered"  # type: ignore[misc]
    with pytest.raises(TypeError):
        err_entry.loc[0] = "tampered"  # type: ignore[index]

    # Mutating to_dict() copy must not affect the decision or subsequent exports.
    exported_one = decision.to_dict()
    exported_one["validation_errors"][0]["type"] = "tampered"
    exported_one["validation_errors"][0]["loc"].append("extra")
    exported_two = decision.to_dict()
    assert exported_two["validation_errors"][0]["type"] == "missing"
    assert exported_two["validation_errors"][0]["loc"] == ["path"]
    assert json.loads(json.dumps(exported_two)) == exported_two


def test_policy_gateway_requires_frozen_registry() -> None:
    # Mutable registry must be rejected.
    mutable_reg = ToolRegistry()
    mutable_reg.register(
        _make_tool("fs.read", ToolRiskLevel.READ_ONLY, frozenset({PermissionScope.FILESYSTEM_READ}))
    )
    assert mutable_reg.is_frozen is False
    with pytest.raises(ValueError, match="frozen"):
        PolicyGateway(mutable_reg)

    # Non-registry objects must be rejected.
    with pytest.raises(TypeError):
        PolicyGateway({})  # type: ignore[arg-type]

    # Explicitly frozen registry and default empty registry succeed.
    mutable_reg.freeze()
    assert mutable_reg.is_frozen is True
    gw = PolicyGateway(mutable_reg)
    assert gw.evaluate("fs.read", {"path": "README.md"}, _ctx(frozenset({PermissionScope.FILESYSTEM_READ}))).status is PolicyDecisionStatus.ALLOW

    default_gw = PolicyGateway(build_default_registry())
    assert default_gw.evaluate("fs.read", {"path": "README.md"}, _ctx(frozenset(PermissionScope))).status is PolicyDecisionStatus.DENY
