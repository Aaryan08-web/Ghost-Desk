"""Deny-by-default policy gateway and authorization decisions for GHOST (M6.2).

Evaluates proposed tool calls against trusted application policy and the
immutable ``ToolRegistry``.

IMPORTANT: This module produces authorization decisions ONLY. An ``ALLOW``
decision never invokes or executes a tool handler. Exact-action approvals
(M6.3), audit logs, emergency stop, and concrete tools are separate stages.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.tools.contracts import (
    TOOL_NAME_RE,
    PermissionScope,
    ToolArgumentValidationError,
    ToolDisabledError,
    ToolRiskLevel,
    UnknownToolError,
    ValidatedToolCall,
)
from app.tools.registry import ToolRegistry

MAX_CONTEXT_ID_LENGTH = 128


class PolicyDecisionStatus(str, Enum):
    """Outcome of a policy evaluation (never triggers execution by itself)."""

    DENY = "deny"
    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"


class PolicyReasonCode(str, Enum):
    """Stable machine-readable reason codes for policy decisions."""

    UNKNOWN_TOOL = "unknown_tool"
    TOOL_DISABLED = "tool_disabled"
    INVALID_ARGUMENTS = "invalid_arguments"
    MISSING_AUTHORIZATION_CONTEXT = "missing_authorization_context"
    MISSING_PERMISSION_SCOPE = "missing_permission_scope"
    RISK_LEVEL_DENIED = "risk_level_denied"
    NO_MATCHING_POLICY = "no_matching_policy"
    APPROVAL_REQUIRED = "approval_required"
    POLICY_ALLOWED = "policy_allowed"


class RiskPolicyOutcome(str, Enum):
    """Trusted policy rule outcome for a recognized ``ToolRiskLevel``."""

    DENY = "deny"
    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"


class PolicyRules(BaseModel):
    """Immutable trusted policy rules controlling risk-level decisions.

    Any ``ToolRiskLevel`` not explicitly listed in ``allow_risk_levels`` or
    ``approval_required_risk_levels`` is denied by default.
    """

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    allow_risk_levels: frozenset[ToolRiskLevel] = Field(default_factory=frozenset)
    approval_required_risk_levels: frozenset[ToolRiskLevel] = Field(default_factory=frozenset)
    denied_risk_levels: frozenset[ToolRiskLevel] = Field(default_factory=frozenset)

    @field_validator("allow_risk_levels", "approval_required_risk_levels", "denied_risk_levels")
    @classmethod
    def _validate_risk_levels(cls, value: frozenset[ToolRiskLevel]) -> frozenset[ToolRiskLevel]:
        validated: set[ToolRiskLevel] = set()
        for level in value:
            if not isinstance(level, ToolRiskLevel):
                raise ValueError("Policy rules must use ToolRiskLevel enum values.")
            validated.add(level)
        return frozenset(validated)

    @model_validator(mode="after")
    def _reject_overlapping_rules(self) -> PolicyRules:
        if (
            (self.allow_risk_levels & self.approval_required_risk_levels)
            or (self.allow_risk_levels & self.denied_risk_levels)
            or (self.approval_required_risk_levels & self.denied_risk_levels)
        ):
            raise ValueError("Risk levels cannot appear in multiple policy outcome sets.")
        return self

    @classmethod
    def default_deny_all(cls) -> PolicyRules:
        """Return policy rules that deny every risk level."""
        return cls()

    @classmethod
    def default_ghost_policy(cls) -> PolicyRules:
        """Return GHOST's default conservative policy rules.

        - ``read_only`` may be allowed only when required trusted scopes are granted.
        - ``reversible_write``, ``external_side_effect``, and ``destructive``
          always require explicit future approval (M6.3) even when scopes match.
        """
        return cls(
            allow_risk_levels=frozenset({ToolRiskLevel.READ_ONLY}),
            approval_required_risk_levels=frozenset(
                {
                    ToolRiskLevel.REVERSIBLE_WRITE,
                    ToolRiskLevel.EXTERNAL_SIDE_EFFECT,
                    ToolRiskLevel.DESTRUCTIVE,
                }
            ),
        )

    def outcome_for(self, risk_level: object) -> RiskPolicyOutcome | None:
        """Return the explicit outcome for ``risk_level``, or ``None`` if unmatched."""
        if not isinstance(risk_level, ToolRiskLevel):
            return None
        if risk_level in self.denied_risk_levels:
            return RiskPolicyOutcome.DENY
        if risk_level in self.approval_required_risk_levels:
            return RiskPolicyOutcome.REQUIRE_APPROVAL
        if risk_level in self.allow_risk_levels:
            return RiskPolicyOutcome.ALLOW
        return None


class PolicyContext(BaseModel):
    """Immutable, application-supplied authorization context.

    Permission grants and policy rules must come strictly from trusted
    application code — never from the language model or tool arguments.
    """

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    principal_id: str = Field(min_length=1, max_length=MAX_CONTEXT_ID_LENGTH)
    session_id: str = Field(min_length=1, max_length=MAX_CONTEXT_ID_LENGTH)
    granted_scopes: frozenset[PermissionScope] = Field(default_factory=frozenset)
    rules: PolicyRules = Field(default_factory=PolicyRules.default_deny_all)

    @field_validator("principal_id", "session_id")
    @classmethod
    def _validate_identifier(cls, value: str) -> str:
        if not isinstance(value, str):
            raise ValueError("Context identifier must be a string.")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Context identifier must not be blank.")
        return cleaned

    @field_validator("granted_scopes")
    @classmethod
    def _validate_scopes(cls, value: frozenset[PermissionScope]) -> frozenset[PermissionScope]:
        validated: set[PermissionScope] = set()
        for scope in value:
            if not isinstance(scope, PermissionScope):
                raise ValueError("Granted scopes must be PermissionScope enum values.")
            validated.add(scope)
        return frozenset(validated)


class PolicyValidationError(BaseModel):
    """Immutable sanitized validation error entry stored in ``PolicyDecision``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    type: str
    loc: tuple[str | int, ...] = ()
    msg: str

    @field_validator("loc")
    @classmethod
    def _validate_loc(cls, value: tuple[str | int, ...]) -> tuple[str | int, ...]:
        cleaned: list[str | int] = []
        for item in value:
            if isinstance(item, bool) or not isinstance(item, (str, int)):
                cleaned.append("?")
            else:
                cleaned.append(item)
        return tuple(cleaned)

    def to_dict(self) -> dict[str, Any]:
        """Return a fresh, JSON-compatible copy of this error entry."""
        return {
            "type": self.type,
            "loc": list(self.loc),
            "msg": self.msg,
        }


class PolicyDecision(BaseModel):
    """Immutable structured authorization decision for a proposed tool call.

    ``status == ALLOW`` indicates policy authorization only; it does not invoke
    or execute any tool handler. All nested fields (including
    ``validation_errors`` and ``validated_call``) are deeply immutable.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: PolicyDecisionStatus
    reason_code: PolicyReasonCode
    message: str
    tool_name: str | None = None
    tool_version: str | None = None
    risk_level: ToolRiskLevel | None = None
    required_scopes: tuple[PermissionScope, ...] = ()
    missing_scopes: tuple[PermissionScope, ...] = ()
    validated_call: ValidatedToolCall | None = None
    validation_errors: tuple[PolicyValidationError, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return a fresh, JSON-serializable representation of this decision."""
        return {
            "status": self.status.value,
            "reason_code": self.reason_code.value,
            "message": self.message,
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "risk_level": self.risk_level.value if self.risk_level is not None else None,
            "required_scopes": [scope.value for scope in self.required_scopes],
            "missing_scopes": [scope.value for scope in self.missing_scopes],
            "canonical_arguments_json": (
                self.validated_call.canonical_arguments_json
                if self.validated_call is not None
                else None
            ),
            "validation_errors": [err.to_dict() for err in self.validation_errors],
        }


class PolicyGateway:
    """Deny-by-default authorization gateway over a trusted, frozen ``ToolRegistry``.

    Always performs registry lookup and raw argument validation itself. Never
    accepts caller-supplied ``ValidatedToolCall`` objects, model-supplied risk
    levels, or model-supplied permission scopes. Never executes tools.
    """

    def __init__(self, registry: ToolRegistry) -> None:
        if not isinstance(registry, ToolRegistry):
            raise TypeError("PolicyGateway requires a trusted ToolRegistry instance.")
        if not registry.is_frozen:
            raise ValueError("PolicyGateway requires a frozen ToolRegistry.")
        self._registry = registry

    @property
    def registry(self) -> ToolRegistry:
        """Read-only reference to the trusted frozen registry backing this gateway."""
        return self._registry

    def evaluate(
        self,
        tool_name: object,
        raw_arguments: object,
        context: PolicyContext | None,
    ) -> PolicyDecision:
        """Evaluate a proposed tool name and raw arguments against policy.

        Evaluation order:
          1. Validate proposed tool identifier.
          2. Confirm tool exists in the trusted registry.
          3. Confirm tool is enabled.
          4. Validate raw argument envelope and schema via the registry.
          5. Retrieve risk level and required scopes from trusted registry metadata.
          6. Verify trusted authorization context and required permission scopes.
          7. Evaluate risk level against explicit trusted policy rules.
          8. Return an immutable structured ``PolicyDecision`` (no execution).
        """
        # 1. Validate proposed tool identifier strictly.
        if not isinstance(tool_name, str) or not TOOL_NAME_RE.match(tool_name):
            return PolicyDecision(
                status=PolicyDecisionStatus.DENY,
                reason_code=PolicyReasonCode.UNKNOWN_TOOL,
                message="Proposed tool name is invalid or not registered.",
            )

        # 2. Look up tool in the trusted registry.
        try:
            definition = self._registry.get(tool_name)
        except UnknownToolError:
            return PolicyDecision(
                status=PolicyDecisionStatus.DENY,
                reason_code=PolicyReasonCode.UNKNOWN_TOOL,
                message="Proposed tool is not registered.",
            )

        required_scopes = tuple(sorted(definition.required_scopes, key=lambda s: s.value))

        # 3. Ensure tool is enabled by trusted configuration.
        if not definition.enabled:
            return PolicyDecision(
                status=PolicyDecisionStatus.DENY,
                reason_code=PolicyReasonCode.TOOL_DISABLED,
                message="Proposed tool is currently disabled.",
                tool_name=definition.name,
                tool_version=definition.version,
                risk_level=definition.risk_level,
                required_scopes=required_scopes,
            )

        # 4. Validate raw arguments via the registry (never trust caller ValidatedToolCall).
        try:
            validated_call = self._registry.validate_arguments(
                definition.name,
                raw_arguments,
                require_enabled=True,
            )
        except ToolDisabledError:
            return PolicyDecision(
                status=PolicyDecisionStatus.DENY,
                reason_code=PolicyReasonCode.TOOL_DISABLED,
                message="Proposed tool is currently disabled.",
                tool_name=definition.name,
                tool_version=definition.version,
                risk_level=definition.risk_level,
                required_scopes=required_scopes,
            )
        except UnknownToolError:
            return PolicyDecision(
                status=PolicyDecisionStatus.DENY,
                reason_code=PolicyReasonCode.UNKNOWN_TOOL,
                message="Proposed tool is not registered.",
            )
        except ToolArgumentValidationError as exc:
            immutable_errors = tuple(
                PolicyValidationError(
                    type=str(err.get("type", "validation_error")),
                    loc=tuple(err.get("loc", ())),
                    msg=str(err.get("msg", "Invalid argument value.")),
                )
                for err in exc.errors
            )
            return PolicyDecision(
                status=PolicyDecisionStatus.DENY,
                reason_code=PolicyReasonCode.INVALID_ARGUMENTS,
                message="Proposed tool arguments failed strict validation.",
                tool_name=definition.name,
                tool_version=definition.version,
                risk_level=definition.risk_level,
                required_scopes=required_scopes,
                validation_errors=immutable_errors,
            )

        # 5. Use trusted metadata from the registry-produced ValidatedToolCall.
        trusted_risk = validated_call.risk_level
        trusted_scopes = validated_call.required_scopes

        # 6. Verify trusted authorization context exists and is valid.
        if not isinstance(context, PolicyContext):
            return PolicyDecision(
                status=PolicyDecisionStatus.DENY,
                reason_code=PolicyReasonCode.MISSING_AUTHORIZATION_CONTEXT,
                message="A valid trusted authorization context is required.",
                tool_name=validated_call.name,
                tool_version=validated_call.version,
                risk_level=trusted_risk,
                required_scopes=trusted_scopes,
            )

        # Compare required scopes against trusted granted scopes.
        missing_scopes = tuple(
            scope for scope in trusted_scopes if scope not in context.granted_scopes
        )
        if missing_scopes:
            return PolicyDecision(
                status=PolicyDecisionStatus.DENY,
                reason_code=PolicyReasonCode.MISSING_PERMISSION_SCOPE,
                message="Required permission scope is not granted.",
                tool_name=validated_call.name,
                tool_version=validated_call.version,
                risk_level=trusted_risk,
                required_scopes=trusted_scopes,
                missing_scopes=missing_scopes,
            )

        # 7. Evaluate risk classification against explicit trusted policy rules.
        outcome = context.rules.outcome_for(trusted_risk)
        if outcome is None:
            return PolicyDecision(
                status=PolicyDecisionStatus.DENY,
                reason_code=PolicyReasonCode.NO_MATCHING_POLICY,
                message="No explicit policy rule permits this tool call.",
                tool_name=validated_call.name,
                tool_version=validated_call.version,
                risk_level=trusted_risk,
                required_scopes=trusted_scopes,
            )
        if outcome is RiskPolicyOutcome.DENY:
            return PolicyDecision(
                status=PolicyDecisionStatus.DENY,
                reason_code=PolicyReasonCode.RISK_LEVEL_DENIED,
                message="Tool risk level is denied by policy.",
                tool_name=validated_call.name,
                tool_version=validated_call.version,
                risk_level=trusted_risk,
                required_scopes=trusted_scopes,
            )
        if outcome is RiskPolicyOutcome.REQUIRE_APPROVAL:
            return PolicyDecision(
                status=PolicyDecisionStatus.REQUIRE_APPROVAL,
                reason_code=PolicyReasonCode.APPROVAL_REQUIRED,
                message="Explicit approval is required before this action can proceed.",
                tool_name=validated_call.name,
                tool_version=validated_call.version,
                risk_level=trusted_risk,
                required_scopes=trusted_scopes,
                validated_call=validated_call,
            )

        # 8. Return ALLOW as a policy decision only (never executes any tool).
        return PolicyDecision(
            status=PolicyDecisionStatus.ALLOW,
            reason_code=PolicyReasonCode.POLICY_ALLOWED,
            message="Allowed by policy (decision only; no execution performed).",
            tool_name=validated_call.name,
            tool_version=validated_call.version,
            risk_level=trusted_risk,
            required_scopes=trusted_scopes,
            validated_call=validated_call,
        )
