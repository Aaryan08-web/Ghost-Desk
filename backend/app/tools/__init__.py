"""Structured tool registry and typed contracts for GHOST (M6.1).

This module defines trusted tool metadata contracts, strict argument validation
schemas, and an immutable registry controlled strictly by application code.
It does NOT authorize or perform tool execution.
"""

from app.tools.approvals import (
    ACTION_DIGEST_VERSION,
    DEFAULT_APPROVAL_TTL_SECONDS,
    MAX_APPROVAL_TTL_SECONDS,
    ApprovalConsumeResult,
    ApprovalError,
    ApprovalNotFoundError,
    ApprovalPolicyRejectedError,
    ApprovalRecord,
    ApprovalService,
    ApprovalStatus,
    ApprovalTransitionError,
    build_canonical_action_payload,
    compute_action_digest,
)
from app.tools.contracts import (
    MAX_ARGUMENT_BYTES,
    MAX_ARGUMENT_DEPTH,
    DuplicateToolError,
    InvalidToolDefinitionError,
    PermissionScope,
    ToolArgumentModel,
    ToolArgumentValidationError,
    ToolDefinition,
    ToolDisabledError,
    ToolMetadata,
    ToolRegistryError,
    ToolRiskLevel,
    UnknownToolError,
    ValidatedToolCall,
)
from app.tools.policy import (
    PolicyContext,
    PolicyDecision,
    PolicyDecisionStatus,
    PolicyGateway,
    PolicyReasonCode,
    PolicyRules,
    PolicyValidationError,
    RiskPolicyOutcome,
)
from app.tools.registry import ToolRegistry, build_default_registry

__all__ = [
    "ACTION_DIGEST_VERSION",
    "DEFAULT_APPROVAL_TTL_SECONDS",
    "MAX_APPROVAL_TTL_SECONDS",
    "MAX_ARGUMENT_BYTES",
    "MAX_ARGUMENT_DEPTH",
    "ApprovalConsumeResult",
    "ApprovalError",
    "ApprovalNotFoundError",
    "ApprovalPolicyRejectedError",
    "ApprovalRecord",
    "ApprovalService",
    "ApprovalStatus",
    "ApprovalTransitionError",
    "DuplicateToolError",
    "InvalidToolDefinitionError",
    "PermissionScope",
    "PolicyContext",
    "PolicyDecision",
    "PolicyDecisionStatus",
    "PolicyGateway",
    "PolicyReasonCode",
    "PolicyRules",
    "PolicyValidationError",
    "RiskPolicyOutcome",
    "ToolArgumentModel",
    "ToolArgumentValidationError",
    "ToolDefinition",
    "ToolDisabledError",
    "ToolMetadata",
    "ToolRegistry",
    "ToolRegistryError",
    "ToolRiskLevel",
    "UnknownToolError",
    "ValidatedToolCall",
    "build_canonical_action_payload",
    "build_default_registry",
    "compute_action_digest",
]
