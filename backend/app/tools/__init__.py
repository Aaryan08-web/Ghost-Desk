"""Structured tool registry and typed contracts for GHOST (M6.1).

This module defines trusted tool metadata contracts, strict argument validation
schemas, and an immutable registry controlled strictly by application code.
It does NOT authorize or perform tool execution.
"""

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
    "MAX_ARGUMENT_BYTES",
    "MAX_ARGUMENT_DEPTH",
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
    "build_default_registry",
]
