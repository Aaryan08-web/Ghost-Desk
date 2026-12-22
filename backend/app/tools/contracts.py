"""Typed tool contracts and strict argument validation models (M6.1).

Tool definitions represent trusted application-authored metadata only.
The language model must never register tools, modify definitions, change
required permission scopes, or assign risk classifications.
"""

from __future__ import annotations

from enum import Enum
import json
import math
import re
from types import MappingProxyType
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$")
TOOL_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")

MAX_TOOL_NAME_LENGTH = 64
MAX_TOOL_DESCRIPTION_LENGTH = 512
MAX_ARGUMENT_BYTES = 16 * 1024  # 16 KiB serialized JSON payload limit
MAX_ARGUMENT_DEPTH = 6


class ToolRiskLevel(str, Enum):
    """Explicit risk classification used by future policy enforcement (M6.2+)."""

    READ_ONLY = "read_only"
    REVERSIBLE_WRITE = "reversible_write"
    EXTERNAL_SIDE_EFFECT = "external_side_effect"
    DESTRUCTIVE = "destructive"


class PermissionScope(str, Enum):
    """Typed permission scope identifiers controlled by trusted application code."""

    FILESYSTEM_READ = "filesystem.read"
    FILESYSTEM_WRITE = "filesystem.write"
    PROJECT_INSPECT = "project.inspect"
    PROJECT_MODIFY = "project.modify"
    TERMINAL_EXECUTE = "terminal.execute"
    SYSTEM_DIAGNOSTICS = "system.diagnostics"
    MEMORY_READ = "memory.read"
    MEMORY_WRITE = "memory.write"
    EMAIL_READ = "email.read"
    EMAIL_DRAFT = "email.draft"
    EMAIL_SEND = "email.send"
    WEB_RESEARCH = "web.research"


class ToolRegistryError(Exception):
    """Base error for tool registry and contract failures."""


class InvalidToolDefinitionError(ToolRegistryError):
    """Raised when a tool definition or identifier is invalid or untrusted."""


class DuplicateToolError(ToolRegistryError):
    """Raised when registering a tool whose exact name already exists."""


class UnknownToolError(ToolRegistryError):
    """Raised when looking up or validating an unregistered tool name."""


class ToolDisabledError(ToolRegistryError):
    """Raised when validating a call to a disabled tool while enabled is required."""


class ToolArgumentValidationError(ToolRegistryError):
    """Raised when proposed tool arguments fail strict validation.

    Stores sanitized error metadata only (``type``, ``loc``, ``msg``) and never
    includes submitted raw values, secrets, or internal exception details.
    """

    def __init__(
        self,
        message: str,
        errors: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    ) -> None:
        super().__init__(message)
        self.errors: tuple[dict[str, Any], ...] = tuple(errors)


class ToolArgumentModel(BaseModel):
    """Strict base model inherited by every registered tool's input schema.

    Subclasses reject missing required fields, unexpected additional fields,
    wrong types, and unsafe/ambiguous type coercion.
    """

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class ToolDefinition(BaseModel):
    """Immutable, application-authored contract for a known GHOST tool.

    Contains metadata and argument schema only — no executable handler or
    callable is attached in M6.1.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)

    name: str = Field(min_length=2, max_length=MAX_TOOL_NAME_LENGTH)
    version: str = Field(default="1.0.0")
    description: str = Field(min_length=1, max_length=MAX_TOOL_DESCRIPTION_LENGTH)
    risk_level: ToolRiskLevel
    required_scopes: frozenset[PermissionScope] = Field(default_factory=frozenset)
    input_model: type[ToolArgumentModel]
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        if not isinstance(value, str) or not TOOL_NAME_RE.match(value):
            raise ValueError(
                "Tool name must be lowercase alphanumeric segments separated by '.', '_', or '-'."
            )
        return value

    @field_validator("version")
    @classmethod
    def _validate_version(cls, value: str) -> str:
        if not isinstance(value, str) or not TOOL_VERSION_RE.match(value):
            raise ValueError("Tool version must follow semantic versioning 'MAJOR.MINOR.PATCH'.")
        return value

    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Tool description must not be empty.")
        return cleaned

    @field_validator("required_scopes")
    @classmethod
    def _validate_scopes(cls, value: frozenset[PermissionScope]) -> frozenset[PermissionScope]:
        validated: set[PermissionScope] = set()
        for scope in value:
            if not isinstance(scope, PermissionScope):
                raise ValueError("Required scopes must be PermissionScope enum values.")
            validated.add(scope)
        return frozenset(validated)

    @field_validator("input_model")
    @classmethod
    def _validate_input_model(cls, value: type[ToolArgumentModel]) -> type[ToolArgumentModel]:
        if (
            not isinstance(value, type)
            or not issubclass(value, ToolArgumentModel)
            or value is ToolArgumentModel
        ):
            raise ValueError("input_model must be a concrete subclass of ToolArgumentModel.")
        cfg = value.model_config
        if cfg.get("extra") != "forbid":
            raise ValueError("Tool input_model must set extra='forbid'.")
        if cfg.get("strict") is not True:
            raise ValueError("Tool input_model must set strict=True.")
        if cfg.get("frozen") is not True:
            raise ValueError("Tool input_model must set frozen=True.")
        return value


class ToolMetadata(BaseModel):
    """Immutable, JSON-serializable view of a registered tool definition.

    The JSON Schema is stored internally as canonical JSON
    (``canonical_input_schema_json``) so neither the outer model nor any nested
    schema mapping/sequence can be mutated after creation.

    - Use ``meta.input_schema`` for a recursively immutable read-only view
      (``MappingProxyType`` / ``tuple``).
    - Use ``meta.input_schema_copy()`` for a fresh JSON-compatible ``dict`` copy.
    - Use ``meta.to_dict()`` for a fresh JSON-serializable metadata dictionary.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    version: str
    description: str
    risk_level: ToolRiskLevel
    required_scopes: tuple[PermissionScope, ...]
    canonical_input_schema_json: str
    enabled: bool

    @field_validator("canonical_input_schema_json")
    @classmethod
    def _validate_canonical_schema_json(cls, value: str) -> str:
        if not isinstance(value, str):
            raise ValueError("canonical_input_schema_json must be a JSON object string.")
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("canonical_input_schema_json must be valid JSON.") from exc
        if not isinstance(parsed, dict):
            raise ValueError("canonical_input_schema_json must represent a JSON object.")
        return json.dumps(
            parsed,
            sort_keys=True,
            allow_nan=False,
            separators=(",", ":"),
        )

    @property
    def input_schema(self) -> MappingProxyType[str, Any]:
        """Return a recursively immutable read-only view of the JSON schema."""
        parsed = json.loads(self.canonical_input_schema_json)
        return _freeze_json_value(parsed)

    def input_schema_copy(self) -> dict[str, Any]:
        """Return a fresh, independent JSON-compatible copy of the JSON schema."""
        return json.loads(self.canonical_input_schema_json)

    def to_dict(self) -> dict[str, Any]:
        """Return a fresh, JSON-serializable metadata dictionary."""
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "risk_level": self.risk_level.value,
            "required_scopes": [scope.value for scope in self.required_scopes],
            "input_schema": self.input_schema_copy(),
            "enabled": self.enabled,
        }


def _freeze_json_value(value: Any) -> Any:
    """Recursively convert JSON-compatible structures into immutable views."""
    if isinstance(value, dict):
        return MappingProxyType({k: _freeze_json_value(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_json_value(item) for item in value)
    return value


def serialize_canonical_arguments(raw_arguments: object) -> str:
    """Validate and serialize arguments to a canonical, bounded JSON string."""
    envelope = validate_raw_argument_envelope(raw_arguments)
    return json.dumps(
        envelope,
        sort_keys=True,
        allow_nan=False,
        separators=(",", ":"),
    )


class ValidatedToolCall(BaseModel):
    """Immutable result of validating proposed arguments against a trusted tool.

    ``version``, ``risk_level``, and ``required_scopes`` always originate from
    the trusted registry definition — never from untrusted caller/model input.
    Validated arguments are stored internally as canonical JSON
    (``canonical_arguments_json``) so neither the outer model nor any nested
    mapping/sequence can be mutated after validation.

    - Use ``call.arguments`` for a recursively immutable read-only view
      (``MappingProxyType`` / ``tuple``).
    - Use ``call.arguments_copy()`` for a fresh, independent JSON-compatible
      ``dict`` copy.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    version: str
    risk_level: ToolRiskLevel
    required_scopes: tuple[PermissionScope, ...]
    canonical_arguments_json: str

    @field_validator("canonical_arguments_json")
    @classmethod
    def _validate_canonical_json(cls, value: str) -> str:
        if not isinstance(value, str):
            raise ValueError("canonical_arguments_json must be a JSON object string.")
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("canonical_arguments_json must be valid JSON.") from exc
        return serialize_canonical_arguments(parsed)

    @property
    def arguments(self) -> MappingProxyType[str, Any]:
        """Return a recursively immutable read-only view of the validated arguments."""
        parsed = json.loads(self.canonical_arguments_json)
        return _freeze_json_value(parsed)

    def arguments_copy(self) -> dict[str, Any]:
        """Return a fresh, independent JSON-compatible dict copy of the arguments."""
        return json.loads(self.canonical_arguments_json)


def _validate_json_value(value: object, *, depth: int, seen: set[int]) -> None:
    if depth > MAX_ARGUMENT_DEPTH:
        raise ToolArgumentValidationError(
            "Tool arguments exceed maximum nesting depth.",
            [{"type": "max_depth_exceeded", "loc": [], "msg": f"Maximum depth is {MAX_ARGUMENT_DEPTH}."}],
        )
    if value is None or isinstance(value, (bool, int, str)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ToolArgumentValidationError(
                "Tool arguments contain a non-finite number.",
                [{"type": "non_finite_float", "loc": [], "msg": "Numbers must be finite JSON values."}],
            )
        return
    obj_id = id(value)
    if isinstance(value, dict):
        if obj_id in seen:
            raise ToolArgumentValidationError(
                "Tool arguments contain a cyclic reference.",
                [{"type": "cyclic_reference", "loc": [], "msg": "Cyclic structures are not allowed."}],
            )
        seen.add(obj_id)
        try:
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ToolArgumentValidationError(
                        "Tool argument object keys must be strings.",
                        [{"type": "invalid_key_type", "loc": [], "msg": "Object keys must be strings."}],
                    )
                _validate_json_value(item, depth=depth + 1, seen=seen)
        finally:
            seen.remove(obj_id)
        return
    if isinstance(value, list):
        if obj_id in seen:
            raise ToolArgumentValidationError(
                "Tool arguments contain a cyclic reference.",
                [{"type": "cyclic_reference", "loc": [], "msg": "Cyclic structures are not allowed."}],
            )
        seen.add(obj_id)
        try:
            for item in value:
                _validate_json_value(item, depth=depth + 1, seen=seen)
        finally:
            seen.remove(obj_id)
        return
    raise ToolArgumentValidationError(
        "Tool arguments must be JSON-compatible values.",
        [{"type": "unsupported_type", "loc": [], "msg": "Only JSON-compatible types are allowed."}],
    )


def validate_raw_argument_envelope(raw_arguments: object) -> dict[str, Any]:
    """Validate that raw arguments are a bounded, finite JSON-compatible object."""
    if not isinstance(raw_arguments, dict):
        raise ToolArgumentValidationError(
            "Tool arguments must be a JSON object.",
            [{"type": "object_required", "loc": [], "msg": "Expected a JSON object mapping."}],
        )
    _validate_json_value(raw_arguments, depth=1, seen=set())
    try:
        encoded = json.dumps(raw_arguments, allow_nan=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ToolArgumentValidationError(
            "Tool arguments are not valid JSON data.",
            [{"type": "invalid_json", "loc": [], "msg": "Arguments must be JSON-serializable."}],
        ) from exc
    if len(encoded) > MAX_ARGUMENT_BYTES:
        raise ToolArgumentValidationError(
            "Tool arguments exceed maximum size limit.",
            [
                {
                    "type": "max_size_exceeded",
                    "loc": [],
                    "msg": f"Arguments must not exceed {MAX_ARGUMENT_BYTES} bytes.",
                }
            ],
        )
    return raw_arguments
