"""Application-controlled, immutable tool registry (M6.1).

The registry holds trusted ``ToolDefinition`` contracts authored in Python
application code. It validates proposed arguments against registered schemas
and returns trusted metadata. It exposes NO tool execution path.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
import json
from types import MappingProxyType
from typing import Any

from pydantic import ValidationError

from app.tools.contracts import (
    TOOL_NAME_RE,
    DuplicateToolError,
    InvalidToolDefinitionError,
    ToolArgumentValidationError,
    ToolDefinition,
    ToolDisabledError,
    ToolMetadata,
    ToolRegistryError,
    UnknownToolError,
    ValidatedToolCall,
    serialize_canonical_arguments,
    validate_raw_argument_envelope,
)


_SAFE_VALIDATION_MESSAGES: dict[str, str] = {
    "missing": "Required field is missing.",
    "extra_forbidden": "Unexpected field is not allowed.",
    "string_type": "Expected a string value.",
    "int_type": "Expected an integer value.",
    "bool_type": "Expected a boolean value.",
    "float_type": "Expected a numeric value.",
    "dict_type": "Expected an object value.",
    "list_type": "Expected a list value.",
    "string_too_short": "String value is shorter than allowed.",
    "string_too_long": "String value exceeds maximum length.",
    "greater_than_equal": "Numeric value is below the minimum allowed.",
    "less_than_equal": "Numeric value exceeds the maximum allowed.",
    "greater_than": "Numeric value is too small.",
    "less_than": "Numeric value is too large.",
    "value_error": "Value failed validation.",
    "assertion_error": "Value failed validation.",
}


def _sanitize_validation_errors(exc: ValidationError) -> list[dict[str, Any]]:
    """Return safe validation error metadata without Pydantic messages or raw inputs.

    Custom validators can embed submitted values inside ``err["msg"]`` or
    ``err["type"]``. Only allowlisted error categories are preserved and mapped
    to static messages; unknown/custom categories become ``"validation_error"``.
    Pydantic ``msg``, ``input``, ``ctx``, and ``url`` are never preserved.
    """
    sanitized: list[dict[str, Any]] = []
    for err in exc.errors():
        raw_type = err.get("type")
        if isinstance(raw_type, str) and raw_type in _SAFE_VALIDATION_MESSAGES:
            safe_type = raw_type
            safe_msg = _SAFE_VALIDATION_MESSAGES[raw_type]
        else:
            safe_type = "validation_error"
            safe_msg = "Invalid argument value."
        safe_loc = [
            item if isinstance(item, (str, int)) and not isinstance(item, bool) else "?"
            for item in err.get("loc", ())
        ]
        sanitized.append(
            {
                "type": safe_type,
                "loc": safe_loc,
                "msg": safe_msg,
            }
        )
    return sanitized


def _to_metadata(definition: ToolDefinition) -> ToolMetadata:
    canonical_schema = json.dumps(
        definition.input_model.model_json_schema(),
        sort_keys=True,
        allow_nan=False,
        separators=(",", ":"),
    )
    return ToolMetadata(
        name=definition.name,
        version=definition.version,
        description=definition.description,
        risk_level=definition.risk_level,
        required_scopes=tuple(sorted(definition.required_scopes, key=lambda s: s.value)),
        canonical_input_schema_json=canonical_schema,
        enabled=definition.enabled,
    )


class ToolRegistry:
    """Deterministic registry of trusted GHOST tool contracts.

    Once frozen (the default for ``from_definitions`` and
    ``build_default_registry``), registrations cannot be added, removed, or
    replaced.
    """

    def __init__(self, definitions: Iterable[ToolDefinition] = (), *, frozen: bool = False) -> None:
        self._definitions: dict[str, ToolDefinition] = {}
        self._frozen = False
        for definition in definitions:
            self.register(definition)
        if frozen:
            self.freeze()

    @classmethod
    def from_definitions(cls, definitions: Iterable[ToolDefinition]) -> ToolRegistry:
        """Create an immediately frozen registry from trusted definitions."""
        return cls(definitions, frozen=True)

    @property
    def is_frozen(self) -> bool:
        return self._frozen

    @property
    def definitions(self) -> Mapping[str, ToolDefinition]:
        """Read-only mapping view of registered definitions."""
        return MappingProxyType(self._definitions)

    def freeze(self) -> None:
        """Prevent any subsequent registration changes."""
        self._frozen = True

    def register(self, definition: ToolDefinition) -> None:
        """Register a trusted ``ToolDefinition`` before the registry is frozen."""
        if self._frozen:
            raise ToolRegistryError("Tool registry is frozen and cannot be modified.")
        if not isinstance(definition, ToolDefinition):
            raise InvalidToolDefinitionError(
                "Only trusted ToolDefinition instances may be registered."
            )
        if definition.name in self._definitions:
            raise DuplicateToolError(f"Tool '{definition.name}' is already registered.")
        self._definitions[definition.name] = definition

    def _lookup(self, name: str) -> ToolDefinition:
        if not isinstance(name, str) or not TOOL_NAME_RE.match(name):
            raise UnknownToolError("Tool name is invalid or not registered.")
        definition = self._definitions.get(name)
        if definition is None:
            raise UnknownToolError(f"Tool '{name}' is not registered.")
        return definition

    def has(self, name: str) -> bool:
        """Return True only when ``name`` is an exact match for a registered tool."""
        if not isinstance(name, str):
            return False
        return name in self._definitions

    def is_enabled(self, name: str) -> bool:
        """Return True only when ``name`` is registered and enabled."""
        if not isinstance(name, str):
            return False
        definition = self._definitions.get(name)
        return bool(definition is not None and definition.enabled)

    def get(self, name: str) -> ToolDefinition:
        """Look up a registered tool definition by exact name."""
        return self._lookup(name)

    def get_metadata(self, name: str) -> ToolMetadata:
        """Return immutable, JSON-serializable metadata for a registered tool."""
        return _to_metadata(self._lookup(name))

    def list_metadata(self, *, include_disabled: bool = False) -> tuple[ToolMetadata, ...]:
        """Return deterministically sorted metadata for registered tools."""
        items = [
            _to_metadata(defn)
            for defn in self._definitions.values()
            if include_disabled or defn.enabled
        ]
        items.sort(key=lambda item: item.name)
        return tuple(items)

    def validate_arguments(
        self,
        name: str,
        raw_arguments: object,
        *,
        require_enabled: bool = True,
    ) -> ValidatedToolCall:
        """Strictly validate proposed arguments against a registered tool schema.

        Trusted metadata (``version``, ``risk_level``, ``required_scopes``) is
        always copied from the registry definition, never from caller input.
        """
        definition = self._lookup(name)
        if require_enabled and not definition.enabled:
            raise ToolDisabledError(f"Tool '{definition.name}' is disabled.")

        envelope = validate_raw_argument_envelope(raw_arguments)
        try:
            validated = definition.input_model.model_validate(envelope, strict=True)
        except ValidationError as exc:
            raise ToolArgumentValidationError(
                f"Arguments for tool '{definition.name}' failed validation.",
                _sanitize_validation_errors(exc),
            ) from exc

        return ValidatedToolCall(
            name=definition.name,
            version=definition.version,
            risk_level=definition.risk_level,
            required_scopes=tuple(sorted(definition.required_scopes, key=lambda s: s.value)),
            canonical_arguments_json=serialize_canonical_arguments(
                validated.model_dump(mode="json")
            ),
        )


def build_default_registry() -> ToolRegistry:
    """Build the default frozen tool registry for application startup.

    Registers only the narrowly scoped ``workspace.apply_proposal_change``
    contract for M7.3 exact-action approval binding. No executable handler or
    file-write implementation exists in M7.3.
    """
    from app.tools.workspace_change_tool import build_workspace_apply_tool_definition

    return ToolRegistry.from_definitions((build_workspace_apply_tool_definition(),))
