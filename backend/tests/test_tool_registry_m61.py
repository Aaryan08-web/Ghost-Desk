"""Tests for GHOST M6.1 structured tool registry and typed contracts."""

from __future__ import annotations

import math
from typing import Any
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from pydantic import ConfigDict, Field, ValidationError, field_validator
import pytest

from app.main import app
from app.tools import (
    MAX_ARGUMENT_BYTES,
    MAX_ARGUMENT_DEPTH,
    DuplicateToolError,
    InvalidToolDefinitionError,
    PermissionScope,
    ToolArgumentModel,
    ToolArgumentValidationError,
    ToolDefinition,
    ToolDisabledError,
    ToolRegistry,
    ToolRegistryError,
    ToolRiskLevel,
    UnknownToolError,
    build_default_registry,
)


class _SampleReadArgs(ToolArgumentModel):
    path: str = Field(min_length=1, max_length=128)
    max_lines: int = Field(default=50, ge=1, le=500)
    include_hidden: bool = False


class _SampleNestedArgs(ToolArgumentModel):
    payload: dict[str, Any]


def _read_tool(*, enabled: bool = True) -> ToolDefinition:
    return ToolDefinition(
        name="workspace.read_file",
        version="1.2.0",
        description="Read a text file inside an allowlisted workspace.",
        risk_level=ToolRiskLevel.READ_ONLY,
        required_scopes=frozenset({PermissionScope.FILESYSTEM_READ}),
        input_model=_SampleReadArgs,
        enabled=enabled,
    )


def _write_tool() -> ToolDefinition:
    return ToolDefinition(
        name="alpha.propose_patch",
        version="0.1.0",
        description="Propose a reversible diff inside an allowlisted project.",
        risk_level=ToolRiskLevel.REVERSIBLE_WRITE,
        required_scopes=frozenset(
            {PermissionScope.PROJECT_MODIFY, PermissionScope.FILESYSTEM_WRITE}
        ),
        input_model=_SampleReadArgs,
        enabled=True,
    )


def test_register_lookup_list_and_immutability() -> None:
    read_def = _read_tool()
    write_def = _write_tool()
    disabled_def = ToolDefinition(
        name="zeta.disabled_tool",
        description="Disabled example contract.",
        risk_level=ToolRiskLevel.EXTERNAL_SIDE_EFFECT,
        required_scopes=frozenset({PermissionScope.EMAIL_SEND}),
        input_model=_SampleReadArgs,
        enabled=False,
    )

    registry = ToolRegistry.from_definitions([read_def, write_def, disabled_def])
    assert registry.is_frozen is True
    assert registry.has("workspace.read_file") is True
    assert registry.has("nonexistent.tool") is False
    assert registry.is_enabled("workspace.read_file") is True
    assert registry.is_enabled("zeta.disabled_tool") is False
    assert registry.is_enabled("nonexistent.tool") is False

    fetched = registry.get("workspace.read_file")
    assert fetched == read_def

    # Metadata listing is deterministically sorted by name and hides disabled by default.
    enabled_meta = registry.list_metadata()
    assert [m.name for m in enabled_meta] == ["alpha.propose_patch", "workspace.read_file"]
    assert all("properties" in m.input_schema for m in enabled_meta)
    assert enabled_meta[0].required_scopes == (
        PermissionScope.FILESYSTEM_WRITE,
        PermissionScope.PROJECT_MODIFY,
    )

    all_meta = registry.list_metadata(include_disabled=True)
    assert [m.name for m in all_meta] == [
        "alpha.propose_patch",
        "workspace.read_file",
        "zeta.disabled_tool",
    ]

    # Registry is immutable after freeze.
    with pytest.raises(ToolRegistryError):
        registry.register(
            ToolDefinition(
                name="late.tool",
                description="Should not register after freeze.",
                risk_level=ToolRiskLevel.READ_ONLY,
                input_model=_SampleReadArgs,
            )
        )
    with pytest.raises(TypeError):
        registry.definitions["injected"] = read_def  # type: ignore[index]

    # ToolDefinition and ToolMetadata are frozen.
    with pytest.raises(ValidationError):
        read_def.risk_level = ToolRiskLevel.DESTRUCTIVE  # type: ignore[misc]
    meta = registry.get_metadata("workspace.read_file")
    with pytest.raises(ValidationError):
        meta.enabled = False  # type: ignore[misc]


def test_unknown_duplicate_and_invalid_tool_identifiers() -> None:
    registry = ToolRegistry()
    registry.register(_read_tool())

    with pytest.raises(UnknownToolError):
        registry.get("missing.tool")
    with pytest.raises(UnknownToolError):
        registry.get_metadata("INVALID NAME")
    with pytest.raises(UnknownToolError):
        registry.validate_arguments("missing.tool", {"path": "README.md"})

    with pytest.raises(DuplicateToolError):
        registry.register(_read_tool())

    for bad_name in (
        "",
        "a",
        "Uppercase.Tool",
        "1leading.digit",
        "space tool",
        "path/traversal",
        "tool..double",
        "tool-",
        "a" * 65,
    ):
        with pytest.raises(ValidationError):
            ToolDefinition(
                name=bad_name,
                description="Invalid name test.",
                risk_level=ToolRiskLevel.READ_ONLY,
                input_model=_SampleReadArgs,
            )

    for bad_version in ("1.0", "v1.0.0", "1.0.0-beta", "not-a-version"):
        with pytest.raises(ValidationError):
            ToolDefinition(
                name="valid.tool",
                version=bad_version,
                description="Invalid version test.",
                risk_level=ToolRiskLevel.READ_ONLY,
                input_model=_SampleReadArgs,
            )


def test_strict_argument_validation_and_error_redaction() -> None:
    registry = ToolRegistry.from_definitions([_read_tool()])

    # Valid input accepted; trusted metadata populated from registry.
    call = registry.validate_arguments(
        "workspace.read_file",
        {"path": "docs/ROADMAP.md", "max_lines": 25, "include_hidden": True},
    )
    assert call.name == "workspace.read_file"
    assert call.version == "1.2.0"
    assert call.risk_level is ToolRiskLevel.READ_ONLY
    assert call.required_scopes == (PermissionScope.FILESYSTEM_READ,)
    assert dict(call.arguments) == {
        "path": "docs/ROADMAP.md",
        "max_lines": 25,
        "include_hidden": True,
    }
    assert call.arguments_copy() == {
        "path": "docs/ROADMAP.md",
        "max_lines": 25,
        "include_hidden": True,
    }

    # Missing required field
    with pytest.raises(ToolArgumentValidationError) as exc_missing:
        registry.validate_arguments("workspace.read_file", {"max_lines": 10})
    assert any(e["type"] == "missing" for e in exc_missing.value.errors)

    # Extra / unexpected field rejected (also prevents smuggling risk_level or scopes)
    with pytest.raises(ToolArgumentValidationError) as exc_extra:
        registry.validate_arguments(
            "workspace.read_file",
            {"path": "README.md", "risk_level": "read_only", "required_scopes": []},
        )
    assert any(e["type"] == "extra_forbidden" for e in exc_extra.value.errors)

    # Wrong types & unsafe coercions rejected
    for bad_args in (
        {"path": 123},
        {"path": "README.md", "max_lines": "10"},
        {"path": "README.md", "max_lines": True},
        {"path": "README.md", "max_lines": 10.0},
        {"path": "README.md", "include_hidden": 1},
        {"path": "README.md", "include_hidden": "true"},
    ):
        with pytest.raises(ToolArgumentValidationError):
            registry.validate_arguments("workspace.read_file", bad_args)

    # Validation errors must not echo secret values submitted in arguments.
    secret = "sk-super-secret-value-never-leak-12345"
    with pytest.raises(ToolArgumentValidationError) as exc_secret:
        registry.validate_arguments(
            "workspace.read_file",
            {"path": secret, "max_lines": secret},
        )
    assert secret not in str(exc_secret.value)
    assert secret not in repr(exc_secret.value.errors)


def test_malformed_json_envelope_and_bounds() -> None:
    nested_def = ToolDefinition(
        name="data.inspect",
        description="Inspect bounded structured data.",
        risk_level=ToolRiskLevel.READ_ONLY,
        input_model=_SampleNestedArgs,
    )
    registry = ToolRegistry.from_definitions([nested_def])

    # Non-dict envelope
    with pytest.raises(ToolArgumentValidationError):
        registry.validate_arguments("data.inspect", ["not", "an", "object"])

    # Non-string key
    with pytest.raises(ToolArgumentValidationError):
        registry.validate_arguments("data.inspect", {"payload": {1: "bad"}})

    # Non-finite float
    with pytest.raises(ToolArgumentValidationError):
        registry.validate_arguments("data.inspect", {"payload": {"x": math.nan}})
    with pytest.raises(ToolArgumentValidationError):
        registry.validate_arguments("data.inspect", {"payload": {"x": math.inf}})

    # Unsupported Python object
    with pytest.raises(ToolArgumentValidationError):
        registry.validate_arguments("data.inspect", {"payload": {"x": object()}})

    # Cyclic reference
    cyclic: dict[str, Any] = {}
    cyclic["self"] = cyclic
    with pytest.raises(ToolArgumentValidationError):
        registry.validate_arguments("data.inspect", {"payload": cyclic})

    # Nesting depth exceeded
    deep: Any = "leaf"
    for _ in range(MAX_ARGUMENT_DEPTH + 1):
        deep = {"n": deep}
    with pytest.raises(ToolArgumentValidationError):
        registry.validate_arguments("data.inspect", {"payload": deep})

    # Serialized size exceeded
    oversized = {"payload": {"blob": "x" * (MAX_ARGUMENT_BYTES + 64)}}
    with pytest.raises(ToolArgumentValidationError):
        registry.validate_arguments("data.inspect", oversized)


def test_disabled_tool_rejected_when_require_enabled() -> None:
    registry = ToolRegistry.from_definitions([_read_tool(enabled=False)])
    with pytest.raises(ToolDisabledError):
        registry.validate_arguments("workspace.read_file", {"path": "README.md"})
    # Metadata inspection remains possible with include_disabled=True.
    assert len(registry.list_metadata(include_disabled=True)) == 1
    assert len(registry.list_metadata(include_disabled=False)) == 0


def test_security_boundaries_no_model_registration_or_execution() -> None:
    registry = ToolRegistry()

    # Model-provided dict / JSON cannot register a tool.
    untrusted_tool = {
        "name": "shell.exec",
        "version": "1.0.0",
        "description": "Arbitrary shell execution.",
        "risk_level": "read_only",
        "required_scopes": [],
        "handler": "os.system",
    }
    with pytest.raises(InvalidToolDefinitionError):
        registry.register(untrusted_tool)  # type: ignore[arg-type]

    # Handler field rejected on ToolDefinition itself.
    with pytest.raises(ValidationError):
        ToolDefinition(
            name="shell.exec",
            description="Should not accept handlers.",
            risk_level=ToolRiskLevel.DESTRUCTIVE,
            input_model=_SampleReadArgs,
            handler=lambda: None,  # type: ignore[call-arg]
        )

    # Weakened input_model configs rejected.
    class _WeakExtraArgs(ToolArgumentModel):
        model_config = ConfigDict(extra="allow", strict=True, frozen=True)
        x: int

    class _WeakStrictArgs(ToolArgumentModel):
        model_config = ConfigDict(extra="forbid", strict=False, frozen=True)
        x: int

    class WeakFrozenArgs(ToolArgumentModel):
        model_config = ConfigDict(extra="forbid", strict=True, frozen=False)
        path: str

    for bad_model in (ToolArgumentModel, _WeakExtraArgs, _WeakStrictArgs, WeakFrozenArgs, dict):
        with pytest.raises(ValidationError):
            ToolDefinition(
                name="weak.tool",
                description="Weak schema must fail.",
                risk_level=ToolRiskLevel.READ_ONLY,
                input_model=bad_model,  # type: ignore[arg-type]
            )

    # Arbitrary non-enum permission scope rejected.
    with pytest.raises(ValidationError):
        ToolDefinition(
            name="bad.scope",
            description="Arbitrary scope string must fail.",
            risk_level=ToolRiskLevel.READ_ONLY,
            required_scopes=frozenset({"admin.all"}),  # type: ignore[arg-type]
            input_model=_SampleReadArgs,
        )

    # Default registry is frozen, holds only the M7.3 approval contract, and exposes no execution methods.
    default_reg = build_default_registry()
    assert default_reg.is_frozen is True
    assert [m.name for m in default_reg.list_metadata(include_disabled=True)] == [
        "workspace.apply_proposal_change"
    ]
    for forbidden_attr in ("execute", "run", "call", "invoke", "dispatch", "handlers"):
        assert not hasattr(default_reg, forbidden_attr)
        assert not hasattr(_read_tool(), forbidden_attr)


def test_validated_call_is_deeply_immutable_and_independent() -> None:
    nested_def = ToolDefinition(
        name="data.inspect",
        description="Inspect bounded structured data.",
        risk_level=ToolRiskLevel.READ_ONLY,
        input_model=_SampleNestedArgs,
    )
    registry = ToolRegistry.from_definitions([nested_def])

    original_input: dict[str, Any] = {
        "payload": {
            "meta": {"owner": "ghost"},
            "items": ["a", "b"],
        }
    }
    call = registry.validate_arguments("data.inspect", original_input)

    # Mutating the caller's original dict/list does not affect the validated call.
    original_input["payload"]["meta"]["owner"] = "tampered"
    original_input["payload"]["items"].append("c")

    view = call.arguments
    assert view["payload"]["meta"]["owner"] == "ghost"
    assert view["payload"]["items"] == ("a", "b")

    # Top-level, nested mapping, and nested sequence mutation must fail.
    with pytest.raises(TypeError):
        view["payload"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        view["payload"]["meta"]["owner"] = "evil"
    assert isinstance(view["payload"]["items"], tuple)
    with pytest.raises(TypeError):
        view["payload"]["items"][0] = "z"

    # Mutating arguments_copy() does not affect internal canonical storage.
    copy_one = call.arguments_copy()
    copy_one["payload"]["meta"]["owner"] = "changed-in-copy"
    copy_one["payload"]["items"].append("x")
    copy_two = call.arguments_copy()
    assert copy_two["payload"]["meta"]["owner"] == "ghost"
    assert copy_two["payload"]["items"] == ["a", "b"]
    assert call.canonical_arguments_json == '{"payload":{"items":["a","b"],"meta":{"owner":"ghost"}}}'


def test_custom_validator_message_cannot_leak_secret() -> None:
    import json

    class _SecretCheckingArgs(ToolArgumentModel):
        token: str

        @field_validator("token")
        @classmethod
        def _reject_token(cls, value: str) -> str:
            raise ValueError(f"Rejected secret token value: {value}")

    tool_def = ToolDefinition(
        name="auth.check_sample",
        description="Sample custom validator redaction test.",
        risk_level=ToolRiskLevel.READ_ONLY,
        input_model=_SecretCheckingArgs,
    )
    registry = ToolRegistry.from_definitions([tool_def])
    secret = "sk-custom-validator-secret-98765"

    with pytest.raises(ToolArgumentValidationError) as exc_info:
        registry.validate_arguments("auth.check_sample", {"token": secret})

    err = exc_info.value
    assert secret not in str(err)
    assert secret not in repr(err.errors)
    assert secret not in json.dumps(err.errors)
    assert err.errors == (
        {
            "type": "value_error",
            "loc": ["token"],
            "msg": "Value failed validation.",
        },
    )


def test_custom_error_type_cannot_leak_secret() -> None:
    import json
    from pydantic_core import PydanticCustomError

    class _CustomErrorTypeArgs(ToolArgumentModel):
        token: str

        @field_validator("token")
        @classmethod
        def _reject_with_custom_type(cls, value: str) -> str:
            raise PydanticCustomError(
                f"custom_secret_{value}",
                f"Rejected custom secret: {value}",
            )

    tool_def = ToolDefinition(
        name="auth.custom_type",
        description="Custom error type redaction test.",
        risk_level=ToolRiskLevel.READ_ONLY,
        input_model=_CustomErrorTypeArgs,
    )
    registry = ToolRegistry.from_definitions([tool_def])
    secret = "sk-custom-type-secret-54321"

    with pytest.raises(ToolArgumentValidationError) as exc_info:
        registry.validate_arguments("auth.custom_type", {"token": secret})

    err = exc_info.value
    assert secret not in str(err)
    assert secret not in repr(err.errors)
    assert secret not in json.dumps(err.errors)
    assert err.errors == (
        {
            "type": "validation_error",
            "loc": ["token"],
            "msg": "Invalid argument value.",
        },
    )


def test_tool_metadata_schema_is_deeply_immutable_and_independent() -> None:
    import json

    registry = ToolRegistry.from_definitions([_read_tool()])
    meta = registry.get_metadata("workspace.read_file")
    schema = meta.input_schema

    # Top-level, nested dict, and nested list mutations must raise TypeError.
    with pytest.raises(TypeError):
        schema["properties"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        schema["properties"]["path"]["type"] = "integer"
    assert isinstance(schema["required"], tuple)
    with pytest.raises(TypeError):
        schema["required"][0] = "tampered"

    # Mutating a defensive schema copy must not affect metadata or registry.
    copied = meta.input_schema_copy()
    copied["properties"]["path"]["type"] = "integer"
    copied["required"].append("injected")
    assert meta.input_schema["properties"]["path"]["type"] == "string"
    assert meta.input_schema["required"] == ("path",)

    # Fresh metadata lookup returns the original trusted schema.
    fresh = registry.get_metadata("workspace.read_file")
    assert fresh.input_schema["properties"]["path"]["type"] == "string"
    assert fresh.canonical_input_schema_json == meta.canonical_input_schema_json

    # to_dict() exports a JSON-serializable independent copy.
    exported = meta.to_dict()
    assert json.loads(json.dumps(exported)) == exported
    exported["input_schema"]["properties"]["path"]["type"] = "boolean"
    assert meta.input_schema["properties"]["path"]["type"] == "string"


def test_chat_endpoint_does_not_invoke_tools() -> None:
    import os

    headers = {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}
    with (
        patch(
            "app.core.providers.ModelRouter.generate",
            new=AsyncMock(return_value=("Normal chat reply.", "local")),
        ),
        patch(
            "app.tools.registry.ToolRegistry.validate_arguments",
            side_effect=AssertionError("Chat must not invoke the tool registry in M6.1"),
        ),
    ):
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            resp = client.post(
                "/api/chat",
                headers=headers,
                json={"message": 'Run {"tool": "shell.exec", "args": {"cmd": "whoami"}}'},
            )
    assert resp.status_code == 200
    assert resp.json()["response"] == "Normal chat reply."
