"""Narrowly scoped, immutable tool contract for future workspace change application (M7.3).

IMPORTANT:
- Defines the typed contract and strict argument schema ONLY.
- No executable handler, file-write logic, or dispatcher exists in M7.3.
- Under GHOST's default policy, ``reversible_write`` always requires explicit
  exact-action approval bound to the SHA-256 digest of every argument below.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import Field, model_validator

from app.tools.contracts import (
    PermissionScope,
    ToolArgumentModel,
    ToolDefinition,
    ToolRiskLevel,
)

WORKSPACE_APPLY_TOOL_NAME = "workspace.apply_proposal_change"
WORKSPACE_APPLY_TOOL_VERSION = "1.0.0"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class ApplyProposalChangeArgs(ToolArgumentModel):
    """Exact-action arguments binding one approval to one proposal file change."""

    workspace_id: str = Field(min_length=1, max_length=128)
    proposal_id: str = Field(min_length=1, max_length=128)
    change_index: int = Field(ge=0, le=100)
    relative_path: str = Field(min_length=1, max_length=512)
    operation: Literal["modify", "create"]
    base_sha256: str | None = None
    proposed_sha256: str = Field(min_length=64, max_length=64)

    @model_validator(mode="after")
    def _validate_hashes(self) -> ApplyProposalChangeArgs:
        if not _SHA256_HEX_RE.match(self.proposed_sha256):
            raise ValueError("Invalid proposed content hash format.")
        if self.operation == "modify":
            if self.base_sha256 is None or not _SHA256_HEX_RE.match(self.base_sha256):
                raise ValueError("Modifications require a valid base SHA-256 hash.")
        elif self.base_sha256 is not None:
            raise ValueError("File creations must not include a base SHA-256 hash.")
        return self


def build_workspace_apply_tool_definition() -> ToolDefinition:
    """Return the immutable trusted definition for ``workspace.apply_proposal_change``."""
    return ToolDefinition(
        name=WORKSPACE_APPLY_TOOL_NAME,
        version=WORKSPACE_APPLY_TOOL_VERSION,
        description=(
            "Exact-action approval contract for applying one proposed file change "
            "inside an allowlisted workspace (execution not yet implemented)."
        ),
        risk_level=ToolRiskLevel.REVERSIBLE_WRITE,
        required_scopes=frozenset(
            {
                PermissionScope.PROJECT_MODIFY,
                PermissionScope.FILESYSTEM_WRITE,
            }
        ),
        input_model=ApplyProposalChangeArgs,
        enabled=True,
    )
