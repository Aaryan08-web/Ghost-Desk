"""Integration test for Windows Credential Manager backend."""

import os
import secrets
from uuid import uuid4

import pytest

from app.core.credentials import OPENAI_API_KEY_TARGET, WindowsCredentialStore


@pytest.mark.skipif(os.name != "nt", reason="Windows Credential Manager only")
def test_windows_credential_manager_roundtrip_temporary_target() -> None:
    target = f"GHOST_AI_TEST/smoke-{uuid4()}"
    assert target != OPENAI_API_KEY_TARGET
    dummy_secret = f"dummy-{secrets.token_hex(16)}"

    store = WindowsCredentialStore()
    assert store.is_available() is True

    try:
        assert store.get_secret(target) is None
        store.set_secret(target, dummy_secret)
        assert store.get_secret(target) == dummy_secret
        store.delete_secret(target)
        assert store.get_secret(target) is None
        # Repeated delete must be idempotent.
        store.delete_secret(target)
    finally:
        store.delete_secret(target)
