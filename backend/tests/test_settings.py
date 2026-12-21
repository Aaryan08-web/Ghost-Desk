"""Tests for M4.3 settings APIs, OS credential abstraction, validation, and provider tests."""

import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
import httpx
import pytest

from app.core.config import get_settings
from app.core.credentials import InMemoryCredentialStore, OPENAI_API_KEY_TARGET
from app.core.database import connect, initialize_database
from app.main import app


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}


@pytest.fixture
def settings_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    db_path = tmp_path / "m43-settings.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    get_settings.cache_clear()
    initialize_database(db_path)
    store = InMemoryCredentialStore()
    try:
        with (
            patch("app.core.settings_store.get_credential_store", return_value=store),
            patch("app.api.routes.get_credential_store", return_value=store),
        ):
            with TestClient(app, base_url="http://127.0.0.1:8000") as client:
                yield client, db_path, store
    finally:
        get_settings.cache_clear()


def test_settings_endpoints_require_authentication(settings_env) -> None:
    client, _, _ = settings_env
    assert client.get("/api/settings").status_code == 401
    assert client.patch("/api/settings", json={"default_provider": "cloud"}).status_code == 401
    assert client.post("/api/settings/reset").status_code == 401
    assert client.put("/api/settings/cloud-credentials", json={"api_key": "sk-test"}).status_code == 401
    assert client.delete("/api/settings/cloud-credentials").status_code == 401
    assert client.post("/api/settings/test-provider", json={"provider": "local"}).status_code == 401


def test_get_patch_reset_settings_and_validation(settings_env) -> None:
    client, db_path, _ = settings_env

    initial = client.get("/api/settings", headers=_bearer())
    assert initial.status_code == 200
    data = initial.json()
    assert data["default_provider"] == "local"
    assert data["cloud_configured"] is False
    assert "api_key" not in data
    assert "openai_api_key" not in data

    # Invalid inputs rejected with 422.
    assert (
        client.patch(
            "/api/settings",
            json={"default_provider": "invalid"},
            headers=_bearer(),
        ).status_code
        == 422
    )
    assert (
        client.patch(
            "/api/settings",
            json={"ollama_base_url": "ftp://127.0.0.1:11434"},
            headers=_bearer(),
        ).status_code
        == 422
    )
    assert (
        client.patch(
            "/api/settings",
            json={"ollama_model": "bad model; rm -rf /"},
            headers=_bearer(),
        ).status_code
        == 422
    )

    updated = client.patch(
        "/api/settings",
        json={
            "default_provider": "cloud",
            "ollama_base_url": "http://127.0.0.1:11435/",
            "ollama_model": "llama3.2:3b",
            "openai_model": "gpt-4.1",
        },
        headers=_bearer(),
    )
    assert updated.status_code == 200
    body = updated.json()
    assert body["default_provider"] == "cloud"
    assert body["ollama_base_url"] == "http://127.0.0.1:11435"
    assert body["ollama_model"] == "llama3.2:3b"
    assert body["openai_model"] == "gpt-4.1"

    # /api/config reflects updated settings immediately.
    cfg = client.get("/api/config", headers=_bearer()).json()
    assert cfg["default_provider"] == "cloud"
    assert cfg["local_model"] == "llama3.2:3b"
    assert cfg["cloud_model"] == "gpt-4.1"

    # No API keys stored in SQLite app_settings.
    with connect(db_path) as db:
        keys = [r[0] for r in db.execute("SELECT key FROM app_settings").fetchall()]
    assert all("key" not in k and "token" not in k and "secret" not in k for k in keys)

    reset = client.post("/api/settings/reset", headers=_bearer())
    assert reset.status_code == 200
    assert reset.json()["default_provider"] == "local"
    assert reset.json()["ollama_model"] == "qwen2.5:3b"


def test_cloud_credential_save_never_returned_and_delete(settings_env) -> None:
    client, db_path, store = settings_env
    fake_secret = "sk-test-never-expose-this-value-987654"

    save_resp = client.put(
        "/api/settings/cloud-credentials",
        json={"api_key": fake_secret},
        headers=_bearer(),
    )
    assert save_resp.status_code == 200
    assert fake_secret not in save_resp.text
    assert save_resp.json()["cloud_configured"] is True
    assert save_resp.json()["cloud_key_source"] == "credential_manager"
    assert store.get_secret(OPENAI_API_KEY_TARGET) == fake_secret

    get_resp = client.get("/api/settings", headers=_bearer())
    assert fake_secret not in get_resp.text
    assert get_resp.json()["cloud_configured"] is True

    cfg_resp = client.get("/api/config", headers=_bearer())
    assert fake_secret not in cfg_resp.text
    assert cfg_resp.json()["cloud_configured"] is True

    # Ensure plaintext secret never touched SQLite.
    assert fake_secret.encode("utf-8") not in db_path.read_bytes()

    del_resp = client.delete("/api/settings/cloud-credentials", headers=_bearer())
    assert del_resp.status_code == 200
    assert del_resp.json()["cloud_configured"] is False
    assert del_resp.json()["cloud_key_source"] == "none"
    assert store.get_secret(OPENAI_API_KEY_TARGET) is None


def test_cloud_credential_unavailable_fails_safely(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    db_path = tmp_path / "no-cred.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    get_settings.cache_clear()
    initialize_database(db_path)
    unavailable = InMemoryCredentialStore(available=False)
    try:
        with (
            patch("app.core.settings_store.get_credential_store", return_value=unavailable),
            patch("app.api.routes.get_credential_store", return_value=unavailable),
        ):
            with TestClient(app, base_url="http://127.0.0.1:8000") as client:
                resp = client.put(
                    "/api/settings/cloud-credentials",
                    json={"api_key": "sk-test-should-not-persist"},
                    headers=_bearer(),
                )
        assert resp.status_code == 503
        assert b"sk-test-should-not-persist" not in db_path.read_bytes()
    finally:
        get_settings.cache_clear()


def test_provider_connection_tests_local_and_cloud(settings_env) -> None:
    client, _, store = settings_env

    # Local connected + model available
    class _FakeHttpResponse:
        status_code = 200

        def __init__(self, payload: dict) -> None:
            self._payload = payload

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return self._payload

    class _FakeHttpClient:
        def __init__(self, payload: dict) -> None:
            self._payload = payload

        async def get(self, url: str):
            assert url.endswith("/api/tags")
            return _FakeHttpResponse(self._payload)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    with patch(
        "app.api.routes.httpx.AsyncClient",
        return_value=_FakeHttpClient({"models": [{"name": "qwen2.5:3b"}, {"name": "llama3.2:3b"}]}),
    ):
        ok_resp = client.post(
            "/api/settings/test-provider",
            json={"provider": "local", "ollama_model": "qwen2.5:3b"},
            headers=_bearer(),
        )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["ok"] is True
    assert ok_resp.json()["model_available"] is True
    assert "qwen2.5:3b" in ok_resp.json()["models"]

    # Local unreachable
    class _UnreachableClient:
        async def get(self, url: str):
            raise httpx.ConnectError("refused")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    with patch("app.api.routes.httpx.AsyncClient", return_value=_UnreachableClient()):
        down_resp = client.post(
            "/api/settings/test-provider",
            json={"provider": "local"},
            headers=_bearer(),
        )
    assert down_resp.status_code == 200
    assert down_resp.json()["ok"] is False
    assert down_resp.json()["status"] == "unreachable"

    # Cloud not configured
    no_key_resp = client.post(
        "/api/settings/test-provider",
        json={"provider": "cloud"},
        headers=_bearer(),
    )
    assert no_key_resp.status_code == 200
    assert no_key_resp.json()["status"] == "not_configured"

    # Cloud configured & connected (mocked client closed cleanly)
    store.set_secret(OPENAI_API_KEY_TARGET, "sk-test-cloud-key")
    closed = {"count": 0}

    class _FakeOpenAI:
        def __init__(self, **kwargs):
            self.models = SimpleNamespace(
                list=AsyncMock(
                    return_value=SimpleNamespace(data=[SimpleNamespace(id="gpt-4.1-mini")])
                )
            )

        async def close(self):
            closed["count"] += 1

    with patch("app.api.routes.AsyncOpenAI", _FakeOpenAI):
        cloud_resp = client.post(
            "/api/settings/test-provider",
            json={"provider": "cloud", "openai_model": "gpt-4.1-mini"},
            headers=_bearer(),
        )
    assert cloud_resp.status_code == 200
    assert cloud_resp.json()["ok"] is True
    assert closed["count"] == 1
    assert "sk-test-cloud-key" not in cloud_resp.text


def test_saved_settings_apply_to_subsequent_chat_request(settings_env) -> None:
    client, _, _ = settings_env
    client.patch(
        "/api/settings",
        json={"ollama_model": "custom-local:3b"},
        headers=_bearer(),
    )

    captured_models: list[str] = []

    async def fake_generate(self, messages, provider=None):
        captured_models.append(self.settings.ollama_model)
        return "hello", "local"

    with patch("app.core.providers.ModelRouter.generate", fake_generate):
        resp = client.post(
            "/api/chat",
            json={"message": "check model", "provider": "local"},
            headers=_bearer(),
        )

    assert resp.status_code == 200
    assert captured_models == ["custom-local:3b"]


def test_validation_errors_never_echo_submitted_api_keys(settings_env) -> None:
    client, _, _ = settings_env

    # 1. Key containing whitespace
    whitespace_key = "sk-dummy-secret-with whitespace-12345"
    resp_ws = client.put(
        "/api/settings/cloud-credentials",
        json={"api_key": whitespace_key},
        headers=_bearer(),
    )
    assert resp_ws.status_code == 422
    assert whitespace_key not in resp_ws.text
    assert "whitespace" in resp_ws.text.lower()
    errors_ws = resp_ws.json()["detail"]
    assert isinstance(errors_ws, list) and len(errors_ws) >= 1
    assert "input" not in errors_ws[0]
    assert "loc" in errors_ws[0] and "msg" in errors_ws[0] and "type" in errors_ws[0]

    # 2. Oversized key
    oversized_key = "sk-dummy-oversized-" + ("Z" * 520)
    resp_big = client.put(
        "/api/settings/cloud-credentials",
        json={"api_key": oversized_key},
        headers=_bearer(),
    )
    assert resp_big.status_code == 422
    assert oversized_key not in resp_big.text
    assert "Z" * 50 not in resp_big.text
    errors_big = resp_big.json()["detail"]
    assert isinstance(errors_big, list) and len(errors_big) >= 1
    assert "input" not in errors_big[0]
    assert "512" in errors_big[0]["msg"]
    assert "loc" in errors_big[0] and "type" in errors_big[0]
