"""Tests for M5.3 Ollama context window (num_ctx) and keep_alive controls."""

import asyncio
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.core.config import (
    DEFAULT_OLLAMA_KEEP_ALIVE,
    DEFAULT_OLLAMA_NUM_CTX,
    MAX_OLLAMA_NUM_CTX,
    MIN_OLLAMA_NUM_CTX,
    Settings,
    get_settings,
    validate_ollama_keep_alive,
)
from app.core.credentials import InMemoryCredentialStore
from app.core.database import initialize_database
from app.core.providers import OllamaProvider, OpenAIProvider
from app.core.resource_monitor import collect_runtime_diagnostics
from app.main import app


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}


def test_num_ctx_defaults_env_and_bounds() -> None:
    defaults = Settings()
    assert defaults.ollama_num_ctx == DEFAULT_OLLAMA_NUM_CTX == 4096
    assert Settings(ollama_num_ctx=MIN_OLLAMA_NUM_CTX).ollama_num_ctx == 512
    assert Settings(ollama_num_ctx=MAX_OLLAMA_NUM_CTX).ollama_num_ctx == 32768

    for bad in (0, -1, 256, 511, 32769, 65536):
        with pytest.raises(ValidationError):
            Settings(ollama_num_ctx=bad)


def test_keep_alive_defaults_valid_and_invalid_values() -> None:
    assert Settings().ollama_keep_alive == DEFAULT_OLLAMA_KEEP_ALIVE == "5m"
    for valid in ("0", "-1", " 5m ", "10s", "1h", "24h", "500ms", "30m", "1m"):
        assert validate_ollama_keep_alive(valid) == valid.strip()

    for bad in ("", "   ", "-2", "-5m", "0s", "0m", "5d", "abc", "5 m", "1.5m", None, True):
        with pytest.raises(ValueError):
            validate_ollama_keep_alive(bad)


@pytest.mark.parametrize(
    "num_ctx,keep_alive",
    [
        (4096, "5m"),
        (8192, "10m"),
        (4096, "0"),
        (4096, "-1"),
    ],
)
def test_ollama_generate_and_stream_send_identical_num_ctx_and_keep_alive(
    num_ctx: int, keep_alive: str
) -> None:
    settings = Settings(
        ollama_base_url="http://127.0.0.1:11434",
        ollama_model="qwen2.5:3b",
        ollama_num_ctx=num_ctx,
        ollama_keep_alive=keep_alive,
    )
    provider = OllamaProvider(settings)
    captured_generate: list[dict] = []
    captured_stream: list[dict] = []

    class _FakePostResp:
        def raise_for_status(self):
            return None

        def json(self):
            return {"message": {"role": "assistant", "content": "ok"}}

    class _FakeStreamResp:
        def raise_for_status(self):
            return None

        async def aiter_lines(self):
            yield json.dumps({"message": {"content": "ok"}, "done": True})

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class _FakeClient:
        async def post(self, url: str, json: dict):
            captured_generate.append(json)
            return _FakePostResp()

        def stream(self, method: str, url: str, json: dict):
            captured_stream.append(json)
            return _FakeStreamResp()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    messages = [{"role": "user", "content": "hello"}]
    with patch("app.core.providers.httpx.AsyncClient", return_value=_FakeClient()):
        assert asyncio.run(provider.generate(messages)) == "ok"

        async def collect():
            return [c async for c in provider.stream(messages)]

        assert asyncio.run(collect()) == ["ok"]

    assert captured_generate[0]["options"] == {"num_ctx": num_ctx}
    assert captured_generate[0]["keep_alive"] == keep_alive
    assert captured_generate[0]["stream"] is False
    assert captured_stream[0]["options"] == {"num_ctx": num_ctx}
    assert captured_stream[0]["keep_alive"] == keep_alive
    assert captured_stream[0]["stream"] is True


def test_openai_provider_does_not_receive_ollama_options() -> None:
    settings = Settings(
        openai_api_key="sk-test-dummy-m53",
        openai_model="gpt-4.1-mini",
        ollama_num_ctx=8192,
        ollama_keep_alive="10m",
    )
    provider = OpenAIProvider(settings)
    captured_kwargs: list[dict] = []

    async def fake_create(**kwargs):
        captured_kwargs.append(kwargs)
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content="cloud-ok"))]
        )

    async def fake_close():
        return None

    with (
        patch.object(provider.client.chat.completions, "create", side_effect=fake_create),
        patch.object(provider.client, "close", side_effect=fake_close),
    ):
        assert asyncio.run(provider.generate([{"role": "user", "content": "hi"}])) == "cloud-ok"

    assert len(captured_kwargs) == 1
    assert "options" not in captured_kwargs[0]
    assert "keep_alive" not in captured_kwargs[0]
    assert "num_ctx" not in captured_kwargs[0]


def test_settings_api_persists_validates_and_resets_num_ctx_and_keep_alive(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "m53-settings.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    monkeypatch.delenv("OLLAMA_NUM_CTX", raising=False)
    monkeypatch.delenv("OLLAMA_KEEP_ALIVE", raising=False)
    get_settings.cache_clear()
    initialize_database(db_path)
    store = InMemoryCredentialStore()

    try:
        with (
            patch("app.core.settings_store.get_credential_store", return_value=store),
            patch("app.api.routes.get_credential_store", return_value=store),
        ):
            with TestClient(app, base_url="http://127.0.0.1:8000") as client:
                initial = client.get("/api/settings", headers=_bearer())
                assert initial.status_code == 200
                data = initial.json()
                assert data["ollama_num_ctx"] == 4096
                assert data["ollama_keep_alive"] == "5m"
                assert data["defaults"]["ollama_num_ctx"] == 4096
                assert data["defaults"]["ollama_keep_alive"] == "5m"

                # Invalid PATCH values rejected with 422 (no silent clamping).
                for bad_payload in (
                    {"ollama_num_ctx": 0},
                    {"ollama_num_ctx": -512},
                    {"ollama_num_ctx": 40000},
                    {"ollama_num_ctx": True},
                    {"ollama_keep_alive": ""},
                    {"ollama_keep_alive": "-5"},
                    {"ollama_keep_alive": "10d"},
                    {"ollama_keep_alive": "bad"},
                ):
                    assert (
                        client.patch(
                            "/api/settings",
                            json=bad_payload,
                            headers=_bearer(),
                        ).status_code
                        == 422
                    )

                # Valid PATCH persists
                saved = client.patch(
                    "/api/settings",
                    json={"ollama_num_ctx": 8192, "ollama_keep_alive": "10m"},
                    headers=_bearer(),
                )
                assert saved.status_code == 200
                assert saved.json()["ollama_num_ctx"] == 8192
                assert saved.json()["ollama_keep_alive"] == "10m"

                # GET reflects persisted values
                reread = client.get("/api/settings", headers=_bearer()).json()
                assert reread["ollama_num_ctx"] == 8192
                assert reread["ollama_keep_alive"] == "10m"

                # Reset restores defaults
                reset = client.post("/api/settings/reset", headers=_bearer()).json()
                assert reset["ollama_num_ctx"] == 4096
                assert reset["ollama_keep_alive"] == "5m"
    finally:
        get_settings.cache_clear()


def test_diagnostics_reports_configured_num_ctx_and_keep_alive() -> None:
    settings = Settings(ollama_num_ctx=8192, ollama_keep_alive="10m")
    fake_gpu = {
        "available": False,
        "source": "nvidia-smi",
        "status": "unavailable",
        "message": "NVIDIA GPU telemetry unavailable.",
        "devices": [],
    }

    class _FakeResp:
        status_code = 200

        def __init__(self, payload: dict) -> None:
            self._payload = payload

        def json(self) -> dict:
            return self._payload

    class _FakeClient:
        async def get(self, url: str):
            if url.endswith("/api/version"):
                return _FakeResp({"version": "0.40.25"})
            if url.endswith("/api/tags"):
                return _FakeResp({"models": [{"name": "qwen2.5:3b", "size": 100}]})
            return _FakeResp({"models": []})

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    with (
        patch("app.core.resource_monitor.discover_gpu_info", return_value=fake_gpu),
        patch("app.core.resource_monitor.httpx.AsyncClient", return_value=_FakeClient()),
    ):
        diag = asyncio.run(collect_runtime_diagnostics(settings))

    assert diag["ollama"]["configured_num_ctx"] == 8192
    assert diag["ollama"]["configured_keep_alive"] == "10m"
    assert diag["ollama"]["running_models"] == []
