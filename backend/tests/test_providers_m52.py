"""Tests for M5.2 provider reliability, timeout split, error categories, base URL, and privacy."""

import asyncio
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
import httpx
import openai
import pytest

from app.core.config import Settings, get_settings
from app.core.credentials import InMemoryCredentialStore, OPENAI_API_KEY_TARGET
from app.core.database import initialize_database
from app.core.providers import (
    ModelRouter,
    OllamaProvider,
    OpenAIProvider,
    ProviderError,
    build_httpx_timeout,
    classify_ollama_exception,
    classify_ollama_http_status,
    classify_openai_error,
)
from app.main import app


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}


def _make_httpx_status_error(code: int) -> httpx.HTTPStatusError:
    req = httpx.Request("POST", "http://127.0.0.1:11434/api/chat")
    resp = httpx.Response(code, request=req, text="raw-secret-provider-body")
    return httpx.HTTPStatusError(f"HTTP {code}", request=req, response=resp)


def _make_openai_status_error(cls, code: int):
    req = httpx.Request("POST", "https://api.openai.com/v1/chat/completions")
    resp = httpx.Response(code, request=req, text="secret-upstream-body")
    return cls(message="upstream secret detail", response=resp, body=None)


def test_build_httpx_timeout_separates_connect_and_read() -> None:
    timeout = build_httpx_timeout(10.0, 90.0)
    assert timeout.connect == 10.0
    assert timeout.read == 90.0
    assert timeout.write == 10.0
    assert timeout.pool == 10.0


@pytest.mark.parametrize(
    "status_code,expected_category",
    [
        (400, "bad_request"),
        (401, "authentication_error"),
        (403, "authentication_error"),
        (404, "model_not_found"),
        (429, "rate_limited"),
        (500, "server_error"),
        (503, "server_error"),
        (418, "http_error"),
    ],
)
def test_ollama_http_status_classification(status_code: int, expected_category: str) -> None:
    err = classify_ollama_http_status(status_code, "qwen2.5:3b")
    assert err.category == expected_category
    assert err.status_code == status_code
    assert "raw-secret-provider-body" not in str(err)


def test_ollama_exception_classification_timeouts_and_malformed() -> None:
    assert classify_ollama_exception(httpx.ConnectTimeout("ct"), "m").category == "connect_timeout"
    assert classify_ollama_exception(httpx.ReadTimeout("rt"), "m").category == "timeout"
    assert classify_ollama_exception(httpx.ConnectError("ce"), "m").category == "unreachable"
    assert classify_ollama_exception(_make_httpx_status_error(404), "m").category == "model_not_found"
    assert classify_ollama_exception(ValueError("bad json"), "m").category == "malformed_response"


def test_ollama_generate_validates_response_structure_and_trailing_slash() -> None:
    settings = Settings(ollama_base_url="http://127.0.0.1:11434/prefix/", ollama_model="qwen2.5:3b")
    provider = OllamaProvider(settings)
    assert provider.base_url == "http://127.0.0.1:11434/prefix"

    class _FakeResp:
        def __init__(self, payload):
            self._payload = payload

        def raise_for_status(self):
            return None

        def json(self):
            return self._payload

    class _FakeClient:
        def __init__(self, payload):
            self._payload = payload

        async def post(self, url: str, json: dict):
            assert url == "http://127.0.0.1:11434/prefix/api/chat"
            return _FakeResp(self._payload)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    with patch("app.core.providers.httpx.AsyncClient", return_value=_FakeClient(["not-a-dict"])):
        with pytest.raises(ProviderError) as exc_info:
            asyncio.run(provider.generate([{"role": "user", "content": "hi"}]))
        assert exc_info.value.category == "malformed_response"

    with patch("app.core.providers.httpx.AsyncClient", return_value=_FakeClient({"done": True})):
        with pytest.raises(ProviderError) as exc_info2:
            asyncio.run(provider.generate([{"role": "user", "content": "hi"}]))
        assert exc_info2.value.category == "malformed_response"


def test_openai_error_classification_covers_sdk_exceptions() -> None:
    req = httpx.Request("POST", "https://api.openai.com/v1/chat/completions")
    cases = [
        (_make_openai_status_error(openai.AuthenticationError, 401), "invalid_key"),
        (_make_openai_status_error(openai.PermissionDeniedError, 403), "permission_denied"),
        (_make_openai_status_error(openai.NotFoundError, 404), "model_not_found"),
        (_make_openai_status_error(openai.RateLimitError, 429), "rate_limited"),
        (_make_openai_status_error(openai.InternalServerError, 500), "server_error"),
        (_make_openai_status_error(openai.BadRequestError, 400), "bad_request"),
        (openai.APITimeoutError(request=req), "timeout"),
        (openai.APIConnectionError(request=req), "connection_error"),
    ]
    for exc, expected_category in cases:
        mapped = classify_openai_error(exc)
        assert mapped.category == expected_category
        assert "upstream secret detail" not in str(mapped)
        assert "secret-upstream-body" not in str(mapped)


def test_openai_provider_passes_default_and_custom_base_url() -> None:
    default_settings = Settings(openai_api_key="sk-test-dummy-1")
    with patch("app.core.providers.AsyncOpenAI") as mock_cls:
        OpenAIProvider(default_settings)
        assert mock_cls.call_args.kwargs["base_url"] == "https://api.openai.com/v1"

    custom_settings = Settings(
        openai_api_key="sk-test-dummy-2",
        openai_base_url="https://compat.example.com/openai/v1/",
    )
    with patch("app.core.providers.AsyncOpenAI") as mock_cls:
        OpenAIProvider(custom_settings)
        assert mock_cls.call_args.kwargs["base_url"] == "https://compat.example.com/openai/v1"


def test_router_enforces_explicit_provider_with_no_silent_fallback() -> None:
    settings = Settings(
        ghost_default_provider="local",
        openai_api_key="sk-test-dummy-never-used",
    )
    router = ModelRouter(settings)

    with (
        patch.object(
            OllamaProvider,
            "generate",
            new=AsyncMock(side_effect=ProviderError("Ollama down", category="unreachable")),
        ),
        patch.object(OpenAIProvider, "generate", new=AsyncMock(return_value="should not run")) as cloud_mock,
    ):
        with pytest.raises(ProviderError, match="Ollama down"):
            asyncio.run(router.generate([{"role": "user", "content": "private"}]))
        cloud_mock.assert_not_called()

    with (
        patch.object(
            OpenAIProvider,
            "generate",
            new=AsyncMock(side_effect=ProviderError("OpenAI down", category="server_error")),
        ),
        patch.object(OllamaProvider, "generate", new=AsyncMock(return_value="should not run")) as local_mock,
    ):
        with pytest.raises(ProviderError, match="OpenAI down"):
            asyncio.run(router.generate([{"role": "user", "content": "msg"}], provider="cloud"))
        local_mock.assert_not_called()

    with pytest.raises(ProviderError) as bad_prov:
        router.resolve("unknown")
    assert bad_prov.value.category == "invalid_provider"


def test_settings_openai_base_url_persistence_validation_reset_and_test(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "m52-settings.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    get_settings.cache_clear()
    initialize_database(db_path)
    store = InMemoryCredentialStore()
    store.set_secret(OPENAI_API_KEY_TARGET, "sk-test-m52-key")

    try:
        with (
            patch("app.core.settings_store.get_credential_store", return_value=store),
            patch("app.api.routes.get_credential_store", return_value=store),
        ):
            with TestClient(app, base_url="http://127.0.0.1:8000") as client:
                # Default base URL
                initial = client.get("/api/settings", headers=_bearer()).json()
                assert initial["openai_base_url"] == "https://api.openai.com/v1"

                # Invalid URLs rejected
                for bad_url in (
                    "ftp://example.com/v1",
                    "https://user:pass@example.com/v1",
                    "https://example.com/v1?key=abc",
                    "https://example.com/v1#frag",
                    "",
                ):
                    r = client.patch(
                        "/api/settings",
                        json={"openai_base_url": bad_url},
                        headers=_bearer(),
                    )
                    assert r.status_code == 422

                # Save custom OpenAI-compatible URL
                saved = client.patch(
                    "/api/settings",
                    json={"openai_base_url": "https://proxy.example.com/v1/"},
                    headers=_bearer(),
                )
                assert saved.status_code == 200
                assert saved.json()["openai_base_url"] == "https://proxy.example.com/v1"

                # Provider test uses the saved base URL
                captured_urls: list[str] = []

                class _FakeOpenAI:
                    def __init__(self, **kwargs):
                        captured_urls.append(kwargs["base_url"])
                        self.models = SimpleNamespace(
                            list=AsyncMock(
                                return_value=SimpleNamespace(data=[SimpleNamespace(id="gpt-4.1-mini")])
                            )
                        )

                    async def close(self):
                        return None

                with patch("app.api.routes.AsyncOpenAI", _FakeOpenAI):
                    test_resp = client.post(
                        "/api/settings/test-provider",
                        json={"provider": "cloud"},
                        headers=_bearer(),
                    )
                assert test_resp.status_code == 200
                assert test_resp.json()["ok"] is True
                assert captured_urls == ["https://proxy.example.com/v1"]

                # Reset restores default URL
                reset_resp = client.post("/api/settings/reset", headers=_bearer())
                assert reset_resp.status_code == 200
                assert reset_resp.json()["openai_base_url"] == "https://api.openai.com/v1"
    finally:
        get_settings.cache_clear()


def test_ollama_generate_rejects_non_string_message_content() -> None:
    settings = Settings(ollama_base_url="http://127.0.0.1:11434", ollama_model="qwen2.5:3b")
    provider = OllamaProvider(settings)

    class _FakeResp:
        def __init__(self, payload):
            self._payload = payload

        def raise_for_status(self):
            return None

        def json(self):
            return self._payload

    class _FakeClient:
        def __init__(self, payload):
            self._payload = payload

        async def post(self, url: str, json: dict):
            return _FakeResp(self._payload)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    for bad_content in (None, 123, ["a"], {"text": "hi"}):
        with patch(
            "app.core.providers.httpx.AsyncClient",
            return_value=_FakeClient({"message": {"role": "assistant", "content": bad_content}}),
        ):
            with pytest.raises(ProviderError) as exc_info:
                asyncio.run(provider.generate([{"role": "user", "content": "hi"}]))
            assert exc_info.value.category == "malformed_response"

    # Valid empty string remains allowed when structure is valid.
    with patch(
        "app.core.providers.httpx.AsyncClient",
        return_value=_FakeClient({"message": {"role": "assistant", "content": ""}}),
    ):
        assert asyncio.run(provider.generate([{"role": "user", "content": "hi"}])) == ""


def test_ollama_stream_validates_payload_structure_and_cleans_up() -> None:
    import json as json_mod

    settings = Settings(ollama_base_url="http://127.0.0.1:11434", ollama_model="qwen2.5:3b")
    provider = OllamaProvider(settings)

    def _make_fake_client(lines: list[str], close_tracker: dict[str, int]):
        class _FakeResp:
            def raise_for_status(self):
                return None

            async def aiter_lines(self):
                for line in lines:
                    yield line

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                close_tracker["stream"] += 1
                return False

        class _FakeClient:
            def stream(self, *args, **kwargs):
                return _FakeResp()

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                close_tracker["client"] += 1
                return False

        return _FakeClient()

    async def collect() -> list[str]:
        return [c async for c in provider.stream([{"role": "user", "content": "hi"}])]

    # 1. Valid stream with empty terminal done chunk
    valid_tracker = {"stream": 0, "client": 0}
    valid_lines = [
        json_mod.dumps({"message": {"content": "Hello "}, "done": False}),
        json_mod.dumps({"message": {"content": ""}, "done": True}),
    ]
    with patch(
        "app.core.providers.httpx.AsyncClient",
        return_value=_make_fake_client(valid_lines, valid_tracker),
    ):
        assert asyncio.run(collect()) == ["Hello "]
    assert valid_tracker == {"stream": 1, "client": 1}

    # 2. Invalid stream cases all raise ProviderError(category="malformed_response") and clean up
    bad_cases = [
        ["{not json"],
        [json_mod.dumps({"done": False})],  # missing message
        [json_mod.dumps({"message": "not-a-dict", "done": False})],
        [json_mod.dumps({"message": ["list"], "done": False})],
        [json_mod.dumps({"message": {"content": 42}, "done": False})],
        [json_mod.dumps({"message": {"content": None}, "done": False})],
    ]
    for lines in bad_cases:
        tracker = {"stream": 0, "client": 0}
        with patch(
            "app.core.providers.httpx.AsyncClient",
            return_value=_make_fake_client(lines, tracker),
        ):
            with pytest.raises(ProviderError) as exc_info:
                asyncio.run(collect())
            assert exc_info.value.category == "malformed_response"
        assert tracker == {"stream": 1, "client": 1}


def test_stream_validation_failure_emits_error_and_does_not_persist_partial(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import json as json_mod
    from app.core.database import connect

    db_path = tmp_path / "m521-stream-val.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    get_settings.cache_clear()
    initialize_database(db_path)

    class _FakeResp:
        def raise_for_status(self):
            return None

        async def aiter_lines(self):
            yield json_mod.dumps({"message": {"content": "Partial "}, "done": False})
            yield json_mod.dumps({"message": {"content": 999}, "done": False})

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class _FakeClient:
        def stream(self, *args, **kwargs):
            return _FakeResp()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    try:
        with patch("app.core.providers.httpx.AsyncClient", return_value=_FakeClient()):
            with TestClient(app, base_url="http://127.0.0.1:8000") as client:
                resp = client.post(
                    "/api/chat/stream",
                    json={"message": "check malformed", "provider": "local"},
                    headers=_bearer(),
                )
        assert resp.status_code == 200
        assert "event: error" in resp.text
        assert '"category": "malformed_response"' in resp.text
        assert "event: done" not in resp.text

        with connect(db_path) as db:
            rows = db.execute("SELECT role, content FROM messages ORDER BY id").fetchall()
        assert [dict(r) for r in rows] == [{"role": "user", "content": "check malformed"}]
    finally:
        get_settings.cache_clear()
