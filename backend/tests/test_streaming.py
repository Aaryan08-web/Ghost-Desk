"""Tests for M4.2 SSE chat streaming, provider streaming, cancellation, and persistence."""

import asyncio
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from app.api.routes import format_sse_event
from app.core.config import Settings, get_settings
from app.core.database import connect, initialize_database
from app.core.providers import OllamaProvider, OpenAIProvider, ProviderError
from app.main import app


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}


def _parse_sse(raw: str) -> list[tuple[str, dict]]:
    events: list[tuple[str, dict]] = []
    for frame in raw.strip().split("\n\n"):
        if not frame.strip():
            continue
        event_name = ""
        data_lines: list[str] = []
        for line in frame.splitlines():
            if line.startswith("event:"):
                event_name = line[len("event:") :].strip()
            elif line.startswith("data:"):
                data_lines.append(line[len("data:") :].strip())
        events.append((event_name, json.loads("\n".join(data_lines))))
    return events


@pytest.fixture
def isolated_client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    db_path = tmp_path / "m42-stream.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    get_settings.cache_clear()
    initialize_database(db_path)
    try:
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            yield client, db_path
    finally:
        get_settings.cache_clear()


def test_format_sse_event_encodes_utf8_and_framing() -> None:
    frame = format_sse_event("delta", {"text": "Hello नमस्ते 🚀"})
    assert frame.startswith("event: delta\ndata: ")
    assert frame.endswith("\n\n")
    assert "नमस्ते" in frame
    parsed = _parse_sse(frame)
    assert parsed == [("delta", {"text": "Hello नमस्ते 🚀"})]


def test_stream_endpoint_requires_authentication(isolated_client) -> None:
    client, _ = isolated_client
    assert client.post("/api/chat/stream", json={"message": "hi"}).status_code == 401
    assert (
        client.post(
            "/api/chat/stream",
            json={"message": "hi"},
            headers={"Authorization": "Bearer wrong-token"},
        ).status_code
        == 401
    )


def test_stream_completion_persists_assistant_and_reuses_conversation(isolated_client) -> None:
    client, db_path = isolated_client
    created = client.post(
        "/api/conversations",
        json={"title": "Keep Manual Title"},
        headers=_bearer(),
    ).json()

    async def fake_stream(messages):
        yield "Hello "
        yield "world"
        yield "!"

    with patch(
        "app.core.providers.ModelRouter.stream",
        return_value=("local", fake_stream([])),
    ):
        response = client.post(
            "/api/chat/stream",
            json={
                "conversation_id": created["id"],
                "message": "Greet me",
                "provider": "local",
            },
            headers=_bearer(),
        )

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert response.headers["cache-control"] == "no-cache"
    assert response.headers["x-accel-buffering"] == "no"

    events = _parse_sse(response.text)
    assert events[0][0] == "start"
    assert events[0][1]["conversation_id"] == created["id"]
    assert events[0][1]["provider"] == "local"
    assert os.environ["GHOST_API_TOKEN"] not in response.text
    assert [data["text"] for name, data in events if name == "delta"] == [
        "Hello ",
        "world",
        "!",
    ]
    assert events[-1] == (
        "done",
        {
            "conversation_id": created["id"],
            "provider": "local",
            "status": "completed",
        },
    )

    with connect(db_path) as db:
        conv = db.execute(
            "SELECT title FROM conversations WHERE id=?",
            (created["id"],),
        ).fetchone()
        msgs = db.execute(
            "SELECT role, content, provider FROM messages WHERE conversation_id=? ORDER BY id",
            (created["id"],),
        ).fetchall()

    assert conv["title"] == "Keep Manual Title"
    assert [dict(m) for m in msgs] == [
        {"role": "user", "content": "Greet me", "provider": None},
        {"role": "assistant", "content": "Hello world!", "provider": "local"},
    ]


def test_stream_provider_error_does_not_persist_partial_assistant(isolated_client) -> None:
    client, db_path = isolated_client

    async def failing_stream():
        yield "Partial "
        raise ProviderError("Local model unavailable.")

    with patch(
        "app.core.providers.ModelRouter.stream",
        return_value=("local", failing_stream()),
    ):
        response = client.post(
            "/api/chat/stream",
            json={"message": "Trigger error", "provider": "local"},
            headers=_bearer(),
        )

    assert response.status_code == 200
    events = _parse_sse(response.text)
    assert events[0][0] == "start"
    conv_id = events[0][1]["conversation_id"]
    assert events[1] == ("delta", {"text": "Partial "})
    assert events[2] == (
        "error",
        {"message": "Local model unavailable.", "category": "provider_error"},
    )

    with connect(db_path) as db:
        msgs = db.execute(
            "SELECT role, content FROM messages WHERE conversation_id=? ORDER BY id",
            (conv_id,),
        ).fetchall()
    assert [dict(m) for m in msgs] == [{"role": "user", "content": "Trigger error"}]


def test_stream_disconnect_cancels_and_closes_provider_stream_without_persisting(
    isolated_client,
) -> None:
    client, db_path = isolated_client
    closed = {"flag": False}

    async def tracked_stream():
        try:
            yield "first "
            yield "second "
            yield "third"
        finally:
            closed["flag"] = True

    disconnect_checks = {"count": 0}

    async def fake_is_disconnected(self) -> bool:
        disconnect_checks["count"] += 1
        return disconnect_checks["count"] >= 2

    with (
        patch(
            "app.core.providers.ModelRouter.stream",
            return_value=("local", tracked_stream()),
        ),
        patch("starlette.requests.Request.is_disconnected", fake_is_disconnected),
    ):
        response = client.post(
            "/api/chat/stream",
            json={"message": "Cancel me", "provider": "local"},
            headers=_bearer(),
        )

    assert response.status_code == 200
    events = _parse_sse(response.text)
    conv_id = events[0][1]["conversation_id"]
    assert all(name != "done" for name, _ in events)
    assert closed["flag"] is True

    with connect(db_path) as db:
        msgs = db.execute(
            "SELECT role, content FROM messages WHERE conversation_id=? ORDER BY id",
            (conv_id,),
        ).fetchall()
    assert [dict(m) for m in msgs] == [{"role": "user", "content": "Cancel me"}]


def test_ollama_provider_stream_parses_ndjson_and_handles_errors() -> None:
    settings = Settings(ollama_base_url="http://127.0.0.1:11434", ollama_model="qwen2.5:3b")
    provider = OllamaProvider(settings)

    class _FakeResponse:
        def __init__(self, lines: list[str]) -> None:
            self._lines = lines

        def raise_for_status(self) -> None:
            return None

        async def aiter_lines(self):
            for line in self._lines:
                yield line

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class _FakeClient:
        def __init__(self, lines: list[str]) -> None:
            self._lines = lines

        def stream(self, *args, **kwargs):
            assert kwargs["json"]["stream"] is True
            return _FakeResponse(self._lines)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    lines = [
        "",
        json.dumps({"message": {"content": "Hi "}, "done": False}),
        json.dumps({"message": {"content": "नमस्ते"}, "done": False}),
        json.dumps({"message": {"content": ""}, "done": True}),
    ]

    async def collect() -> list[str]:
        return [chunk async for chunk in provider.stream([{"role": "user", "content": "hi"}])]

    with patch("app.core.providers.httpx.AsyncClient", return_value=_FakeClient(lines)):
        assert asyncio.run(collect()) == ["Hi ", "नमस्ते"]

    with patch("app.core.providers.httpx.AsyncClient", return_value=_FakeClient(["{bad json"])):
        with pytest.raises(ProviderError, match="malformed"):
            asyncio.run(collect())


def test_openai_provider_stream_parses_deltas_and_closes_stream() -> None:
    settings = Settings(openai_api_key="sk-test-dummy-not-real", openai_model="gpt-4.1-mini")
    provider = OpenAIProvider(settings)
    stream_closes = {"count": 0}
    client_closes = {"count": 0}

    class _FakeOpenAIStream:
        def __aiter__(self):
            return self._gen()

        async def _gen(self):
            yield SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content=None))])
            yield SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content="Cloud "))])
            yield SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content="reply"))])

        async def close(self):
            stream_closes["count"] += 1

    async def fake_create(**kwargs):
        assert kwargs["stream"] is True
        return _FakeOpenAIStream()

    async def fake_client_close():
        client_closes["count"] += 1

    async def collect() -> list[str]:
        return [chunk async for chunk in provider.stream([{"role": "user", "content": "hi"}])]

    with (
        patch.object(provider.client.chat.completions, "create", side_effect=fake_create),
        patch.object(provider.client, "close", side_effect=fake_client_close),
    ):
        result = asyncio.run(collect())
        # Calling aclose() again must be a no-op (no double close).
        asyncio.run(provider.aclose())

    assert result == ["Cloud ", "reply"]
    assert stream_closes["count"] == 1
    assert client_closes["count"] == 1


def test_openai_provider_stream_cleans_up_on_error_and_cancellation() -> None:
    # 1. Error during streaming closes both stream and client.
    settings = Settings(openai_api_key="sk-test-dummy-not-real", openai_model="gpt-4.1-mini")
    provider_err = OpenAIProvider(settings)
    err_closes = {"stream": 0, "client": 0}

    class _FailingStream:
        def __aiter__(self):
            return self._gen()

        async def _gen(self):
            yield SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content="part"))])
            raise RuntimeError("boom-secret-detail")

        async def close(self):
            err_closes["stream"] += 1

    async def fake_err_create(**kwargs):
        return _FailingStream()

    async def fake_err_client_close():
        err_closes["client"] += 1

    async def run_err():
        return [c async for c in provider_err.stream([{"role": "user", "content": "hi"}])]

    with (
        patch.object(provider_err.client.chat.completions, "create", side_effect=fake_err_create),
        patch.object(provider_err.client, "close", side_effect=fake_err_client_close),
    ):
        with pytest.raises(ProviderError, match="RuntimeError"):
            asyncio.run(run_err())

    assert err_closes == {"stream": 1, "client": 1}

    # 2. Cancellation propagates CancelledError and closes both stream and client.
    provider_cancel = OpenAIProvider(settings)
    cancel_closes = {"stream": 0, "client": 0}

    class _SlowStream:
        def __aiter__(self):
            return self._gen()

        async def _gen(self):
            yield SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content="hi"))])
            await asyncio.sleep(10)

        async def close(self):
            cancel_closes["stream"] += 1

    async def fake_cancel_create(**kwargs):
        return _SlowStream()

    async def fake_cancel_client_close():
        cancel_closes["client"] += 1

    async def run_cancel():
        gen = provider_cancel.stream([{"role": "user", "content": "hi"}])
        first = await gen.__anext__()
        assert first == "hi"
        await gen.aclose()

    with (
        patch.object(
            provider_cancel.client.chat.completions,
            "create",
            side_effect=fake_cancel_create,
        ),
        patch.object(provider_cancel.client, "close", side_effect=fake_cancel_client_close),
    ):
        asyncio.run(run_cancel())

    assert cancel_closes == {"stream": 1, "client": 1}


def test_openai_provider_generate_closes_client_on_success_and_error() -> None:
    settings = Settings(openai_api_key="sk-test-dummy-not-real", openai_model="gpt-4.1-mini")

    p_ok = OpenAIProvider(settings)
    ok_closes = {"count": 0}

    async def fake_ok_create(**kwargs):
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content="answer"))]
        )

    async def fake_ok_close():
        ok_closes["count"] += 1

    with (
        patch.object(p_ok.client.chat.completions, "create", side_effect=fake_ok_create),
        patch.object(p_ok.client, "close", side_effect=fake_ok_close),
    ):
        assert asyncio.run(p_ok.generate([{"role": "user", "content": "hi"}])) == "answer"
    assert ok_closes["count"] == 1

    p_fail = OpenAIProvider(settings)
    fail_closes = {"count": 0}

    async def fake_fail_create(**kwargs):
        raise RuntimeError("secret-boom")

    async def fake_fail_close():
        fail_closes["count"] += 1

    with (
        patch.object(p_fail.client.chat.completions, "create", side_effect=fake_fail_create),
        patch.object(p_fail.client, "close", side_effect=fake_fail_close),
    ):
        with pytest.raises(ProviderError, match="RuntimeError"):
            asyncio.run(p_fail.generate([{"role": "user", "content": "hi"}]))
    assert fail_closes["count"] == 1
