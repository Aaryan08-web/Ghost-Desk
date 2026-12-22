"""Tests for M5.4 resource-aware model lifecycle management and concurrency."""

import asyncio
import os
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
import httpx
import pytest

from app.core.config import Settings, get_settings
from app.core.database import connect, initialize_database
from app.core.model_lifecycle import (
    LifecycleBusyError,
    ModelLifecycleCoordinator,
    assess_configured_model,
    lifecycle_coordinator,
    load_configured_model,
    unload_configured_model,
)
from app.main import app


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}


def _make_diagnostics(
    *,
    ollama_available: bool = True,
    tags_status: str = "ok",
    ps_status: str = "ok",
    installed: list[str] | None = None,
    running: list[str] | None = None,
    available_ram: int | None = 8 * 1024**3,
    total_ram: int | None = 16 * 1024**3,
    gpu_available: bool = True,
    available_vram: int | None = 5 * 1024**3,
    total_vram: int | None = 6 * 1024**3,
) -> dict:
    return {
        "timestamp": "2026-12-22T07:35:00+00:00",
        "host": {
            "platform": "Windows",
            "platform_release": "11",
            "architecture": "AMD64",
            "cpu": {"name": "Test CPU", "physical_cores": 6, "logical_cores": 12, "utilization_percent": None},
            "memory": {
                "total_bytes": total_ram,
                "available_bytes": available_ram,
                "used_bytes": (total_ram - available_ram) if (total_ram and available_ram is not None) else None,
                "percent": 50.0 if (total_ram and available_ram is not None) else None,
            },
        },
        "process": {"pid": os.getpid(), "memory_rss_bytes": 50_000_000, "memory_percent": 0.3, "cpu_percent": None},
        "gpu": {
            "available": gpu_available,
            "source": "nvidia-smi",
            "status": "ok" if gpu_available else "unavailable",
            "message": None if gpu_available else "NVIDIA GPU telemetry unavailable.",
            "devices": (
                [
                    {
                        "name": "Test GPU",
                        "vram_total_bytes": total_vram,
                        "vram_used_bytes": (total_vram - available_vram) if (total_vram and available_vram is not None) else None,
                        "vram_free_bytes": available_vram,
                        "utilization_percent": 5.0,
                        "temperature_c": 40.0,
                    }
                ]
                if gpu_available
                else []
            ),
        },
        "ollama": {
            "available": ollama_available,
            "base_url": "http://127.0.0.1:11434",
            "configured_model": "qwen2.5:3b",
            "configured_num_ctx": 4096,
            "configured_keep_alive": "5m",
            "status": "connected" if ollama_available else "unreachable",
            "tags_status": tags_status if ollama_available else "unavailable",
            "ps_status": ps_status if ollama_available else "unavailable",
            "message": None if ollama_available else "Could not reach Ollama.",
            "version": "0.40.25" if ollama_available else None,
            "installed_models": [{"name": m, "size_bytes": 1_900_000_000} for m in (installed or [])],
            "running_models": [{"name": m, "size_bytes": 2_200_000_000, "size_vram_bytes": 2_000_000_000} for m in (running or [])],
        },
    }


def test_assessment_statuses_and_warnings() -> None:
    s = Settings(ollama_model="qwen2.5:3b", ollama_num_ctx=4096, ollama_keep_alive="5m")
    coord = ModelLifecycleCoordinator()

    # Ready
    with patch("app.core.model_lifecycle.collect_runtime_diagnostics", new=AsyncMock(return_value=_make_diagnostics(installed=["qwen2.5:3b"], running=[]))):
        r = asyncio.run(assess_configured_model(s, coordinator=coord))
    assert r["status"] == "ready"
    assert r["installed"] is True and r["loaded"] is False
    assert r["can_load"] is True and r["can_unload"] is False
    assert any("advisory" in w.lower() for w in r["warnings"])

    # Already loaded
    with patch("app.core.model_lifecycle.collect_runtime_diagnostics", new=AsyncMock(return_value=_make_diagnostics(installed=["qwen2.5:3b"], running=["qwen2.5:3b"]))):
        r = asyncio.run(assess_configured_model(s, coordinator=coord))
    assert r["status"] == "already_loaded"
    assert r["can_load"] is False and r["can_unload"] is True

    # Missing model
    with patch("app.core.model_lifecycle.collect_runtime_diagnostics", new=AsyncMock(return_value=_make_diagnostics(installed=[], running=[]))):
        r = asyncio.run(assess_configured_model(s, coordinator=coord))
    assert r["status"] == "model_not_installed"
    assert r["can_load"] is False and r["can_unload"] is False

    # Ollama unavailable
    with patch("app.core.model_lifecycle.collect_runtime_diagnostics", new=AsyncMock(return_value=_make_diagnostics(ollama_available=False))):
        r = asyncio.run(assess_configured_model(s, coordinator=coord))
    assert r["status"] == "ollama_unavailable"

    # Low memory & GPU unavailable
    with patch("app.core.model_lifecycle.collect_runtime_diagnostics", new=AsyncMock(return_value=_make_diagnostics(installed=["qwen2.5:3b"], available_ram=1 * 1024**3, gpu_available=False, available_vram=None, total_vram=None))):
        r = asyncio.run(assess_configured_model(s, coordinator=coord))
    assert r["status"] == "low_memory"
    assert r["available_vram_bytes"] is None  # never fabricated as 0
    assert r["can_load"] is True  # advisory, does not block explicit user action

    # Unknown RAM
    with patch("app.core.model_lifecycle.collect_runtime_diagnostics", new=AsyncMock(return_value=_make_diagnostics(installed=["qwen2.5:3b"], available_ram=None, total_ram=None, gpu_available=False))):
        r = asyncio.run(assess_configured_model(s, coordinator=coord))
    assert r["status"] == "unknown"

    # Keep-alive 0
    s0 = Settings(ollama_model="qwen2.5:3b", ollama_keep_alive="0")
    with patch("app.core.model_lifecycle.collect_runtime_diagnostics", new=AsyncMock(return_value=_make_diagnostics(installed=["qwen2.5:3b"], running=[]))):
        r = asyncio.run(assess_configured_model(s0, coordinator=coord))
    assert r["status"] == "keep_alive_disabled"
    assert r["can_load"] is False


def test_load_model_preflight_execution_and_ps_verification() -> None:
    s = Settings(ollama_model="qwen2.5:3b", ollama_num_ctx=8192, ollama_keep_alive="10m")
    coord = ModelLifecycleCoordinator()
    posted: list[dict] = []

    class _FakeResp:
        status_code = 200

        def json(self):
            return {"done": True}

    class _FakeClient:
        async def post(self, url: str, json: dict):
            assert url.endswith("/api/chat")
            posted.append(json)
            return _FakeResp()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    # 1. Success verified via /api/ps
    with (
        patch("app.core.model_lifecycle.collect_runtime_diagnostics", new=AsyncMock(return_value=_make_diagnostics(installed=["qwen2.5:3b"], running=[]))),
        patch("app.core.model_lifecycle.httpx.AsyncClient", return_value=_FakeClient()),
        patch("app.core.model_lifecycle.discover_ollama_runtime", new=AsyncMock(return_value={"available": True, "ps_status": "ok", "running_models": [{"name": "qwen2.5:3b"}]})),
    ):
        code, body = asyncio.run(load_configured_model(s, coordinator=coord))
    assert code == 200 and body["ok"] is True and body["status"] == "loaded"
    assert posted == [
        {
            "model": "qwen2.5:3b",
            "messages": [],
            "stream": False,
            "options": {"num_ctx": 8192},
            "keep_alive": "10m",
        }
    ]
    assert coord.snapshot()["lifecycle_operation"] is None

    # 2. Verification failure (HTTP 200 but not in /api/ps)
    with (
        patch("app.core.model_lifecycle.collect_runtime_diagnostics", new=AsyncMock(return_value=_make_diagnostics(installed=["qwen2.5:3b"], running=[]))),
        patch("app.core.model_lifecycle.httpx.AsyncClient", return_value=_FakeClient()),
        patch("app.core.model_lifecycle.discover_ollama_runtime", new=AsyncMock(return_value={"available": True, "ps_status": "ok", "running_models": []})),
    ):
        code, body = asyncio.run(load_configured_model(s, coordinator=coord))
    assert code == 502 and body["ok"] is False and body["status"] == "verification_failed"

    # 3. Already loaded avoids redundant POST
    posted.clear()
    with patch("app.core.model_lifecycle.collect_runtime_diagnostics", new=AsyncMock(return_value=_make_diagnostics(installed=["qwen2.5:3b"], running=["qwen2.5:3b"]))):
        code, body = asyncio.run(load_configured_model(s, coordinator=coord))
    assert code == 200 and body["status"] == "already_loaded" and posted == []

    # 4. Keep-alive 0 refuses persistent load
    s0 = Settings(ollama_model="qwen2.5:3b", ollama_keep_alive="0")
    with patch("app.core.model_lifecycle.collect_runtime_diagnostics", new=AsyncMock(return_value=_make_diagnostics(installed=["qwen2.5:3b"], running=[]))):
        code, body = asyncio.run(load_configured_model(s0, coordinator=coord))
    assert code == 409 and body["status"] == "keep_alive_disabled" and posted == []

    # 5. Missing model returns 404 without downloading
    with patch("app.core.model_lifecycle.collect_runtime_diagnostics", new=AsyncMock(return_value=_make_diagnostics(installed=[], running=[]))):
        code, body = asyncio.run(load_configured_model(s, coordinator=coord))
    assert code == 404 and body["status"] == "model_not_installed" and posted == []

    # 6. Timeout handled safely and lock released
    class _TimeoutClient:
        async def post(self, url: str, json: dict):
            raise httpx.ReadTimeout("timeout")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    with (
        patch("app.core.model_lifecycle.collect_runtime_diagnostics", new=AsyncMock(return_value=_make_diagnostics(installed=["qwen2.5:3b"], running=[]))),
        patch("app.core.model_lifecycle.httpx.AsyncClient", return_value=_TimeoutClient()),
    ):
        code, body = asyncio.run(load_configured_model(s, coordinator=coord))
    assert code == 504 and body["ok"] is False
    assert coord.snapshot()["lifecycle_operation"] is None


def test_unload_model_execution_and_ps_verification() -> None:
    s = Settings(ollama_model="qwen2.5:3b")
    coord = ModelLifecycleCoordinator()
    posted: list[dict] = []

    class _FakeResp:
        status_code = 200

        def json(self):
            return {"done": True}

    class _FakeClient:
        async def post(self, url: str, json: dict):
            posted.append(json)
            return _FakeResp()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    # 1. Successful unload verified absent via /api/ps
    with (
        patch(
            "app.core.model_lifecycle.discover_ollama_runtime",
            new=AsyncMock(
                side_effect=[
                    {"available": True, "ps_status": "ok", "running_models": [{"name": "qwen2.5:3b"}]},
                    {"available": True, "ps_status": "ok", "running_models": []},
                ]
            ),
        ),
        patch("app.core.model_lifecycle.httpx.AsyncClient", return_value=_FakeClient()),
    ):
        code, body = asyncio.run(unload_configured_model(s, coordinator=coord))
    assert code == 200 and body["ok"] is True and body["status"] == "unloaded"
    assert posted == [{"model": "qwen2.5:3b", "messages": [], "stream": False, "keep_alive": 0}]

    # 2. Already unloaded returns safely
    posted.clear()
    with patch(
        "app.core.model_lifecycle.discover_ollama_runtime",
        new=AsyncMock(return_value={"available": True, "ps_status": "ok", "running_models": []}),
    ):
        code, body = asyncio.run(unload_configured_model(s, coordinator=coord))
    assert code == 200 and body["status"] == "already_unloaded" and posted == []

    # 3. Still loaded after POST reports verification_failed (NOT success)
    with (
        patch(
            "app.core.model_lifecycle.discover_ollama_runtime",
            new=AsyncMock(
                side_effect=[
                    {"available": True, "ps_status": "ok", "running_models": [{"name": "qwen2.5:3b"}]},
                    {"available": True, "ps_status": "ok", "running_models": [{"name": "qwen2.5:3b"}]},
                ]
            ),
        ),
        patch("app.core.model_lifecycle.httpx.AsyncClient", return_value=_FakeClient()),
    ):
        code, body = asyncio.run(unload_configured_model(s, coordinator=coord))
    assert code == 502 and body["ok"] is False and body["status"] == "verification_failed"
    assert coord.snapshot()["lifecycle_operation"] is None


def test_lifecycle_coordinator_concurrency_and_cleanup() -> None:
    coord = ModelLifecycleCoordinator()

    async def scenario():
        # Active local generation blocks load & unload
        async with coord.local_generation():
            assert coord.snapshot()["active_local_generations"] == 1
            with pytest.raises(LifecycleBusyError):
                async with coord.lifecycle_action("loading"):
                    pass
            with pytest.raises(LifecycleBusyError):
                async with coord.lifecycle_action("unloading"):
                    pass
        assert coord.snapshot()["active_local_generations"] == 0

        # Active lifecycle op blocks new local generation
        async with coord.lifecycle_action("loading"):
            with pytest.raises(LifecycleBusyError):
                async with coord.local_generation():
                    pass
        assert coord.snapshot()["lifecycle_operation"] is None

        # Error inside local_generation still releases counter
        with pytest.raises(RuntimeError, match="boom"):
            async with coord.local_generation():
                raise RuntimeError("boom")
        assert coord.snapshot()["active_local_generations"] == 0

        # Cancellation inside lifecycle_action still releases lock
        with pytest.raises(asyncio.CancelledError):
            async with coord.lifecycle_action("unloading"):
                raise asyncio.CancelledError()
        assert coord.snapshot()["lifecycle_operation"] is None

    asyncio.run(scenario())


def test_lifecycle_routes_auth_busy_and_no_db_pollution(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "m54-routes.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-must-not-leak")
    get_settings.cache_clear()
    initialize_database(db_path)
    lifecycle_coordinator.reset()

    try:
        with (
            patch(
                "app.core.model_lifecycle.collect_runtime_diagnostics",
                new=AsyncMock(return_value=_make_diagnostics(installed=["qwen2.5:3b"], running=[])),
            ),
            patch(
                "app.core.model_lifecycle.discover_ollama_runtime",
                new=AsyncMock(return_value={"available": True, "ps_status": "ok", "running_models": []}),
            ),
        ):
            with TestClient(app, base_url="http://127.0.0.1:8000") as client:
                assert client.get("/api/runtime/models/assessment").status_code == 401
                assert client.post("/api/runtime/models/load").status_code == 401
                assert client.post("/api/runtime/models/unload").status_code == 401

                assess = client.get("/api/runtime/models/assessment", headers=_bearer())
                assert assess.status_code == 200
                assert "sk-secret-must-not-leak" not in assess.text
                assert os.environ["GHOST_API_TOKEN"] not in assess.text

                unload = client.post("/api/runtime/models/unload", headers=_bearer())
                assert unload.status_code == 200
                assert unload.json()["status"] == "already_unloaded"

        with connect(db_path) as db:
            assert db.execute("SELECT COUNT(*) FROM conversations").fetchone()[0] == 0
            assert db.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 0
    finally:
        lifecycle_coordinator.reset()
        get_settings.cache_clear()


def test_fail_safe_on_unknown_tags_or_ps_state() -> None:
    s = Settings(ollama_model="qwen2.5:3b", ollama_num_ctx=4096, ollama_keep_alive="5m")
    coord = ModelLifecycleCoordinator()

    # Assessment: /api/tags unknown -> installed is None, NOT Missing, can_load False
    with patch(
        "app.core.model_lifecycle.collect_runtime_diagnostics",
        new=AsyncMock(return_value=_make_diagnostics(tags_status="http_error", installed=[], running=[])),
    ):
        a_tags = asyncio.run(assess_configured_model(s, coordinator=coord))
    assert a_tags["status"] == "unknown"
    assert a_tags["installed"] is None
    assert a_tags["loaded"] is False
    assert a_tags["can_load"] is False
    assert a_tags["can_unload"] is False

    # Assessment: /api/ps unknown -> loaded is None, NOT Not loaded, both actions False
    with patch(
        "app.core.model_lifecycle.collect_runtime_diagnostics",
        new=AsyncMock(return_value=_make_diagnostics(ps_status="parse_error", installed=["qwen2.5:3b"], running=[])),
    ):
        a_ps = asyncio.run(assess_configured_model(s, coordinator=coord))
    assert a_ps["status"] == "unknown"
    assert a_ps["installed"] is True
    assert a_ps["loaded"] is None
    assert a_ps["can_load"] is False
    assert a_ps["can_unload"] is False

    # Load preflight refuses to send POST when /api/tags or /api/ps is unknown
    with patch("app.core.model_lifecycle.httpx.AsyncClient") as mock_client:
        for kw in ({"tags_status": "timeout"}, {"ps_status": "http_error"}):
            with patch(
                "app.core.model_lifecycle.collect_runtime_diagnostics",
                new=AsyncMock(return_value=_make_diagnostics(installed=["qwen2.5:3b"], running=[], **kw)),
            ):
                code, body = asyncio.run(load_configured_model(s, coordinator=coord))
            assert code == 502 and body["status"] == "runtime_state_unknown"
        mock_client.assert_not_called()

    # Unload preflight NEVER returns already_unloaded when /api/ps fails
    for bad_status in ("http_error", "timeout", "parse_error", "unavailable"):
        with (
            patch(
                "app.core.model_lifecycle.discover_ollama_runtime",
                new=AsyncMock(return_value={"available": True, "ps_status": bad_status, "running_models": []}),
            ),
            patch("app.core.model_lifecycle.httpx.AsyncClient") as mock_client,
        ):
            code, body = asyncio.run(unload_configured_model(s, coordinator=coord))
        assert code == 502
        assert body["status"] == "runtime_state_unknown"
        assert body["loaded"] is None
        mock_client.assert_not_called()

    # Post-unload verification failure when /api/ps returns non-ok
    class _OkPostResp:
        status_code = 200

        def json(self):
            return {"done": True}

    class _OkPostClient:
        async def post(self, url: str, json: dict):
            return _OkPostResp()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    with (
        patch(
            "app.core.model_lifecycle.discover_ollama_runtime",
            new=AsyncMock(
                side_effect=[
                    {"available": True, "ps_status": "ok", "running_models": [{"name": "qwen2.5:3b"}]},
                    {"available": True, "ps_status": "parse_error", "running_models": []},
                ]
            ),
        ),
        patch("app.core.model_lifecycle.httpx.AsyncClient", return_value=_OkPostClient()),
    ):
        code, body = asyncio.run(unload_configured_model(s, coordinator=coord))
    assert code == 502 and body["ok"] is False and body["status"] == "verification_failed"


def test_lifecycle_end_to_end_rejects_malformed_ollama_entries() -> None:
    s = Settings(ollama_model="qwen2.5:3b", ollama_num_ctx=4096, ollama_keep_alive="5m")
    coord = ModelLifecycleCoordinator()

    class _Resp:
        def __init__(self, status_code: int, payload) -> None:
            self.status_code = status_code
            self._payload = payload

        def json(self):
            return self._payload

    def _make_client(tags_payload, ps_payload, post_calls: list[dict]):
        class _C:
            async def get(self, url: str):
                if url.endswith("/api/version"):
                    return _Resp(200, {"version": "0.40.25"})
                if url.endswith("/api/tags"):
                    return _Resp(200, tags_payload)
                return _Resp(200, ps_payload)

            async def post(self, url: str, json: dict):
                post_calls.append({"url": url, "json": json})
                return _Resp(200, {"done": True})

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        return _C()

    # 1. Malformed /api/tags entry -> installed=None, status=unknown, load refused with no POST
    post_calls: list[dict] = []
    bad_tags = {"models": [{"name": "qwen2.5:3b"}, {"name": "   "}]}
    with (
        patch(
            "app.core.resource_monitor.httpx.AsyncClient",
            return_value=_make_client(bad_tags, {"models": []}, post_calls),
        ),
        patch("app.core.model_lifecycle.httpx.AsyncClient", return_value=_make_client(bad_tags, {"models": []}, post_calls)),
    ):
        a = asyncio.run(assess_configured_model(s, coordinator=coord))
    assert a["installed"] is None
    assert a["loaded"] is False
    assert a["status"] == "unknown"
    assert a["can_load"] is False

    with (
        patch(
            "app.core.resource_monitor.httpx.AsyncClient",
            return_value=_make_client(bad_tags, {"models": []}, post_calls),
        ),
        patch("app.core.model_lifecycle.httpx.AsyncClient", return_value=_make_client(bad_tags, {"models": []}, post_calls)),
    ):
        code, body = asyncio.run(load_configured_model(s, coordinator=coord))
    assert code == 502 and body["status"] == "runtime_state_unknown"
    assert post_calls == []

    # 2. Malformed /api/ps entry -> loaded=None, status=unknown, unload refused (NOT already_unloaded) with no POST
    bad_ps = {"models": [{"name": "qwen2.5:3b"}, None]}
    with patch(
        "app.core.resource_monitor.httpx.AsyncClient",
        return_value=_make_client({"models": [{"name": "qwen2.5:3b"}]}, bad_ps, post_calls),
    ):
        a_ps = asyncio.run(assess_configured_model(s, coordinator=coord))
    assert a_ps["installed"] is True
    assert a_ps["loaded"] is None
    assert a_ps["status"] == "unknown"
    assert a_ps["can_load"] is False
    assert a_ps["can_unload"] is False

    with (
        patch(
            "app.core.resource_monitor.httpx.AsyncClient",
            return_value=_make_client({"models": [{"name": "qwen2.5:3b"}]}, bad_ps, post_calls),
        ),
        patch(
            "app.core.model_lifecycle.httpx.AsyncClient",
            return_value=_make_client({"models": [{"name": "qwen2.5:3b"}]}, bad_ps, post_calls),
        ),
    ):
        code, body = asyncio.run(unload_configured_model(s, coordinator=coord))
    assert code == 502 and body["status"] == "runtime_state_unknown"
    assert body["loaded"] is None
    assert post_calls == []

    # 3. Post-load with malformed /api/ps entry -> verification_failed
    post_calls = []
    with (
        patch(
            "app.core.resource_monitor.httpx.AsyncClient",
            side_effect=[
                _make_client({"models": [{"name": "qwen2.5:3b"}]}, {"models": []}, post_calls),
                _make_client({"models": [{"name": "qwen2.5:3b"}]}, bad_ps, post_calls),
            ],
        ),
        patch(
            "app.core.model_lifecycle.httpx.AsyncClient",
            return_value=_make_client({"models": [{"name": "qwen2.5:3b"}]}, {"models": []}, post_calls),
        ),
    ):
        code, body = asyncio.run(load_configured_model(s, coordinator=coord))
    assert code == 502 and body["ok"] is False and body["status"] == "verification_failed"
    assert len(post_calls) == 1
