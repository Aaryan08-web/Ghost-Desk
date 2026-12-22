"""Unit and API tests for M5.1 hardware discovery and Ollama runtime diagnostics."""

import asyncio
import os
from pathlib import Path
import subprocess
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
import httpx
import pytest

from app.core.config import get_settings
from app.core.database import connect, initialize_database
from app.core.resource_monitor import (
    discover_cpu_info,
    discover_gpu_info,
    discover_memory_info,
    discover_ollama_runtime,
    discover_process_info,
    parse_nvidia_smi_output,
)
from app.main import app


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}


def test_parse_nvidia_smi_single_and_multiple_gpus_and_optional_na() -> None:
    raw = (
        "NVIDIA GeForce RTX 3050, 6144, 1024, 5120, 12, 46\n"
        "NVIDIA Test GPU 2, 12288, 2048, 10240, N/A, [Not Supported]\n"
    )
    devices = parse_nvidia_smi_output(raw)
    assert len(devices) == 2
    assert devices[0]["name"] == "NVIDIA GeForce RTX 3050"
    assert devices[0]["vram_total_bytes"] == 6144 * 1024 * 1024
    assert devices[0]["vram_used_bytes"] == 1024 * 1024 * 1024
    assert devices[0]["vram_free_bytes"] == 5120 * 1024 * 1024
    assert devices[0]["utilization_percent"] == 12.0
    assert devices[0]["temperature_c"] == 46.0

    assert devices[1]["name"] == "NVIDIA Test GPU 2"
    assert devices[1]["utilization_percent"] is None
    assert devices[1]["temperature_c"] is None


def test_discover_gpu_unavailable_timeout_error_and_malformed() -> None:
    with patch("app.core.resource_monitor.shutil.which", return_value=None):
        res = discover_gpu_info()
    assert res["available"] is False
    assert res["status"] == "unavailable"
    assert res["devices"] == []

    with (
        patch("app.core.resource_monitor.shutil.which", return_value="C:/nvidia-smi.exe"),
        patch(
            "app.core.resource_monitor.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="nvidia-smi", timeout=2.5),
        ),
    ):
        res_timeout = discover_gpu_info()
    assert res_timeout["available"] is False
    assert res_timeout["status"] == "timeout"

    with (
        patch("app.core.resource_monitor.shutil.which", return_value="C:/nvidia-smi.exe"),
        patch(
            "app.core.resource_monitor.subprocess.run",
            return_value=subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="err"),
        ),
    ):
        res_err = discover_gpu_info()
    assert res_err["available"] is False
    assert res_err["status"] == "error"

    with (
        patch("app.core.resource_monitor.shutil.which", return_value="C:/nvidia-smi.exe"),
        patch(
            "app.core.resource_monitor.subprocess.run",
            return_value=subprocess.CompletedProcess(
                args=[], returncode=0, stdout="bad,row", stderr=""
            ),
        ),
    ):
        res_bad = discover_gpu_info()
    assert res_bad["available"] is False
    assert res_bad["status"] == "parse_error"


def test_cpu_memory_and_process_discovery_return_safe_structures() -> None:
    cpu = discover_cpu_info()
    assert "name" in cpu
    assert "physical_cores" in cpu
    assert "logical_cores" in cpu
    assert cpu["utilization_percent"] is None

    mem = discover_memory_info()
    assert set(mem.keys()) == {"total_bytes", "available_bytes", "used_bytes", "percent"}
    if mem["total_bytes"] is not None:
        assert mem["total_bytes"] > 0
        assert mem["used_bytes"] == mem["total_bytes"] - mem["available_bytes"]

    proc = discover_process_info(mem["total_bytes"])
    assert proc["pid"] == os.getpid()
    if proc["memory_rss_bytes"] is not None:
        assert proc["memory_rss_bytes"] > 0


def test_ollama_runtime_discovery_connected_and_failures() -> None:
    class _FakeResp:
        def __init__(self, status_code: int, payload: dict) -> None:
            self.status_code = status_code
            self._payload = payload

        def json(self) -> dict:
            return self._payload

    class _FakeClient:
        async def get(self, url: str):
            if url.endswith("/api/version"):
                return _FakeResp(200, {"version": "0.40.25"})
            if url.endswith("/api/tags"):
                return _FakeResp(
                    200,
                    {
                        "models": [
                            {
                                "name": "qwen2.5:3b",
                                "size": 1929912432,
                                "digest": "should-not-be-returned",
                                "details": {
                                    "family": "qwen2",
                                    "parameter_size": "3.1B",
                                    "quantization_level": "Q4_K_M",
                                },
                            },
                            {"name": "llama3.2:3b", "size": 2000000000, "details": {}},
                        ]
                    },
                )
            if url.endswith("/api/ps"):
                return _FakeResp(
                    200,
                    {
                        "models": [
                            {
                                "name": "qwen2.5:3b",
                                "size": 2500000000,
                                "size_vram": 2400000000,
                                "expires_at": "2026-12-21T20:10:00Z",
                            }
                        ]
                    },
                )
            raise AssertionError(f"Unexpected URL: {url}")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    with patch("app.core.resource_monitor.httpx.AsyncClient", return_value=_FakeClient()):
        result = asyncio.run(discover_ollama_runtime("http://127.0.0.1:11434/", "qwen2.5:3b"))

    assert result["available"] is True
    assert result["status"] == "connected"
    assert result["version"] == "0.40.25"
    assert [m["name"] for m in result["installed_models"]] == ["llama3.2:3b", "qwen2.5:3b"]
    assert "digest" not in str(result["installed_models"])
    assert [m["name"] for m in result["running_models"]] == ["qwen2.5:3b"]
    assert result["running_models"][0]["size_vram_bytes"] == 2400000000

    # Connection error
    class _UnreachableClient:
        async def get(self, url: str):
            raise httpx.ConnectError("refused")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    with patch("app.core.resource_monitor.httpx.AsyncClient", return_value=_UnreachableClient()):
        down = asyncio.run(discover_ollama_runtime("http://127.0.0.1:11434", "qwen2.5:3b"))
    assert down["available"] is False
    assert down["status"] == "unreachable"
    assert down["installed_models"] == []
    assert down["running_models"] == []

    # Timeout
    class _TimeoutClient:
        async def get(self, url: str):
            raise httpx.TimeoutException("timeout")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    with patch("app.core.resource_monitor.httpx.AsyncClient", return_value=_TimeoutClient()):
        timed_out = asyncio.run(discover_ollama_runtime("http://127.0.0.1:11434", "qwen2.5:3b"))
    assert timed_out["available"] is False
    assert timed_out["status"] == "timeout"

    # Non-200 HTTP responses must NOT report available=True.
    for code in (401, 403, 404, 500):
        class _HttpErrClient:
            async def get(self, url: str):
                return _FakeResp(code, {"error": "secret-body-must-not-leak"})

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        with patch("app.core.resource_monitor.httpx.AsyncClient", return_value=_HttpErrClient()):
            err_res = asyncio.run(discover_ollama_runtime("http://127.0.0.1:11434", "qwen2.5:3b"))
        assert err_res["available"] is False
        assert err_res["status"] == "http_error"
        assert "secret-body-must-not-leak" not in str(err_res)

    # /api/ps failure must NOT mark an otherwise reachable Ollama service as unavailable.
    class _PartialClient:
        async def get(self, url: str):
            if url.endswith("/api/version"):
                return _FakeResp(200, {"version": "0.40.25"})
            if url.endswith("/api/tags"):
                return _FakeResp(200, {"models": [{"name": "qwen2.5:3b", "size": 100}]})
            return _FakeResp(500, {"error": "ps unavailable"})

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    with patch("app.core.resource_monitor.httpx.AsyncClient", return_value=_PartialClient()):
        partial = asyncio.run(discover_ollama_runtime("http://127.0.0.1:11434", "qwen2.5:3b"))
    assert partial["available"] is True
    assert partial["status"] == "partial"
    assert partial["ps_status"] == "http_error"
    assert [m["name"] for m in partial["installed_models"]] == ["qwen2.5:3b"]
    assert partial["running_models"] == []


def test_ollama_tags_and_ps_parse_errors_and_valid_empty_lists() -> None:
    class _Resp:
        def __init__(self, status_code: int, payload, *, raise_json: bool = False) -> None:
            self.status_code = status_code
            self._payload = payload
            self._raise_json = raise_json

        def json(self):
            if self._raise_json:
                raise ValueError("invalid json")
            return self._payload

    def _client(version_r, tags_r, ps_r):
        class _C:
            async def get(self, url: str):
                if url.endswith("/api/version"):
                    if isinstance(version_r, BaseException):
                        raise version_r
                    return version_r
                if url.endswith("/api/tags"):
                    if isinstance(tags_r, BaseException):
                        raise tags_r
                    return tags_r
                if isinstance(ps_r, BaseException):
                    raise ps_r
                return ps_r

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        return _C()

    # Valid empty lists -> tags_status == ok, ps_status == ok
    with patch(
        "app.core.resource_monitor.httpx.AsyncClient",
        return_value=_client(_Resp(200, {"version": "0.40.25"}), _Resp(200, {"models": []}), _Resp(200, {"models": []})),
    ):
        ok_empty = asyncio.run(discover_ollama_runtime("http://127.0.0.1:11434", "qwen2.5:3b"))
    assert ok_empty["status"] == "connected"
    assert ok_empty["tags_status"] == "ok"
    assert ok_empty["ps_status"] == "ok"

    # /api/tags malformed JSON & unexpected structure -> parse_error (not ok!)
    for bad_tags in (_Resp(200, None, raise_json=True), _Resp(200, {"wrong": []}), _Resp(200, {"models": "nope"})):
        with patch(
            "app.core.resource_monitor.httpx.AsyncClient",
            return_value=_client(_Resp(200, {"version": "0.40.25"}), bad_tags, _Resp(200, {"models": []})),
        ):
            r = asyncio.run(discover_ollama_runtime("http://127.0.0.1:11434", "qwen2.5:3b"))
        assert r["tags_status"] == "parse_error"
        assert r["status"] == "partial"

    # /api/tags timeout & HTTP error
    with patch(
        "app.core.resource_monitor.httpx.AsyncClient",
        return_value=_client(_Resp(200, {"version": "0.40.25"}), httpx.TimeoutException("t"), _Resp(200, {"models": []})),
    ):
        assert asyncio.run(discover_ollama_runtime("http://127.0.0.1:11434", "qwen2.5:3b"))["tags_status"] == "timeout"

    with patch(
        "app.core.resource_monitor.httpx.AsyncClient",
        return_value=_client(_Resp(200, {"version": "0.40.25"}), _Resp(500, {}), _Resp(200, {"models": []})),
    ):
        assert asyncio.run(discover_ollama_runtime("http://127.0.0.1:11434", "qwen2.5:3b"))["tags_status"] == "http_error"

    # /api/ps malformed JSON, unexpected structure, timeout
    for bad_ps in (_Resp(200, None, raise_json=True), _Resp(200, {"wrong": []}), _Resp(200, {"models": 123})):
        with patch(
            "app.core.resource_monitor.httpx.AsyncClient",
            return_value=_client(_Resp(200, {"version": "0.40.25"}), _Resp(200, {"models": []}), bad_ps),
        ):
            r = asyncio.run(discover_ollama_runtime("http://127.0.0.1:11434", "qwen2.5:3b"))
        assert r["ps_status"] == "parse_error"
        assert r["status"] == "partial"

    with patch(
        "app.core.resource_monitor.httpx.AsyncClient",
        return_value=_client(_Resp(200, {"version": "0.40.25"}), _Resp(200, {"models": []}), httpx.TimeoutException("t")),
    ):
        assert asyncio.run(discover_ollama_runtime("http://127.0.0.1:11434", "qwen2.5:3b"))["ps_status"] == "timeout"


@pytest.mark.parametrize(
    "bad_models",
    [
        [None],
        ["qwen2.5:3b"],
        [123],
        [{}],
        [{"size": 100}],
        [{"name": ""}],
        [{"name": "   "}],
        [{"name": 123}],
        [{"name": True}],
        [{"name": "qwen2.5:3b"}, {"name": ""}],
        [{"name": "qwen2.5:3b"}, None],
    ],
)
def test_ollama_malformed_model_entries_rejected_for_tags_and_ps(
    bad_models: list,
) -> None:
    class _Resp:
        def __init__(self, status_code: int, payload) -> None:
            self.status_code = status_code
            self._payload = payload

        def json(self):
            return self._payload

    def _client(tags_payload, ps_payload):
        class _C:
            async def get(self, url: str):
                if url.endswith("/api/version"):
                    return _Resp(200, {"version": "0.40.25"})
                if url.endswith("/api/tags"):
                    return _Resp(200, tags_payload)
                return _Resp(200, ps_payload)

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        return _C()

    # Malformed /api/tags entry rejects entire list as parse_error
    with patch(
        "app.core.resource_monitor.httpx.AsyncClient",
        return_value=_client({"models": bad_models}, {"models": []}),
    ):
        r_tags = asyncio.run(discover_ollama_runtime("http://127.0.0.1:11434", "qwen2.5:3b"))
    assert r_tags["tags_status"] == "parse_error"
    assert r_tags["installed_models"] == []
    assert r_tags["ps_status"] == "ok"
    assert r_tags["status"] == "partial"

    # Malformed /api/ps entry rejects entire list as parse_error
    with patch(
        "app.core.resource_monitor.httpx.AsyncClient",
        return_value=_client({"models": []}, {"models": bad_models}),
    ):
        r_ps = asyncio.run(discover_ollama_runtime("http://127.0.0.1:11434", "qwen2.5:3b"))
    assert r_ps["ps_status"] == "parse_error"
    assert r_ps["running_models"] == []
    assert r_ps["tags_status"] == "ok"
    assert r_ps["status"] == "partial"


def test_ollama_valid_model_entry_trims_name_and_ignores_bool_size() -> None:
    class _Resp:
        def __init__(self, status_code: int, payload) -> None:
            self.status_code = status_code
            self._payload = payload

        def json(self):
            return self._payload

    class _C:
        async def get(self, url: str):
            if url.endswith("/api/version"):
                return _Resp(200, {"version": "0.40.25"})
            if url.endswith("/api/tags"):
                return _Resp(200, {"models": [{"name": " qwen2.5:3b ", "size": True}]})
            return _Resp(200, {"models": [{"name": " qwen2.5:3b ", "size": 100, "size_vram": False}]})

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    with patch("app.core.resource_monitor.httpx.AsyncClient", return_value=_C()):
        result = asyncio.run(discover_ollama_runtime("http://127.0.0.1:11434", "qwen2.5:3b"))
    assert result["tags_status"] == "ok"
    assert result["ps_status"] == "ok"
    assert result["installed_models"][0]["name"] == "qwen2.5:3b"
    assert result["installed_models"][0]["size_bytes"] is None
    assert result["running_models"][0]["name"] == "qwen2.5:3b"
    assert result["running_models"][0]["size_bytes"] == 100
    assert result["running_models"][0]["size_vram_bytes"] is None


def test_runtime_diagnostics_endpoint_auth_schema_and_read_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db_path = tmp_path / "m51-diag.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-must-never-appear-in-diagnostics")
    get_settings.cache_clear()
    initialize_database(db_path)

    with connect(db_path) as db:
        db.execute("INSERT INTO conversations (id, title) VALUES ('c1', 'Keep')")
        db.execute(
            "INSERT INTO messages (conversation_id, role, content) VALUES ('c1', 'user', 'hi')"
        )

    fake_gpu = {
        "available": False,
        "source": "nvidia-smi",
        "status": "unavailable",
        "message": "NVIDIA GPU telemetry unavailable.",
        "devices": [],
    }
    fake_ollama = {
        "available": False,
        "base_url": "http://127.0.0.1:11434",
        "configured_model": "qwen2.5:3b",
        "status": "unreachable",
        "message": "Could not reach Ollama at the configured URL.",
        "version": None,
        "installed_models": [],
        "running_models": [],
    }
    try:
        with (
            patch("app.core.resource_monitor.discover_gpu_info", return_value=fake_gpu),
            patch(
                "app.core.resource_monitor.discover_ollama_runtime",
                new=AsyncMock(return_value=fake_ollama),
            ),
        ):
            with TestClient(app, base_url="http://127.0.0.1:8000") as client:
                assert client.get("/api/runtime/diagnostics").status_code == 401
                resp = client.get("/api/runtime/diagnostics", headers=_bearer())
    finally:
        get_settings.cache_clear()

    assert resp.status_code == 200
    assert "sk-secret-must-never-appear-in-diagnostics" not in resp.text
    assert os.environ["GHOST_API_TOKEN"] not in resp.text

    payload = resp.json()
    assert payload["timestamp"]
    assert {"platform", "architecture", "cpu", "memory"}.issubset(payload["host"].keys())
    assert {"pid", "memory_rss_bytes", "memory_percent"}.issubset(payload["process"].keys())
    assert payload["gpu"]["available"] is False
    assert payload["ollama"]["available"] is False

    # Confirm DB rows remain untouched.
    with connect(db_path) as db:
        assert db.execute("SELECT COUNT(*) FROM conversations").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 1
