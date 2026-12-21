"""Unit and integration tests for M2.1 runtime config, logging, identity, and runner."""

import logging
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from unittest.mock import AsyncMock, patch
from uuid import uuid4

from fastapi.testclient import TestClient
import httpx
import pytest

from app.core.config import get_settings, resolve_runtime_paths
from app.core.logging import (
    LOG_FILENAME,
    LOGGER_NAME,
    configure_logging,
    get_logger,
    redact_secrets,
)
from app.main import app
import run_server

BACKEND_DIR = Path(__file__).resolve().parents[1]
RUNNER_SCRIPT = BACKEND_DIR / "run_server.py"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _close_ghost_handlers() -> None:
    logger = logging.getLogger(LOGGER_NAME)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass


def _auth_headers(token: str | None = None) -> dict[str, str]:
    active = os.environ["GHOST_API_TOKEN"] if token is None else token
    return {"Authorization": f"Bearer {active}"}


def _wait_for_health(
    port: int,
    *,
    api_token: str | None = None,
    timeout_s: float = 10.0,
) -> httpx.Response:
    deadline = time.monotonic() + timeout_s
    url = f"http://127.0.0.1:{port}/api/health"
    headers = _auth_headers(api_token)
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            response = httpx.get(url, headers=headers, timeout=1.0)
            if response.status_code == 200:
                return response
        except httpx.HTTPError as exc:
            last_error = exc
        time.sleep(0.1)
    raise AssertionError(f"Backend did not become healthy on port {port}: {last_error}")


def _terminate_proc(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3)


def _spawn_runner(
    *,
    port: int,
    db_path: Path,
    log_dir: Path,
    instance_id: str | None = None,
    api_token: str | None = None,
    include_token: bool = True,
    shutdown_on_stdin: bool = True,
) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env["DATABASE_PATH"] = str(db_path)
    env["LOG_DIR"] = str(log_dir)
    if instance_id is not None:
        env["GHOST_INSTANCE_ID"] = instance_id
    else:
        env.pop("GHOST_INSTANCE_ID", None)
    if not include_token:
        env.pop("GHOST_API_TOKEN", None)
    elif api_token is not None:
        env["GHOST_API_TOKEN"] = api_token
    else:
        env["GHOST_API_TOKEN"] = os.environ["GHOST_API_TOKEN"]

    cmd = [
        sys.executable,
        str(RUNNER_SCRIPT),
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--log-dir",
        str(log_dir),
    ]
    if shutdown_on_stdin:
        cmd.append("--shutdown-on-stdin")

    return subprocess.Popen(
        cmd,
        cwd=str(BACKEND_DIR),
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


@pytest.fixture(autouse=True)
def _reset_settings_and_logger(monkeypatch: pytest.MonkeyPatch):
    get_settings.cache_clear()
    yield
    _close_ghost_handlers()
    get_settings.cache_clear()


# --- 1-5: Runtime path resolution ---


def test_dev_runtime_paths_resolution(tmp_path: Path) -> None:
    root = tmp_path / "repo" / "backend"
    local_app_data = tmp_path / "LocalAppData"
    paths = resolve_runtime_paths(
        frozen=False,
        env={"LOCALAPPDATA": str(local_app_data)},
        root=root,
    )
    assert paths.env_file == root / ".env"
    assert paths.database_path == root / "data" / "ghost.db"
    assert paths.log_dir == local_app_data / "GHOST" / "logs"
    assert not local_app_data.exists()  # Pure resolver must not create dirs.


def test_frozen_runtime_paths_resolution(tmp_path: Path) -> None:
    mei_root = tmp_path / "_MEI123456"
    local_app_data = tmp_path / "LocalAppData"
    paths = resolve_runtime_paths(
        frozen=True,
        env={"LOCALAPPDATA": str(local_app_data)},
        root=mei_root,
    )
    expected_root = local_app_data / "GHOST"
    assert paths.env_file == expected_root / ".env"
    assert paths.database_path == expected_root / "data" / "ghost.db"
    assert paths.log_dir == expected_root / "logs"
    assert "_MEI" not in str(paths.env_file)
    assert "_MEI" not in str(paths.database_path)
    assert "_MEI" not in str(paths.log_dir)
    assert not local_app_data.exists()


def test_localappdata_missing_fallback(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    mei_root = tmp_path / "_MEI999999"
    paths = resolve_runtime_paths(
        frozen=True,
        env={},
        root=mei_root,
        home=fake_home,
    )
    assert paths.env_file.is_relative_to(fake_home)
    assert paths.database_path.is_relative_to(fake_home)
    assert paths.log_dir.is_relative_to(fake_home)
    assert "_MEI" not in str(paths.database_path)
    assert not fake_home.exists()


def test_explicit_database_path_override(tmp_path: Path) -> None:
    custom_db = tmp_path / "custom" / "override.db"
    dev_paths = resolve_runtime_paths(
        frozen=False,
        env={"LOCALAPPDATA": str(tmp_path / "lad"), "DATABASE_PATH": str(custom_db)},
        root=tmp_path / "backend",
    )
    frozen_paths = resolve_runtime_paths(
        frozen=True,
        env={"LOCALAPPDATA": str(tmp_path / "lad"), "DATABASE_PATH": str(custom_db)},
        root=tmp_path / "_MEI42",
    )
    assert dev_paths.database_path == custom_db
    assert frozen_paths.database_path == custom_db


def test_frozen_never_uses_mei_for_persistent_data(tmp_path: Path) -> None:
    mei_root = tmp_path / "_MEIabcdef"
    paths = resolve_runtime_paths(
        frozen=True,
        env={"LOCALAPPDATA": str(tmp_path / "lad")},
        root=mei_root,
    )
    for resolved in (paths.env_file, paths.database_path, paths.log_dir):
        assert not resolved.is_relative_to(mei_root)


# --- 6-7: /api/health instance identity ---


def test_health_returns_instance_id(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    instance_id = f"ghost-test-{uuid4()}"
    monkeypatch.setenv("GHOST_INSTANCE_ID", instance_id)
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    get_settings.cache_clear()

    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        response = client.get("/api/health", headers=_auth_headers())

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "ghost-api",
        "instance_id": instance_id,
    }


def test_health_missing_instance_id_returns_null(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("GHOST_INSTANCE_ID", raising=False)
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    get_settings.cache_clear()

    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        response = client.get("/api/health", headers=_auth_headers())

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "ghost-api",
        "instance_id": None,
    }


# --- 8-11: Secret redaction, chat privacy, rotation, idempotency ---


def test_secret_redaction_patterns() -> None:
    samples = [
        ("sk-proj-1234567890abcdefghijklmnop", "sk-proj-1234567890abcdefghijklmnop"),
        ("Header: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig", "eyJhbGciOiJIUzI1NiJ9"),
        ("Authorization: Bearer topsecretvalue123", "topsecretvalue123"),
        ("OPENAI_API_KEY=my-super-secret-key-999", "my-super-secret-key-999"),
        ("api_key='abc123hidden'", "abc123hidden"),
        ('{"password": "correct-horse-battery-staple"}', "correct-horse-battery-staple"),
        ("client_secret=super-oauth-secret", "super-oauth-secret"),
        ("access_token: xyz-token-value", "xyz-token-value"),
    ]
    for raw, leaked in samples:
        sanitized = redact_secrets(raw)
        assert leaked not in sanitized, f"Secret leaked in: {sanitized}"
        assert "[REDACTED]" in sanitized


def test_exception_output_is_redacted(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    configure_logging(log_dir, "INFO")
    log = get_logger("test")

    fake_key = "sk-proj-9999999999abcdefghijkl"
    fake_pw = "ultra-secret-password-42"
    try:
        raise RuntimeError(f"auth failed OPENAI_API_KEY={fake_key} password={fake_pw}")
    except RuntimeError:
        log.exception("request_failed Authorization: Bearer my-bearer-secret-99")

    _close_ghost_handlers()
    content = (log_dir / LOG_FILENAME).read_text(encoding="utf-8")
    assert fake_key not in content
    assert fake_pw not in content
    assert "my-bearer-secret-99" not in content
    assert "[REDACTED]" in content


def test_logging_does_not_include_chat_content(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    log_dir = tmp_path / "logs"
    monkeypatch.setenv("LOG_DIR", str(log_dir))
    get_settings.cache_clear()

    user_sentinel = "USER_PRIVATE_CHAT_SENTINEL_789"
    assistant_sentinel = "ASSISTANT_PRIVATE_REPLY_SENTINEL_456"

    with patch(
        "app.core.providers.ModelRouter.generate",
        new=AsyncMock(return_value=(assistant_sentinel, "local")),
    ):
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            response = client.post(
                "/api/chat",
                json={"message": user_sentinel, "provider": "local"},
                headers=_auth_headers(),
            )

    assert response.status_code == 200
    _close_ghost_handlers()
    content = (log_dir / LOG_FILENAME).read_text(encoding="utf-8")
    assert user_sentinel not in content
    assert assistant_sentinel not in content


def test_log_rotation_and_idempotent_handlers(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    logger = configure_logging(log_dir, "INFO", max_bytes=400, backup_count=3)
    configure_logging(log_dir, "INFO", max_bytes=400, backup_count=3)
    assert len(logger.handlers) == 1

    log = get_logger("rotation")
    for idx in range(40):
        log.info("rotation_event index=%02d payload=%s", idx, "x" * 60)

    _close_ghost_handlers()
    log_files = sorted(p.name for p in log_dir.iterdir() if p.name.startswith(LOG_FILENAME))
    assert LOG_FILENAME in log_files
    assert f"{LOG_FILENAME}.1" in log_files
    assert len(log_files) <= 4  # active + 3 backups


# --- 12: Runner arguments and stdin validation ---


def test_runner_arguments_defaults_and_overrides() -> None:
    defaults = run_server.parse_args([])
    assert defaults.host == "127.0.0.1"
    assert defaults.port == 8000
    assert defaults.log_dir is None
    assert defaults.shutdown_on_stdin is False

    custom = run_server.parse_args(
        ["--host", "127.0.0.1", "--port", "9123", "--log-dir", "C:/logs", "--shutdown-on-stdin"]
    )
    assert custom.port == 9123
    assert custom.log_dir == "C:/logs"
    assert custom.shutdown_on_stdin is True

    with pytest.raises(SystemExit):
        run_server.parse_args(["--port", "0"])

    with pytest.raises(RuntimeError):
        run_server.validate_stdin_stream(None)


# --- 13-19: Runner subprocess integration tests ---


def test_runner_port_conflict_returns_nonzero(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    db_path = tmp_path / "test.db"

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        busy_port = int(blocker.getsockname()[1])

        proc = _spawn_runner(
            port=busy_port,
            db_path=db_path,
            log_dir=log_dir,
            instance_id=f"conflict-{uuid4()}",
        )
        try:
            exit_code = proc.wait(timeout=10)
            assert exit_code != 0
            assert proc.poll() == exit_code
        finally:
            _terminate_proc(proc)


def test_runner_startup_health_and_stdin_shutdown(tmp_path: Path) -> None:
    port = _free_port()
    log_dir = tmp_path / "logs"
    db_path = tmp_path / "test.db"
    instance_id = f"stdin-cmd-{uuid4()}"

    proc = _spawn_runner(
        port=port,
        db_path=db_path,
        log_dir=log_dir,
        instance_id=instance_id,
        shutdown_on_stdin=True,
    )
    try:
        health = _wait_for_health(port)
        assert health.status_code == 200
        assert health.json() == {
            "status": "ok",
            "service": "ghost-api",
            "instance_id": instance_id,
        }

        assert proc.stdin is not None
        proc.stdin.write(b"shutdown\n")
        proc.stdin.flush()

        exit_code = proc.wait(timeout=10)
        assert exit_code == 0
        assert proc.poll() == 0
    finally:
        _terminate_proc(proc)

    log_text = (log_dir / LOG_FILENAME).read_text(encoding="utf-8")
    assert "shutdown_requested source=stdin_command" in log_text
    assert "backend_shutdown_complete" in log_text
    assert db_path.exists()
    assert not str(db_path).startswith(str(BACKEND_DIR / "data"))


def test_runner_eof_shutdown_and_lifespan_teardown(tmp_path: Path) -> None:
    port = _free_port()
    log_dir = tmp_path / "logs"
    db_path = tmp_path / "test.db"
    instance_id = f"stdin-eof-{uuid4()}"

    proc = _spawn_runner(
        port=port,
        db_path=db_path,
        log_dir=log_dir,
        instance_id=instance_id,
        shutdown_on_stdin=True,
    )
    try:
        health = _wait_for_health(port)
        assert health.status_code == 200
        assert health.json()["instance_id"] == instance_id

        assert proc.stdin is not None
        proc.stdin.close()

        exit_code = proc.wait(timeout=10)
        assert exit_code == 0
        assert proc.poll() == 0
    finally:
        _terminate_proc(proc)

    log_text = (log_dir / LOG_FILENAME).read_text(encoding="utf-8")
    assert "shutdown_requested source=stdin_eof" in log_text
    assert "backend_shutdown_complete" in log_text


def test_runner_and_lifespan_share_log_dir_from_dotenv(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Runner and FastAPI lifespan must write to the same .env LOG_DIR without dropping handlers."""
    env_log_dir = tmp_path / "dotenv-logs"
    env_file = tmp_path / ".env"
    env_file.write_text(f"LOG_DIR={env_log_dir}\n", encoding="utf-8")
    db_path = tmp_path / "dotenv-test.db"

    monkeypatch.delenv("LOG_DIR", raising=False)
    monkeypatch.setenv("DATABASE_PATH", str(db_path))

    from app.core.config import RuntimePaths

    fake_paths = RuntimePaths(
        env_file=env_file,
        database_path=db_path,
        log_dir=tmp_path / "unused-default-logs",
    )
    with patch("app.core.config.resolve_runtime_paths", return_value=fake_paths):
        get_settings.cache_clear()
        settings = get_settings()
        assert Path(settings.log_dir) == env_log_dir

        logger = configure_logging(settings.log_dir, settings.log_level, stream_stderr=True)
        initial_handlers = list(logger.handlers)
        assert len(initial_handlers) == 2  # rotating file + stderr

        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            response = client.get("/api/health", headers=_auth_headers())

        assert response.status_code == 200
        # Lifespan must preserve both existing managed handlers without duplicating or dropping.
        assert logger.handlers == initial_handlers

    _close_ghost_handlers()
    log_file = env_log_dir / LOG_FILENAME
    assert log_file.exists()
    assert not (tmp_path / "unused-default-logs").exists()
    content = log_file.read_text(encoding="utf-8")
    assert "backend_starting" in content
    assert "backend_shutdown_complete" in content


def test_runner_missing_api_token_exits_nonzero(tmp_path: Path) -> None:
    port = _free_port()
    log_dir = tmp_path / "logs"
    db_path = tmp_path / "test.db"

    proc = _spawn_runner(
        port=port,
        db_path=db_path,
        log_dir=log_dir,
        instance_id=f"no-token-{uuid4()}",
        include_token=False,
    )
    try:
        exit_code = proc.wait(timeout=10)
        assert exit_code == 2
        stderr = (proc.stderr.read() if proc.stderr else b"").decode("utf-8", errors="replace")
        assert "GHOST_API_TOKEN" in stderr
    finally:
        _terminate_proc(proc)


def test_runner_empty_api_token_exits_nonzero(tmp_path: Path) -> None:
    port = _free_port()
    log_dir = tmp_path / "logs"
    db_path = tmp_path / "test.db"

    proc = _spawn_runner(
        port=port,
        db_path=db_path,
        log_dir=log_dir,
        instance_id=f"empty-token-{uuid4()}",
        api_token="   ",
    )
    try:
        exit_code = proc.wait(timeout=10)
        assert exit_code == 2
    finally:
        _terminate_proc(proc)


def test_conftest_isolates_log_dir_from_localappdata() -> None:
    import tempfile

    temp_root = Path(tempfile.gettempdir()).resolve()
    configured_log_dir = Path(os.environ["LOG_DIR"]).resolve()
    assert configured_log_dir.is_relative_to(temp_root)
    assert "ghost-pytest-" in str(configured_log_dir)
