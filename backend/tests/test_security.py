"""Security tests for M3.1 local API authentication, host/origin checks, and redaction."""

import os
import secrets
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
import pytest

from app.core.config import get_settings
from app.core.logging import redact_secrets
from app.core.security import extract_bearer_token, verify_bearer_token
from app.main import app


PROTECTED_ENDPOINTS = [
    ("GET", "/api/health", None),
    ("GET", "/api/config", None),
    ("POST", "/api/chat", {"message": "hello", "provider": "local"}),
    ("GET", "/api/conversations", None),
    ("GET", "/api/conversations/missing-id", None),
]

ALLOWED_ORIGINS = [
    "http://localhost:1420",
    "http://127.0.0.1:1420",
    "tauri://localhost",
    "http://tauri.localhost",
]


@pytest.fixture(autouse=True)
def _reset_settings():
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _bearer(token: str | None = None) -> dict[str, str]:
    value = os.environ["GHOST_API_TOKEN"] if token is None else token
    return {"Authorization": f"Bearer {value}"}


def test_extract_and_verify_bearer_token_helpers() -> None:
    expected = secrets.token_hex(32)
    assert extract_bearer_token(None) is None
    assert extract_bearer_token("") is None
    assert extract_bearer_token("Basic abc123") is None
    assert extract_bearer_token("Bearer") is None
    assert extract_bearer_token("Bearer a b") is None
    assert extract_bearer_token(f"Bearer {expected}") == expected
    assert extract_bearer_token(f"bearer {expected}") == expected

    assert verify_bearer_token(f"Bearer {expected}", expected) is True
    assert verify_bearer_token(f"Bearer {expected}x", expected) is False
    assert verify_bearer_token(f"Bearer {expected}", None) is False
    assert verify_bearer_token(f"Bearer {expected}", "") is False


@pytest.mark.parametrize("method,path,payload", PROTECTED_ENDPOINTS)
def test_missing_token_rejected_on_all_api_endpoints(
    method: str, path: str, payload: dict | None
) -> None:
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        response = client.request(method, path, json=payload)

    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


@pytest.mark.parametrize(
    "bad_header",
    [
        "",
        "Basic dXNlcjpwYXNz",
        "Bearer",
        "Bearer   ",
        "Bearer part1 part2",
        "Token wrong-scheme",
        "Bearer not-the-right-token",
    ],
)
def test_malformed_and_wrong_tokens_rejected(bad_header: str) -> None:
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        response = client.get("/api/health", headers={"Authorization": bad_header})

    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


def test_duplicate_authorization_headers_rejected() -> None:
    token = os.environ["GHOST_API_TOKEN"]
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        response = client.get(
            "/api/health",
            headers=[
                ("Authorization", f"Bearer {token}"),
                ("Authorization", f"Bearer {token}"),
            ],
        )

    assert response.status_code == 401


@pytest.mark.parametrize("method,path,payload", PROTECTED_ENDPOINTS)
def test_valid_token_accepted_on_all_api_endpoints(
    method: str, path: str, payload: dict | None
) -> None:
    with patch(
        "app.core.providers.ModelRouter.generate",
        new=AsyncMock(return_value=("ok", "local")),
    ):
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            response = client.request(method, path, json=payload, headers=_bearer())

    if path == "/api/conversations/missing-id":
        assert response.status_code == 404
    else:
        assert response.status_code == 200


def test_health_never_exposes_api_token() -> None:
    token = os.environ["GHOST_API_TOKEN"]
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        response = client.get("/api/health", headers=_bearer(token))

    assert response.status_code == 200
    assert token not in response.text
    assert "api_token" not in response.json()
    assert "token" not in response.json()


def test_fail_closed_when_server_token_unset_or_blank(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for value in (None, "", "   "):
        if value is None:
            monkeypatch.delenv("GHOST_API_TOKEN", raising=False)
        else:
            monkeypatch.setenv("GHOST_API_TOKEN", value)
        get_settings.cache_clear()

        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            response = client.get("/api/health", headers=_bearer("anything"))

        assert response.status_code == 401


def test_host_header_restrictions() -> None:
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        evil = client.get(
            "/api/health",
            headers={**_bearer(), "Host": "evil.example:8000"},
        )
        assert evil.status_code == 400

        localhost_ok = client.get(
            "/api/health",
            headers={**_bearer(), "Host": "localhost:8000"},
        )
        assert localhost_ok.status_code == 200

        loopback_ok = client.get(
            "/api/health",
            headers={**_bearer(), "Host": "127.0.0.1:8000"},
        )
        assert loopback_ok.status_code == 200


@pytest.mark.parametrize("origin", ALLOWED_ORIGINS)
def test_allowed_origins_with_valid_token_and_origin_alone_rejected(origin: str) -> None:
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        without_token = client.get("/api/health", headers={"Origin": origin})
        assert without_token.status_code == 401

        with_token = client.get("/api/health", headers={**_bearer(), "Origin": origin})
        assert with_token.status_code == 200
        assert with_token.headers.get("access-control-allow-origin") == origin


def test_disallowed_origin_rejected_on_request_and_preflight() -> None:
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        non_preflight = client.get(
            "/api/health",
            headers={**_bearer(), "Origin": "https://evil.example"},
        )
        assert non_preflight.status_code == 403

        preflight = client.options(
            "/api/config",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Authorization",
            },
        )
        assert preflight.status_code == 400
        assert "access-control-allow-origin" not in preflight.headers


@pytest.mark.parametrize("origin", ALLOWED_ORIGINS)
def test_cors_preflight_allows_authorization_header_without_bearer(origin: str) -> None:
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        response = client.options(
            "/api/chat",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type, Authorization",
            },
        )

    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == origin
    allowed_headers = response.headers.get("access-control-allow-headers", "").lower()
    assert "authorization" in allowed_headers
    assert "content-type" in allowed_headers


def test_non_preflight_options_still_requires_auth() -> None:
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        response = client.options(
            "/api/config",
            headers={"Origin": "http://127.0.0.1:1420"},
        )

    assert response.status_code == 401


def test_logging_redacts_ghost_api_token_assignment() -> None:
    fake_token = secrets.token_hex(32)
    sanitized = redact_secrets(f"env dump GHOST_API_TOKEN={fake_token} ok")
    assert fake_token not in sanitized
    assert "[REDACTED]" in sanitized
