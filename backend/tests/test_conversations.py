"""Tests for M4.1 conversation management APIs, validation, transactions, and auth."""

import os
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
import pytest

from app.api.routes import DEFAULT_CONVERSATION_TITLE, MAX_CONVERSATION_TITLE_LENGTH
from app.core.config import get_settings
from app.core.database import connect, initialize_database
from app.main import app


def _bearer() -> dict[str, str]:
    return {"Authorization": f"Bearer {os.environ['GHOST_API_TOKEN']}"}


@pytest.fixture
def isolated_client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    db_path = tmp_path / "m41-test.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    get_settings.cache_clear()
    initialize_database(db_path)
    try:
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            yield client, db_path
    finally:
        get_settings.cache_clear()


def test_create_conversation_default_and_custom_title(isolated_client) -> None:
    client, _ = isolated_client
    default_resp = client.post("/api/conversations", headers=_bearer())
    assert default_resp.status_code == 201
    default_data = default_resp.json()
    assert default_data["title"] == DEFAULT_CONVERSATION_TITLE
    assert default_data["id"]
    assert default_data["created_at"]
    assert default_data["updated_at"]

    custom_resp = client.post(
        "/api/conversations",
        json={"title": "  Planning   GHOST   M4  "},
        headers=_bearer(),
    )
    assert custom_resp.status_code == 201
    assert custom_resp.json()["title"] == "Planning GHOST M4"
    assert custom_resp.json()["id"] != default_data["id"]


def test_create_and_rename_reject_empty_and_oversized_titles(isolated_client) -> None:
    client, _ = isolated_client
    too_long = "x" * (MAX_CONVERSATION_TITLE_LENGTH + 1)

    for bad_title in ("", "   ", too_long):
        create_resp = client.post(
            "/api/conversations",
            json={"title": bad_title},
            headers=_bearer(),
        )
        assert create_resp.status_code == 422

    created = client.post("/api/conversations", headers=_bearer()).json()
    for bad_title in ("", "   ", too_long):
        rename_resp = client.patch(
            f"/api/conversations/{created['id']}",
            json={"title": bad_title},
            headers=_bearer(),
        )
        assert rename_resp.status_code == 422


def test_list_and_detail_conversations(isolated_client) -> None:
    client, _ = isolated_client
    c1 = client.post("/api/conversations", json={"title": "First"}, headers=_bearer()).json()
    c2 = client.post("/api/conversations", json={"title": "Second"}, headers=_bearer()).json()

    list_resp = client.get("/api/conversations", headers=_bearer())
    assert list_resp.status_code == 200
    assert [row["id"] for row in list_resp.json()] == [c2["id"], c1["id"]]

    detail_resp = client.get(f"/api/conversations/{c1['id']}", headers=_bearer())
    assert detail_resp.status_code == 200
    assert detail_resp.json()["conversation"]["id"] == c1["id"]
    assert detail_resp.json()["messages"] == []

    missing_resp = client.get("/api/conversations/nonexistent-id", headers=_bearer())
    assert missing_resp.status_code == 404


def test_rename_conversation_and_nonexistent(isolated_client) -> None:
    client, _ = isolated_client
    created = client.post("/api/conversations", headers=_bearer()).json()

    rename_resp = client.patch(
        f"/api/conversations/{created['id']}",
        json={"title": "  Renamed   Thread  "},
        headers=_bearer(),
    )
    assert rename_resp.status_code == 200
    assert rename_resp.json()["title"] == "Renamed Thread"

    detail_resp = client.get(f"/api/conversations/{created['id']}", headers=_bearer())
    assert detail_resp.json()["conversation"]["title"] == "Renamed Thread"

    missing_resp = client.patch(
        "/api/conversations/does-not-exist",
        json={"title": "Nope"},
        headers=_bearer(),
    )
    assert missing_resp.status_code == 404


def test_chat_auto_titles_default_conversation_and_preserves_manual_title(isolated_client) -> None:
    client, _ = isolated_client
    default_conv = client.post("/api/conversations", headers=_bearer()).json()
    manual_conv = client.post(
        "/api/conversations",
        json={"title": "Custom Title"},
        headers=_bearer(),
    ).json()

    with patch(
        "app.core.providers.ModelRouter.generate",
        new=AsyncMock(return_value=("Hello there", "local")),
    ):
        long_msg = "   Explain   SQLite WAL mode   " + ("word " * 30)
        resp1 = client.post(
            "/api/chat",
            json={"conversation_id": default_conv["id"], "message": long_msg, "provider": "local"},
            headers=_bearer(),
        )
        assert resp1.status_code == 200

        resp2 = client.post(
            "/api/chat",
            json={
                "conversation_id": manual_conv["id"],
                "message": "Should not replace custom title",
                "provider": "local",
            },
            headers=_bearer(),
        )
        assert resp2.status_code == 200

    d1 = client.get(f"/api/conversations/{default_conv['id']}", headers=_bearer()).json()
    assert d1["conversation"]["title"].startswith("Explain SQLite WAL mode")
    assert len(d1["conversation"]["title"]) <= MAX_CONVERSATION_TITLE_LENGTH
    assert [m["role"] for m in d1["messages"]] == ["user", "assistant"]

    d2 = client.get(f"/api/conversations/{manual_conv['id']}", headers=_bearer()).json()
    assert d2["conversation"]["title"] == "Custom Title"


def test_delete_conversation_removes_messages_and_handles_missing(isolated_client) -> None:
    client, db_path = isolated_client
    conv = client.post("/api/conversations", json={"title": "Delete Me"}, headers=_bearer()).json()

    with patch(
        "app.core.providers.ModelRouter.generate",
        new=AsyncMock(return_value=("Reply", "local")),
    ):
        client.post(
            "/api/chat",
            json={"conversation_id": conv["id"], "message": "User msg", "provider": "local"},
            headers=_bearer(),
        )

    del_resp = client.delete(f"/api/conversations/{conv['id']}", headers=_bearer())
    assert del_resp.status_code == 200
    assert del_resp.json() == {
        "deleted": True,
        "conversation_id": conv["id"],
        "deleted_messages": 2,
    }

    with connect(db_path) as db:
        conv_count = db.execute(
            "SELECT COUNT(*) FROM conversations WHERE id=?",
            (conv["id"],),
        ).fetchone()[0]
        msg_count = db.execute(
            "SELECT COUNT(*) FROM messages WHERE conversation_id=?",
            (conv["id"],),
        ).fetchone()[0]
    assert conv_count == 0
    assert msg_count == 0

    missing_resp = client.delete(f"/api/conversations/{conv['id']}", headers=_bearer())
    assert missing_resp.status_code == 404


def test_delete_conversation_rolls_back_if_conversation_delete_fails(isolated_client) -> None:
    client, db_path = isolated_client
    conv = client.post("/api/conversations", json={"title": "Protected"}, headers=_bearer()).json()
    with connect(db_path) as db:
        db.execute(
            "INSERT INTO messages (conversation_id, role, content) VALUES (?, 'user', 'Keep me')",
            (conv["id"],),
        )
        db.execute(
            """CREATE TRIGGER block_conv_delete
            BEFORE DELETE ON conversations
            BEGIN
                SELECT RAISE(ABORT, 'simulated delete failure');
            END"""
        )

    with pytest.raises(Exception, match="simulated delete failure"):
        client.delete(f"/api/conversations/{conv['id']}", headers=_bearer())

    with connect(db_path) as db:
        assert (
            db.execute("SELECT COUNT(*) FROM conversations WHERE id=?", (conv["id"],)).fetchone()[0]
            == 1
        )
        assert (
            db.execute(
                "SELECT COUNT(*) FROM messages WHERE conversation_id=?",
                (conv["id"],),
            ).fetchone()[0]
            == 1
        )


def test_conversation_mutation_endpoints_require_auth_and_allow_cors_preflight(
    isolated_client,
) -> None:
    client, _ = isolated_client
    assert client.post("/api/conversations").status_code == 401
    assert client.patch("/api/conversations/any-id", json={"title": "New"}).status_code == 401
    assert client.delete("/api/conversations/any-id").status_code == 401

    assert (
        client.post(
            "/api/conversations",
            headers={"Authorization": "Bearer wrong-token"},
        ).status_code
        == 401
    )

    for method in ("POST", "PATCH", "DELETE"):
        preflight = client.options(
            "/api/conversations/any-id",
            headers={
                "Origin": "http://127.0.0.1:1420",
                "Access-Control-Request-Method": method,
                "Access-Control-Request-Headers": "Content-Type, Authorization",
            },
        )
        assert preflight.status_code == 200
        assert preflight.headers.get("access-control-allow-origin") == "http://127.0.0.1:1420"
        assert "authorization" in preflight.headers.get("access-control-allow-headers", "").lower()
