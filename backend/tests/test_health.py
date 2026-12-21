import os

from fastapi.testclient import TestClient
from app.main import app


def test_health():
    token = os.environ["GHOST_API_TOKEN"]
    with TestClient(app, base_url="http://127.0.0.1:8000") as client:
        response = client.get(
            "/api/health",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 200
        assert response.json()["status"] == "ok"
