import pytest
from fastapi.testclient import TestClient
from app.main import app


def test_health_endpoint():
    with TestClient(app) as client:
        response = client.get("/api/v1/health")
        assert response.status_code == 200
        assert "database" in response.json()


def test_scan_invalid_window_error_shape():
    with TestClient(app) as client:
        response = client.post("/api/v1/scans", json={"server_id": "missing", "window_minutes": 30})
        assert response.status_code == 400
        assert set(response.json()) == {"error"}
