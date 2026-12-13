"""Tests for the FastAPI backend health endpoint."""

from fastapi.testclient import TestClient

from website_security_posture_scanner import __version__
from website_security_posture_scanner.main import APP_TITLE, app

client = TestClient(app)


def test_health_endpoint_returns_ok() -> None:
    """Verify GET /health returns HTTP 200 and the expected health payload."""
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": APP_TITLE,
        "version": __version__,
    }
