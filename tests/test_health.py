from fastapi.testclient import TestClient


def test_root_endpoint(client: TestClient):
    """Test GET / returns operational status."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["name"] == "FastAPI Testing Proxy"
    assert data["status"] == "running"
    assert "X-Request-ID" in response.headers


def test_health_endpoint(client: TestClient):
    """Test GET /health returns ok."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert "X-Request-ID" in response.headers
