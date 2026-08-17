from fastapi.testclient import TestClient
from tests.conftest import TEST_API_KEY


def test_missing_auth_header(client: TestClient):
    """Test that requests without authentication header are rejected with 401."""
    response = client.get("/api/v1/my-ip")
    assert response.status_code == 401
    data = response.json()
    assert data["success"] is False
    assert data["error"]["code"] == "AUTHENTICATION_REQUIRED"
    assert "Invalid or missing API key" in data["error"]["message"]


def test_invalid_bearer_token(client: TestClient):
    """Test that requests with an invalid Bearer token are rejected with 401."""
    response = client.get(
        "/api/v1/my-ip",
        headers={"Authorization": "Bearer wrong-key-here"},
    )
    assert response.status_code == 401
    data = response.json()
    assert data["success"] is False
    assert "Invalid or missing API key" in data["error"]["message"]


def test_valid_bearer_token(client: TestClient):
    """Test that requests with a valid Bearer token pass authentication."""
    response = client.get(
        "/api/v1/proxy?url=https://httpbin.org/get",
        headers={"Authorization": f"Bearer {TEST_API_KEY}"},
    )
    # Status code will either be 200 (if outbound passes) or valid proxy response
    assert response.status_code != 401


def test_valid_x_api_key_header(client: TestClient):
    """Test that X-API-Key header is accepted as alternative auth method."""
    response = client.get(
        "/api/v1/proxy?url=https://httpbin.org/get",
        headers={"X-API-Key": TEST_API_KEY},
    )
    assert response.status_code != 401


def test_invalid_x_api_key_header(client: TestClient):
    """Test that invalid X-API-Key header is rejected with 401."""
    response = client.get(
        "/api/v1/my-ip",
        headers={"X-API-Key": "invalid-token"},
    )
    assert response.status_code == 401
