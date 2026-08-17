import base64
from unittest.mock import patch
from fastapi.testclient import TestClient
from app.schemas.proxy import ProxyResponse
from app.services.proxy_service import ProxyService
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


def test_valid_bearer_token(client: TestClient):
    """Test that requests with a valid Bearer token pass authentication."""
    with patch.object(ProxyService, "execute_request") as mock_exec:
        mock_exec.return_value = ProxyResponse(
            success=True,
            status_code=200,
            target_url="https://api.ipify.org?format=json",
            body={"ip": "1.2.3.4"},
        )
        response = client.get(
            "/api/v1/my-ip",
            headers={"Authorization": f"Bearer {TEST_API_KEY}"},
        )
        assert response.status_code == 200


def test_valid_basic_auth(client: TestClient):
    """Test that requests with Basic Auth (username:password format) pass authentication."""
    with patch.object(ProxyService, "execute_request") as mock_exec:
        mock_exec.return_value = ProxyResponse(
            success=True,
            status_code=200,
            target_url="https://api.ipify.org?format=json",
            body={"ip": "1.2.3.4"},
        )
        # Default test settings: proxyuser / proxypass123
        token = base64.b64encode(b"proxyuser:proxypass123").decode("utf-8")
        response = client.get(
            "/api/v1/my-ip",
            headers={"Authorization": f"Basic {token}"},
        )
        assert response.status_code == 200


def test_valid_proxy_authorization_header(client: TestClient):
    """Test that Proxy-Authorization header (standard proxy client format) passes authentication."""
    with patch.object(ProxyService, "execute_request") as mock_exec:
        mock_exec.return_value = ProxyResponse(
            success=True,
            status_code=200,
            target_url="https://api.ipify.org?format=json",
            body={"ip": "1.2.3.4"},
        )
        token = base64.b64encode(b"proxyuser:proxypass123").decode("utf-8")
        response = client.get(
            "/api/v1/my-ip",
            headers={"Proxy-Authorization": f"Basic {token}"},
        )
        assert response.status_code == 200


def test_invalid_basic_auth(client: TestClient):
    """Test that invalid Basic Auth credentials are rejected with 401."""
    token = base64.b64encode(b"proxyuser:wrongpassword").decode("utf-8")
    response = client.get(
        "/api/v1/my-ip",
        headers={"Authorization": f"Basic {token}"},
    )
    assert response.status_code == 401


def test_valid_x_api_key_header(client: TestClient):
    """Test that X-API-Key header is accepted as alternative auth method."""
    with patch.object(ProxyService, "execute_request") as mock_exec:
        mock_exec.return_value = ProxyResponse(
            success=True,
            status_code=200,
            target_url="https://api.ipify.org?format=json",
            body={"ip": "1.2.3.4"},
        )
        response = client.get(
            "/api/v1/my-ip",
            headers={"X-API-Key": TEST_API_KEY},
        )
        assert response.status_code == 200


def test_invalid_x_api_key_header(client: TestClient):
    """Test that invalid X-API-Key header is rejected with 401."""
    response = client.get(
        "/api/v1/my-ip",
        headers={"X-API-Key": "invalid-token"},
    )
    assert response.status_code == 401
