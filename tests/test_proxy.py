import asyncio
from unittest.mock import AsyncMock, MagicMock, patch
import httpx
import pytest
from fastapi.testclient import TestClient
from app.core.config import Settings
from app.services.proxy_service import ProxyService, ProxyServiceError
from tests.conftest import TEST_API_KEY


def test_proxy_service_success(test_settings: Settings):
    """Test ProxyService handles normal response correctly."""
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.headers = httpx.Headers({
        "Content-Type": "application/json",
        "Server": "test-server",
        "Connection": "keep-alive",
    })

    async def mock_aiter_bytes(chunk_size=16384):
        yield b'{"status": "ok", "origin": "1.2.3.4"}'

    mock_response.aiter_bytes = mock_aiter_bytes

    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.is_closed = False

    class MockStreamContext:
        async def __aenter__(self):
            return mock_response

        async def __aexit__(self, exc_type, exc_val, exc_tb):
            pass

    mock_client.stream.return_value = MockStreamContext()

    service = ProxyService(test_settings, client=mock_client)

    result = asyncio.run(
        service.execute_request("https://httpbin.org/get", method="GET")
    )
    assert result.success is True
    assert result.status_code == 200
    assert result.body == {"status": "ok", "origin": "1.2.3.4"}
    assert "connection" not in result.headers  # Hop-by-hop removed
    assert result.headers.get("server") == "test-server"


def test_proxy_service_timeout(test_settings: Settings):
    """Test ProxyService maps TimeoutException to TARGET_TIMEOUT error."""
    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.is_closed = False

    class MockTimeoutStream:
        async def __aenter__(self):
            raise httpx.ReadTimeout("Timeout reading response")

        async def __aexit__(self, exc_type, exc_val, exc_tb):
            pass

    mock_client.stream.return_value = MockTimeoutStream()

    service = ProxyService(test_settings, client=mock_client)

    with pytest.raises(ProxyServiceError) as exc:
        asyncio.run(service.execute_request("https://httpbin.org/delay/10", method="GET"))
    assert exc.value.code == "TARGET_TIMEOUT"
    assert exc.value.status_code == 504


def test_proxy_service_connection_error(test_settings: Settings):
    """Test ProxyService maps ConnectError to TARGET_CONNECTION_ERROR."""
    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.is_closed = False

    class MockConnectErrorStream:
        async def __aenter__(self):
            raise httpx.ConnectError("Failed to connect")

        async def __aexit__(self, exc_type, exc_val, exc_tb):
            pass

    mock_client.stream.return_value = MockConnectErrorStream()

    service = ProxyService(test_settings, client=mock_client)

    with pytest.raises(ProxyServiceError) as exc:
        asyncio.run(service.execute_request("https://httpbin.org/get", method="GET"))
    assert exc.value.code == "TARGET_CONNECTION_ERROR"
    assert exc.value.status_code == 502


def test_proxy_service_payload_too_large(test_settings: Settings):
    """Test ProxyService rejects responses exceeding MAX_RESPONSE_SIZE."""
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.headers = httpx.Headers({"Content-Type": "application/octet-stream"})

    # Yield chunks exceeding MAX_RESPONSE_SIZE (1 MB in test settings)
    async def mock_oversized_bytes(chunk_size=16384):
        large_chunk = b"X" * (512 * 1024)
        yield large_chunk
        yield large_chunk
        yield large_chunk  # Total 1.5 MB > 1 MB

    mock_response.aiter_bytes = mock_oversized_bytes

    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.is_closed = False

    class MockStreamContext:
        async def __aenter__(self):
            return mock_response

        async def __aexit__(self, exc_type, exc_val, exc_tb):
            pass

    mock_client.stream.return_value = MockStreamContext()

    service = ProxyService(test_settings, client=mock_client)

    with pytest.raises(ProxyServiceError) as exc:
        asyncio.run(service.execute_request("https://httpbin.org/bytes/2000000", method="GET"))
    assert exc.value.code == "RESPONSE_TOO_LARGE"
    assert exc.value.status_code == 413


def test_proxy_endpoint_integration(client: TestClient):
    """Test full /api/v1/proxy endpoint with authentication."""
    headers = {"Authorization": f"Bearer {TEST_API_KEY}"}

    with patch.object(ProxyService, "execute_request") as mock_exec:
        from app.schemas.proxy import ProxyResponse
        mock_exec.return_value = ProxyResponse(
            success=True,
            status_code=200,
            target_url="https://api.ipify.org?format=json",
            content_type="application/json",
            headers={"content-type": "application/json"},
            body={"ip": "203.0.113.195"},
        )

        response = client.get(
            "/api/v1/proxy?url=https://api.ipify.org?format=json",
            headers=headers,
        )
        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert data["body"]["ip"] == "203.0.113.195"


def test_my_ip_endpoint_integration(client: TestClient):
    """Test /api/v1/my-ip endpoint with authentication."""
    headers = {"Authorization": f"Bearer {TEST_API_KEY}"}

    with patch.object(ProxyService, "execute_request") as mock_exec:
        from app.schemas.proxy import ProxyResponse
        mock_exec.return_value = ProxyResponse(
            success=True,
            status_code=200,
            target_url="https://api.ipify.org?format=json",
            content_type="application/json",
            headers={},
            body={"ip": "198.51.100.42"},
        )

        response = client.get("/api/v1/my-ip", headers=headers)
        assert response.status_code == 200
        data = response.json()
        assert data["proxy_server_ip"] == "198.51.100.42"


def test_rate_limiting_enforcement(client: TestClient):
    """Test that requests exceeding RATE_LIMIT return 429 Too Many Requests."""
    headers = {"Authorization": f"Bearer {TEST_API_KEY}"}

    # Our test settings configure RATE_LIMIT="10/minute"
    with patch.object(ProxyService, "execute_request") as mock_exec:
        from app.schemas.proxy import ProxyResponse
        mock_exec.return_value = ProxyResponse(
            success=True,
            status_code=200,
            target_url="https://api.ipify.org?format=json",
            content_type="application/json",
            headers={},
            body={"ip": "1.2.3.4"},
        )

        responses = [
            client.get("/api/v1/my-ip", headers=headers)
            for _ in range(35)
        ]

        status_codes = [r.status_code for r in responses]
        assert 429 in status_codes
        rate_limited_resp = next(r for r in responses if r.status_code == 429)
        data = rate_limited_resp.json()
        assert data["success"] is False
        assert data["error"]["code"] == "RATE_LIMIT_EXCEEDED"
