import pytest
from fastapi.testclient import TestClient
from app.core.config import Settings, get_settings
from app.core.rate_limit import limiter
from app.main import app
from app.services.proxy_service import ProxyService


TEST_API_KEY = "test-secret-key-12345"


def get_test_settings() -> Settings:
    """Provide deterministic test settings."""
    return Settings(
        APP_NAME="FastAPI Testing Proxy",
        APP_ENV="testing",
        PROXY_API_KEY=TEST_API_KEY,
        ALLOWED_DOMAINS="api.ipify.org,httpbin.org,example.com",
        ALLOW_SUBDOMAINS=True,
        ALLOWED_METHODS="GET,HEAD",
        REQUEST_TIMEOUT=5.0,
        CONNECT_TIMEOUT=2.0,
        READ_TIMEOUT=5.0,
        WRITE_TIMEOUT=2.0,
        POOL_TIMEOUT=2.0,
        MAX_RESPONSE_SIZE=1024 * 1024,  # 1 MB for tests
        MAX_URL_LENGTH=2048,
        MAX_CONCURRENT_REQUESTS=3,
        RATE_LIMIT="5/minute",
        LOG_LEVEL="DEBUG",
        CORS_ORIGINS="*",
    )


@pytest.fixture
def test_settings() -> Settings:
    return get_test_settings()


@pytest.fixture
def client(test_settings: Settings) -> TestClient:
    app.dependency_overrides[get_settings] = lambda: test_settings
    # Ensure app state has proxy service with test settings
    app.state.proxy_service = ProxyService(test_settings)
    # Reset limiter storage
    limiter.reset()

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()
