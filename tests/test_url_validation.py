from unittest.mock import patch
import pytest
from app.core.config import Settings
from app.services.url_validator import URLValidationError, validate_target_url


@pytest.fixture
def validator_settings():
    return Settings(
        ALLOWED_DOMAINS="api.ipify.org,httpbin.org,example.com",
        ALLOW_SUBDOMAINS=True,
        MAX_URL_LENGTH=500,
    )


def test_valid_https_url(validator_settings: Settings):
    """Verify that a valid HTTPS URL on an allowed domain succeeds."""
    mock_addrinfo = [(2, 1, 6, "", ("93.184.216.34", 443))]
    with patch("socket.getaddrinfo", return_value=mock_addrinfo):
        info = validate_target_url("https://api.ipify.org?format=json", validator_settings)
        assert info.scheme == "https"
        assert info.hostname == "api.ipify.org"
        assert "93.184.216.34" in info.resolved_ips


def test_valid_subdomain_allowed(validator_settings: Settings):
    """Verify that a subdomain of an allowed domain is permitted when ALLOW_SUBDOMAINS=True."""
    mock_addrinfo = [(2, 1, 6, "", ("93.184.216.34", 443))]
    with patch("socket.getaddrinfo", return_value=mock_addrinfo):
        info = validate_target_url("https://sub.example.com/api/test", validator_settings)
        assert info.hostname == "sub.example.com"
        assert "93.184.216.34" in info.resolved_ips


def test_empty_url_rejected(validator_settings: Settings):
    """Verify empty URL is rejected."""
    with pytest.raises(URLValidationError) as exc:
        validate_target_url("", validator_settings)
    assert exc.value.code == "INVALID_URL"


def test_excessive_url_length(validator_settings: Settings):
    """Verify URLs longer than MAX_URL_LENGTH are rejected."""
    long_url = "https://example.com/" + ("a" * 600)
    with pytest.raises(URLValidationError) as exc:
        validate_target_url(long_url, validator_settings)
    assert exc.value.code == "INVALID_URL"
    assert "exceeds maximum allowed length" in exc.value.message


@pytest.mark.parametrize(
    "unsupported_url",
    [
        "ftp://example.com/file.txt",
        "file:///etc/passwd",
        "gopher://example.com",
        "ws://example.com/socket",
        "data:text/plain;base64,SGVsbG8=",
    ],
)
def test_unsupported_schemes_rejected(validator_settings: Settings, unsupported_url: str):
    """Verify non-HTTP(S) schemes are rejected."""
    with pytest.raises(URLValidationError) as exc:
        validate_target_url(unsupported_url, validator_settings)
    assert exc.value.code == "INVALID_URL"
    assert "Unsupported URL scheme" in exc.value.message


def test_embedded_credentials_rejected(validator_settings: Settings):
    """Verify embedded user:pass in URLs are rejected."""
    with pytest.raises(URLValidationError) as exc:
        validate_target_url("https://user:password@example.com/secret", validator_settings)
    assert exc.value.code == "INVALID_URL"
    assert "Embedded credentials" in exc.value.message


def test_non_whitelisted_domain_rejected(validator_settings: Settings):
    """Verify domains not in whitelist are rejected."""
    with pytest.raises(URLValidationError) as exc:
        validate_target_url("https://malicious-site.com/exploit", validator_settings)
    assert exc.value.code == "DOMAIN_NOT_ALLOWED"


@pytest.mark.parametrize(
    "localhost_url",
    [
        "http://localhost",
        "http://localhost:8080/admin",
        "http://sub.localhost/secret",
        "http://127.0.0.1:8000",
        "http://127.0.1.1:3000",
    ],
)
def test_localhost_and_loopback_rejected(validator_settings: Settings, localhost_url: str):
    """Verify localhost and 127.0.0.0/8 loopback destinations are rejected."""
    with pytest.raises(URLValidationError) as exc:
        validate_target_url(localhost_url, validator_settings)
    assert exc.value.code in ("PRIVATE_IP_BLOCKED", "DOMAIN_NOT_ALLOWED")


@pytest.mark.parametrize(
    "private_ip_url",
    [
        "http://10.0.0.1/admin",
        "http://172.16.0.1/api",
        "http://172.31.255.255/status",
        "http://192.168.1.1/router",
        "http://100.64.0.1/cgnat",
    ],
)
def test_private_ip_ranges_rejected(validator_settings: Settings, private_ip_url: str):
    """Verify RFC 1918 and CGNAT private IP ranges are rejected."""
    with pytest.raises(URLValidationError) as exc:
        validate_target_url(private_ip_url, validator_settings)
    assert exc.value.code in ("PRIVATE_IP_BLOCKED", "DOMAIN_NOT_ALLOWED")


@pytest.mark.parametrize(
    "cloud_metadata_url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://instance-data/latest/meta-data/",
    ],
)
def test_cloud_metadata_endpoints_rejected(validator_settings: Settings, cloud_metadata_url: str):
    """Verify cloud metadata endpoints are strictly blocked."""
    with pytest.raises(URLValidationError) as exc:
        validate_target_url(cloud_metadata_url, validator_settings)
    assert exc.value.code in ("PRIVATE_IP_BLOCKED", "DOMAIN_NOT_ALLOWED")


@pytest.mark.parametrize(
    "ipv6_url",
    [
        "http://[::1]/",
        "http://[fc00::1]/",
        "http://[fe80::1]/",
    ],
)
def test_ipv6_special_addresses_rejected(validator_settings: Settings, ipv6_url: str):
    """Verify IPv6 loopback, ULA, and link-local addresses are rejected."""
    with pytest.raises(URLValidationError) as exc:
        validate_target_url(ipv6_url, validator_settings)
    assert exc.value.code in ("PRIVATE_IP_BLOCKED", "DOMAIN_NOT_ALLOWED")
