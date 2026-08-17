import ipaddress
import socket
from dataclasses import dataclass
from typing import List, Set
from urllib.parse import urlparse
from app.core.config import Settings


class URLValidationError(Exception):
    """Exception raised when a URL fails security or validation checks."""

    def __init__(self, code: str, message: str, status_code: int = 400):
        self.code = code
        self.message = message
        self.status_code = status_code
        super().__init__(message)


@dataclass
class ValidatedURLInfo:
    """Normalized and validated URL information with resolved IPs."""

    original_url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: List[str]
    clean_url: str


# Explicit list of blocked IP networks (IPv4 and IPv6)
BLOCKED_NETWORKS: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
    ipaddress.ip_network("0.0.0.0/8"),          # Current network
    ipaddress.ip_network("10.0.0.0/8"),         # Private RFC 1918
    ipaddress.ip_network("100.64.0.0/10"),      # Carrier-Grade NAT (CGNAT)
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback
    ipaddress.ip_network("169.254.0.0/16"),     # Link-Local / Cloud Metadata
    ipaddress.ip_network("172.16.0.0/12"),      # Private RFC 1918
    ipaddress.ip_network("192.168.0.0/16"),     # Private RFC 1918
    ipaddress.ip_network("224.0.0.0/4"),        # Multicast
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved for Future Use
    ipaddress.ip_network("255.255.255.255/32"), # Broadcast
    ipaddress.ip_network("::/128"),             # Unspecified
    ipaddress.ip_network("::1/128"),            # Loopback
    ipaddress.ip_network("fc00::/7"),           # Unique Local Address (ULA)
    ipaddress.ip_network("fe80::/10"),          # Link-Local
    ipaddress.ip_network("ff00::/8"),           # Multicast
]

NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")

BLOCKED_HOSTNAMES: Set[str] = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "instance-data",
}


def is_ip_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check if an IP address falls into private, loopback, link-local, or cloud metadata ranges."""
    # Handle IPv4-mapped IPv6 addresses (::ffff:x.x.x.x)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return is_ip_blocked(ip.ipv4_mapped)

    # Handle NAT64 Well-Known Prefix (64:ff9b::/96) used in modern dual-stack / IPv6 networks
    if isinstance(ip, ipaddress.IPv6Address) and ip in NAT64_PREFIX:
        embedded_ipv4 = ipaddress.IPv4Address(ip.packed[-4:])
        return is_ip_blocked(embedded_ipv4)

    # Check standard attributes
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
    ):
        return True

    # Check against explicit blocked networks
    for network in BLOCKED_NETWORKS:
        if ip in network:
            return True

    return False


def is_domain_whitelisted(hostname: str, allowed_domains: List[str], allow_subdomains: bool) -> bool:
    """Check if hostname matches the configured domain whitelist."""
    if not allowed_domains:
        return False

    hostname = hostname.lower()

    for domain in allowed_domains:
        domain = domain.lower()
        if hostname == domain:
            return True
        if allow_subdomains and hostname.endswith("." + domain):
            return True

    return False


def validate_target_url(url: str, settings: Settings) -> ValidatedURLInfo:
    """
    Validate target URL according to strict security rules:
    - Non-empty and within length limits
    - HTTP or HTTPS scheme only
    - Valid hostname without user credentials
    - Hostname matches allowed domain whitelist
    - DNS resolution to IP addresses
    - Resolved IP addresses are checked against all private/internal/cloud-metadata networks
    """
    if not url or not url.strip():
        raise URLValidationError(code="INVALID_URL", message="URL parameter cannot be empty")

    url = url.strip()

    if len(url) > settings.MAX_URL_LENGTH:
        raise URLValidationError(
            code="INVALID_URL",
            message=f"URL exceeds maximum allowed length of {settings.MAX_URL_LENGTH} characters",
        )

    try:
        parsed = urlparse(url)
    except Exception as e:
        raise URLValidationError(code="INVALID_URL", message=f"Malformed URL: {str(e)}")

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise URLValidationError(
            code="INVALID_URL",
            message=f"Unsupported URL scheme '{scheme}'. Only 'http' and 'https' are permitted",
        )

    if not parsed.netloc:
        raise URLValidationError(code="INVALID_URL", message="URL must contain a valid host")

    # Reject embedded user info (e.g. http://user:pass@host/)
    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise URLValidationError(
            code="INVALID_URL",
            message="Embedded credentials (username/password) in URL are prohibited",
        )

    # Extract hostname and port
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise URLValidationError(code="INVALID_URL", message="Hostname could not be determined")

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".localhost"):
        raise URLValidationError(
            code="PRIVATE_IP_BLOCKED",
            message=f"Access to '{hostname}' is blocked for security reasons",
            status_code=403,
        )

    # Check allowed domain whitelist
    allowed_list = settings.allowed_domains_list
    if not allowed_list:
        raise URLValidationError(
            code="DOMAIN_NOT_ALLOWED",
            message="No allowed domains are configured. Proxy is securely restricted.",
            status_code=403,
        )

    if not is_domain_whitelisted(hostname, allowed_list, settings.ALLOW_SUBDOMAINS):
        raise URLValidationError(
            code="DOMAIN_NOT_ALLOWED",
            message=f"Domain '{hostname}' is not in the allowed domains whitelist",
            status_code=403,
        )

    port = parsed.port or (443 if scheme == "https" else 80)

    # Check if hostname is an IP literal
    try:
        direct_ip = ipaddress.ip_address(hostname)
        if is_ip_blocked(direct_ip):
            raise URLValidationError(
                code="PRIVATE_IP_BLOCKED",
                message=f"Target IP '{hostname}' is in a private or restricted network",
                status_code=403,
            )
        resolved_ips = [str(direct_ip)]
    except ValueError:
        # Hostname is a domain name, resolve via DNS
        try:
            addr_info = socket.getaddrinfo(
                hostname,
                port,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as e:
            raise URLValidationError(
                code="HOST_RESOLUTION_FAILED",
                message=f"Failed to resolve hostname '{hostname}': {str(e)}",
            )
        except Exception as e:
            raise URLValidationError(
                code="HOST_RESOLUTION_FAILED",
                message=f"DNS resolution error for '{hostname}': {str(e)}",
            )

        resolved_ips = list({info[4][0] for info in addr_info if info[4]})
        if not resolved_ips:
            raise URLValidationError(
                code="HOST_RESOLUTION_FAILED",
                message=f"No IP addresses resolved for hostname '{hostname}'",
            )

        for ip_str in resolved_ips:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                raise URLValidationError(
                    code="PRIVATE_IP_BLOCKED",
                    message=f"Resolved invalid IP address: '{ip_str}'",
                    status_code=403,
                )

            if is_ip_blocked(ip_obj):
                raise URLValidationError(
                    code="PRIVATE_IP_BLOCKED",
                    message=f"Resolved IP address '{ip_str}' is in a private or restricted network",
                    status_code=403,
                )

    return ValidatedURLInfo(
        original_url=url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        resolved_ips=resolved_ips,
        clean_url=url,
    )
