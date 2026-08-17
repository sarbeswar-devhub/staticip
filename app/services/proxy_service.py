import asyncio
import json
import logging
from typing import Any, Dict, Optional
import httpx
from app.core.config import Settings
from app.schemas.proxy import ProxyResponse


logger = logging.getLogger("proxy_service")


class ProxyServiceError(Exception):
    """Exception raised during proxy execution."""

    def __init__(self, code: str, message: str, status_code: int = 502):
        self.code = code
        self.message = message
        self.status_code = status_code
        super().__init__(message)


class ProxyService:
    """Service to handle outbound HTTP/HTTPS proxying with concurrency and security controls."""

    # Headers that are safe to forward from client
    ALLOWED_FORWARD_HEADERS = {
        "accept",
        "accept-encoding",
        "content-type",
    }

    # Headers to exclude from the target server response
    HOP_BY_HOP_HEADERS = {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }

    def __init__(self, settings: Settings, client: Optional[httpx.AsyncClient] = None):
        self.settings = settings
        self._semaphore = asyncio.Semaphore(settings.MAX_CONCURRENT_REQUESTS)
        self._client = client

    def get_client(self) -> httpx.AsyncClient:
        """Return or lazily initialize the shared AsyncClient."""
        if self._client is None or self._client.is_closed:
            timeout = httpx.Timeout(
                timeout=self.settings.REQUEST_TIMEOUT,
                connect=self.settings.CONNECT_TIMEOUT,
                read=self.settings.READ_TIMEOUT,
                write=self.settings.WRITE_TIMEOUT,
                pool=self.settings.POOL_TIMEOUT,
            )
            limits = httpx.Limits(
                max_connections=self.settings.MAX_CONCURRENT_REQUESTS * 2,
                max_keepalive_connections=self.settings.MAX_CONCURRENT_REQUESTS,
            )
            self._client = httpx.AsyncClient(
                timeout=timeout,
                limits=limits,
                follow_redirects=False,
            )
        return self._client

    async def close(self):
        """Close client resources."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()

    def _prepare_request_headers(self, incoming_headers: Optional[Dict[str, str]]) -> Dict[str, str]:
        """Filter incoming headers to only safe, non-sensitive headers and inject User-Agent."""
        headers: Dict[str, str] = {
            "User-Agent": self.settings.PROXY_USER_AGENT,
        }

        if incoming_headers:
            for k, v in incoming_headers.items():
                k_lower = k.lower()
                if k_lower in self.ALLOWED_FORWARD_HEADERS:
                    headers[k] = v

        return headers

    def _sanitize_response_headers(self, raw_headers: httpx.Headers) -> Dict[str, str]:
        """Filter hop-by-hop and sensitive headers from target response."""
        sanitized: Dict[str, str] = {}
        for k, v in raw_headers.items():
            k_lower = k.lower()
            if k_lower not in self.HOP_BY_HOP_HEADERS:
                sanitized[k] = v
        return sanitized

    async def execute_request(
        self,
        target_url: str,
        method: str = "GET",
        client_headers: Optional[Dict[str, str]] = None,
    ) -> ProxyResponse:
        """
        Execute an outbound HTTP request through the proxy service with
        concurrency limits, streaming response-size checks, and structured parsing.
        """
        method = method.upper()
        if method not in self.settings.allowed_methods_list:
            raise ProxyServiceError(
                code="METHOD_NOT_ALLOWED",
                message=f"HTTP method '{method}' is not permitted. Allowed methods: {self.settings.ALLOWED_METHODS}",
                status_code=405,
            )

        # Enforce concurrency limit
        try:
            # Non-blocking attempt or wait briefly
            await asyncio.wait_for(self._semaphore.acquire(), timeout=0.1)
        except asyncio.TimeoutError:
            raise ProxyServiceError(
                code="CONCURRENCY_LIMIT_REACHED",
                message=f"Maximum concurrent proxy requests ({self.settings.MAX_CONCURRENT_REQUESTS}) reached. Please retry shortly.",
                status_code=503,
            )

        try:
            client = self.get_client()
            headers = self._prepare_request_headers(client_headers)

            try:
                # Stream the response to enforce MAX_RESPONSE_SIZE without unbounded buffering
                async with client.stream(method=method, url=target_url, headers=headers) as response:
                    raw_content = bytearray()
                    async for chunk in response.aiter_bytes(chunk_size=16384):
                        raw_content.extend(chunk)
                        if len(raw_content) > self.settings.MAX_RESPONSE_SIZE:
                            raise ProxyServiceError(
                                code="RESPONSE_TOO_LARGE",
                                message=(
                                    f"Response size exceeded the maximum allowed limit of "
                                    f"{self.settings.MAX_RESPONSE_SIZE} bytes"
                                ),
                                status_code=413,
                            )

                    content_type = response.headers.get("Content-Type", "application/octet-stream")
                    sanitized_headers = self._sanitize_response_headers(response.headers)
                    parsed_body = self._parse_body(bytes(raw_content), content_type)

                    return ProxyResponse(
                        success=True,
                        status_code=response.status_code,
                        target_url=target_url,
                        content_type=content_type,
                        headers=sanitized_headers,
                        body=parsed_body,
                    )

            except httpx.TimeoutException:
                raise ProxyServiceError(
                    code="TARGET_TIMEOUT",
                    message=f"Target server did not respond within {self.settings.REQUEST_TIMEOUT}s timeout",
                    status_code=504,
                )
            except httpx.ConnectError as e:
                raise ProxyServiceError(
                    code="TARGET_CONNECTION_ERROR",
                    message=f"Failed to connect to target server: {str(e)}",
                    status_code=502,
                )
            except httpx.HTTPError as e:
                raise ProxyServiceError(
                    code="TARGET_ERROR",
                    message=f"Outbound HTTP request error: {str(e)}",
                    status_code=502,
                )

        finally:
            self._semaphore.release()

    def _parse_body(self, content_bytes: bytes, content_type: str) -> Any:
        """Parse response content safely based on content type."""
        ct_lower = content_type.lower()

        # Handle empty content
        if not content_bytes:
            return ""

        # JSON response
        if "application/json" in ct_lower or "+json" in ct_lower:
            try:
                return json.loads(content_bytes.decode("utf-8"))
            except Exception:
                # If JSON parsing fails, fall back to string
                return content_bytes.decode("utf-8", errors="replace")

        # Text-based responses
        if (
            ct_lower.startswith("text/")
            or "application/xml" in ct_lower
            or "application/javascript" in ct_lower
            or "application/xhtml+xml" in ct_lower
        ):
            return content_bytes.decode("utf-8", errors="replace")

        # Safe representation for binary data
        return {
            "_type": "binary",
            "size_bytes": len(content_bytes),
            "content_type": content_type,
            "message": "Binary content suppressed for safety",
        }
