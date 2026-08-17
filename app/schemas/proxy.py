from typing import Any, Dict
from pydantic import BaseModel, Field


class ErrorDetail(BaseModel):
    """Structured error payload details."""

    code: str = Field(..., description="Machine-readable error code", json_schema_extra={"example": "DOMAIN_NOT_ALLOWED"})
    message: str = Field(..., description="Human-readable explanation of error", json_schema_extra={"example": "Domain is not in the allowed list"})


class ErrorResponse(BaseModel):
    """Standardized API error response format."""

    success: bool = Field(default=False, description="Indicates request failure")
    error: ErrorDetail = Field(..., description="Error details object")


class ProxyResponse(BaseModel):
    """Response returned when an outbound proxy request succeeds."""

    success: bool = Field(default=True, description="Indicates successful proxy execution")
    status_code: int = Field(..., description="HTTP status code returned by target server", json_schema_extra={"example": 200})
    target_url: str = Field(..., description="Target URL that was requested", json_schema_extra={"example": "https://api.ipify.org?format=json"})
    content_type: str = Field(default="text/plain", description="Content-Type header of target response", json_schema_extra={"example": "application/json"})
    headers: Dict[str, str] = Field(default_factory=dict, description="Sanitized headers returned by target server")
    body: Any = Field(..., description="Response body (JSON object, string text, or sanitized binary info)")


class MyIPResponse(BaseModel):
    """Response returned by the server outbound IP diagnostic endpoint."""

    proxy_server_ip: str = Field(..., description="Public outbound IP address of the proxy server", json_schema_extra={"example": "203.0.113.50"})


class HealthResponse(BaseModel):
    """Health check response."""

    status: str = Field(default="ok", description="Server health status", json_schema_extra={"example": "ok"})


class RootResponse(BaseModel):
    """Root endpoint response."""

    name: str = Field(default="FastAPI Testing Proxy", description="Service name")
    status: str = Field(default="running", description="Operational state")
