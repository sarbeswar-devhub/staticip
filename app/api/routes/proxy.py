from typing import Optional
from fastapi import APIRouter, Depends, Query, Request, status
from app.core.config import Settings, get_settings
from app.core.rate_limit import limiter
from app.core.security import verify_api_key
from app.schemas.proxy import ErrorResponse, MyIPResponse, ProxyResponse
from app.services.proxy_service import ProxyService, ProxyServiceError
from app.services.url_validator import validate_target_url


router = APIRouter(prefix="/api/v1", tags=["Proxy Endpoints"])


def get_proxy_service(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> ProxyService:
    """Dependency that returns the shared ProxyService from app state."""
    return request.app.state.proxy_service


@router.get(
    "/my-ip",
    response_model=MyIPResponse,
    summary="Check Proxy Server Outbound IP",
    description=(
        "Executes a server-side request to api.ipify.org to determine the public "
        "outbound IP address of the hosting server."
    ),
    responses={
        401: {"model": ErrorResponse, "description": "Unauthorized"},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
        502: {"model": ErrorResponse, "description": "Connection to IP service failed"},
    },
)
@limiter.limit("30/minute")
async def get_my_ip(
    request: Request,
    api_key: str = Depends(verify_api_key),
    proxy_service: ProxyService = Depends(get_proxy_service),
    settings: Settings = Depends(get_settings),
) -> MyIPResponse:
    """Fetch the server outbound public IP address."""
    target_url = "https://api.ipify.org?format=json"

    # Validate target URL against security policies
    validated = validate_target_url(target_url, settings)

    res = await proxy_service.execute_request(
        target_url=validated.clean_url,
        method="GET",
    )

    if isinstance(res.body, dict) and "ip" in res.body:
        ip_val = res.body["ip"]
    elif isinstance(res.body, str):
        ip_val = res.body.strip()
    else:
        ip_val = str(res.body)

    return MyIPResponse(proxy_server_ip=ip_val)


@router.get(
    "/proxy",
    response_model=ProxyResponse,
    summary="Proxy HTTP/HTTPS Request",
    description=(
        "Performs an authenticated server-side outbound HTTP request to the specified target URL. "
        "Strictly validates the destination against whitelist and SSRF blocking rules."
    ),
    responses={
        400: {"model": ErrorResponse, "description": "Invalid URL or parameters"},
        401: {"model": ErrorResponse, "description": "Unauthorized (missing or invalid API key)"},
        403: {"model": ErrorResponse, "description": "Forbidden (domain not allowed or private IP blocked)"},
        413: {"model": ErrorResponse, "description": "Payload too large"},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
        502: {"model": ErrorResponse, "description": "Target connection error"},
        503: {"model": ErrorResponse, "description": "Concurrency limit reached"},
        504: {"model": ErrorResponse, "description": "Target server timeout"},
    },
)
@limiter.limit("30/minute")
async def proxy_request(
    request: Request,
    url: str = Query(
        ...,
        description="Full target HTTP or HTTPS URL to request",
        examples=["https://api.ipify.org?format=json"],
    ),
    api_key: str = Depends(verify_api_key),
    proxy_service: ProxyService = Depends(get_proxy_service),
    settings: Settings = Depends(get_settings),
) -> ProxyResponse:
    """Validate and proxy the requested outbound HTTP request."""
    # Validate and resolve destination
    validated = validate_target_url(url, settings)

    # Extract client safe headers
    client_headers = {k: v for k, v in request.headers.items()}

    # Execute outbound request
    return await proxy_service.execute_request(
        target_url=validated.clean_url,
        method=request.method,
        client_headers=client_headers,
    )
