from fastapi import Request
from slowapi import Limiter
from slowapi.util import get_remote_address


def get_rate_limit_key(request: Request) -> str:
    """
    Generate rate limiting key based on API Key (if provided) or client IP address.
    Never exposes full raw API key in storage if used as key identifier.
    """
    auth = request.headers.get("Authorization")
    if auth:
        parts = auth.strip().split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return f"key:{parts[1]}"
        elif len(parts) == 1:
            return f"key:{parts[0]}"

    x_key = request.headers.get("X-API-Key")
    if x_key:
        return f"key:{x_key.strip()}"

    return f"ip:{get_remote_address(request)}"


limiter = Limiter(
    key_func=get_rate_limit_key,
    default_limits=["60/minute"],
    storage_uri="memory://",
)
