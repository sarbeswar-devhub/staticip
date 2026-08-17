import base64
from fastapi import Request
from slowapi import Limiter
from slowapi.util import get_remote_address


def get_rate_limit_key(request: Request) -> str:
    """
    Generate rate limiting key based on:
    1. Basic Auth Username / Proxy-Authorization
    2. Bearer API Key
    3. X-API-Key Header
    4. Client IP address fallback
    """
    # Check Proxy-Authorization or Authorization
    auth = request.headers.get("Proxy-Authorization") or request.headers.get("Authorization")
    if auth:
        parts = auth.strip().split()
        if len(parts) == 2:
            scheme, token = parts[0].lower(), parts[1]
            if scheme == "basic":
                try:
                    decoded = base64.b64decode(token).decode("utf-8", errors="ignore")
                    if ":" in decoded:
                        user = decoded.split(":", 1)[0]
                        return f"user:{user}"
                except Exception:
                    pass
            elif scheme == "bearer":
                return f"key:{token}"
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
