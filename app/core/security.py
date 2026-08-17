import secrets
from typing import Optional
from fastapi import Depends, Header, HTTPException, status
from app.core.config import Settings, get_settings


async def verify_api_key(
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    settings: Settings = Depends(get_settings),
) -> str:
    """
    Authenticate request via Bearer token or X-API-Key header.
    Prefers Authorization: Bearer <token>.
    Uses constant-time comparison to prevent timing attacks.
    """
    provided_key: Optional[str] = None

    if authorization:
        parts = authorization.strip().split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            provided_key = parts[1]
        elif len(parts) == 1:
            # Fallback if someone passed token directly without Bearer prefix
            provided_key = parts[0]

    if not provided_key and x_api_key:
        provided_key = x_api_key.strip()

    if not provided_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Secure constant-time comparison
    if not secrets.compare_digest(provided_key, settings.PROXY_API_KEY):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return provided_key
