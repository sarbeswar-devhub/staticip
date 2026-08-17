import base64
import secrets
from typing import Optional
from fastapi import Depends, Header, HTTPException, status
from app.core.config import Settings, get_settings


async def verify_api_key(
    authorization: Optional[str] = Header(None, alias="Authorization"),
    proxy_authorization: Optional[str] = Header(None, alias="Proxy-Authorization"),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    settings: Settings = Depends(get_settings),
) -> str:
    """
    Authenticate request via:
    1. HTTP Basic Auth (Authorization: Basic <base64(user:pass)>)
    2. Proxy Basic Auth (Proxy-Authorization: Basic <base64(user:pass)>)
    3. Bearer Token (Authorization: Bearer <API_KEY>)
    4. X-API-Key Header (X-API-Key: <API_KEY>)

    Uses constant-time comparison to prevent timing attacks.
    """
    # 1. Check Proxy-Authorization or Authorization for Basic Auth (user:pass)
    auth_header = proxy_authorization or authorization
    if auth_header:
        parts = auth_header.strip().split()
        if len(parts) == 2:
            scheme, token = parts[0].lower(), parts[1]

            if scheme == "basic":
                try:
                    decoded = base64.b64decode(token).decode("utf-8", errors="ignore")
                    if ":" in decoded:
                        user, password = decoded.split(":", 1)
                        # Check against PROXY_USERNAME & PROXY_PASSWORD
                        user_matches = secrets.compare_digest(user, settings.PROXY_USERNAME)
                        pass_matches = secrets.compare_digest(password, settings.PROXY_PASSWORD)
                        key_matches = secrets.compare_digest(password, settings.PROXY_API_KEY)

                        if (user_matches and pass_matches) or (user_matches and key_matches):
                            return f"user:{user}"
                except Exception:
                    pass

            elif scheme == "bearer":
                if secrets.compare_digest(token, settings.PROXY_API_KEY):
                    return f"key:{token}"

        elif len(parts) == 1:
            # Token passed directly
            if secrets.compare_digest(parts[0], settings.PROXY_API_KEY):
                return f"key:{parts[0]}"

    # 2. Check X-API-Key header
    if x_api_key:
        clean_key = x_api_key.strip()
        if secrets.compare_digest(clean_key, settings.PROXY_API_KEY):
            return f"key:{clean_key}"

    # Authentication failed
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing API key or Basic Auth credentials",
        headers={"WWW-Authenticate": 'Basic realm="FastAPI Proxy", Bearer'},
    )
