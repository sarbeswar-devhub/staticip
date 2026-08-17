import logging
import re
import time
import uuid
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response


logger = logging.getLogger("audit_logger")

SAFE_REQUEST_ID_REGEX = re.compile(r"^[a-zA-Z0-9_\-\.]{1,128}$")


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """
    Middleware that attaches a unique X-Request-ID and logs structured
    timing and audit information for each incoming request without sensitive data.
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        start_time = time.perf_counter()

        # Extract or generate Request ID
        client_req_id = request.headers.get("X-Request-ID")
        if client_req_id and SAFE_REQUEST_ID_REGEX.match(client_req_id):
            request_id = client_req_id
        else:
            request_id = str(uuid.uuid4())

        # Store in request state for downstream handlers
        request.state.request_id = request_id

        # Redacted query parameters (strip key values or full sensitive params)
        clean_query = ""
        if request.url.query:
            # Mask any param named key, token, secret, auth
            params = request.query_params.multi_items()
            safe_params = []
            for k, v in params:
                if k.lower() in ("key", "api_key", "token", "secret", "auth"):
                    safe_params.append((k, "[REDACTED]"))
                else:
                    safe_params.append((k, v))
            clean_query = "&".join(f"{k}={v}" for k, v in safe_params)

        try:
            response = await call_next(request)
        except Exception as exc:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log_record = logging.LogRecord(
                name="audit_logger",
                level=logging.ERROR,
                pathname=__file__,
                lineno=0,
                msg=f"Unhandled exception processing {request.method} {request.url.path}",
                args=(),
                exc_info=None,
            )
            log_record.extra_fields = {
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "query": clean_query,
                "duration_ms": duration_ms,
                "error": str(exc),
            }
            logger.handle(log_record)
            raise exc

        duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
        response.headers["X-Request-ID"] = request_id

        log_record = logging.LogRecord(
            name="audit_logger",
            level=logging.INFO,
            pathname=__file__,
            lineno=0,
            msg=f"{request.method} {request.url.path} returned {response.status_code} in {duration_ms}ms",
            args=(),
            exc_info=None,
        )
        log_record.extra_fields = {
            "request_id": request_id,
            "method": request.method,
            "path": request.url.path,
            "query": clean_query,
            "status_code": response.status_code,
            "duration_ms": duration_ms,
        }
        logger.handle(log_record)

        return response
