import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from app.api.routes.health import router as health_router
from app.api.routes.proxy import router as proxy_router
from app.core.config import Settings, get_settings
from app.core.logging import setup_logging
from app.core.rate_limit import limiter
from app.middleware.request_logging import RequestLoggingMiddleware
from app.services.proxy_service import ProxyService, ProxyServiceError
from app.services.url_validator import URLValidationError


logger = logging.getLogger("main")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifecycle manager: initialize shared resources and clean up on exit."""
    settings = get_settings()
    setup_logging(settings.LOG_LEVEL)

    logger.info("Starting up FastAPI Testing Proxy service", extra={"env": settings.APP_ENV})

    # Instantiate shared proxy service
    proxy_service = ProxyService(settings)
    app.state.proxy_service = proxy_service

    yield

    logger.info("Shutting down proxy service resources")
    await proxy_service.close()


def create_app() -> FastAPI:
    """FastAPI application factory."""
    settings = get_settings()

    app = FastAPI(
        title=settings.APP_NAME,
        description=(
            "A secure, production-structured HTTP/HTTPS testing proxy server designed for "
            "evaluating outbound server connectivity, SSRF defense, and outbound IP diagnostics."
        ),
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    # Attach Rate Limiter state
    app.state.limiter = limiter

    # Exception Handlers
    @app.exception_handler(RateLimitExceeded)
    async def rate_limit_handler(request: Request, exc: RateLimitExceeded) -> JSONResponse:
        msg = "Rate limit exceeded. Please slow down your requests."
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={
                "detail": msg,
                "success": False,
                "error": {
                    "code": "RATE_LIMIT_EXCEEDED",
                    "message": msg,
                },
            },
        )

    @app.exception_handler(URLValidationError)
    async def url_validation_error_handler(request: Request, exc: URLValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "detail": exc.message,
                "success": False,
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                },
            },
        )

    @app.exception_handler(ProxyServiceError)
    async def proxy_service_error_handler(request: Request, exc: ProxyServiceError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "detail": exc.message,
                "success": False,
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                },
            },
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        code_map = {
            401: "AUTHENTICATION_REQUIRED",
            403: "FORBIDDEN",
            404: "NOT_FOUND",
            405: "METHOD_NOT_ALLOWED",
            422: "VALIDATION_ERROR",
        }
        code = code_map.get(exc.status_code, "HTTP_ERROR")
        detail_msg = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
        return JSONResponse(
            status_code=exc.status_code,
            headers=exc.headers,
            content={
                "detail": detail_msg,
                "success": False,
                "error": {
                    "code": code,
                    "message": detail_msg,
                },
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.error(f"Unhandled server error: {str(exc)}", exc_info=True)
        msg = "An unexpected internal server error occurred."
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "detail": msg,
                "success": False,
                "error": {
                    "code": "INTERNAL_SERVER_ERROR",
                    "message": msg,
                },
            },
        )

    # Middlewares
    app.add_middleware(SlowAPIMiddleware)
    app.add_middleware(RequestLoggingMiddleware)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "HEAD", "OPTIONS"],
        allow_headers=["*"],
    )

    # Routes
    app.include_router(health_router)
    app.include_router(proxy_router)

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "app.main:app",
        host=settings.APP_HOST,
        port=settings.APP_PORT,
        reload=(settings.APP_ENV == "development"),
    )
