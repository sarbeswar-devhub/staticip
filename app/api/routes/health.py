from fastapi import APIRouter
from app.schemas.proxy import HealthResponse, RootResponse


router = APIRouter(tags=["Health & Status"])


@router.get(
    "/",
    response_model=RootResponse,
    summary="Root Service Status",
    description="Returns service name and operational status",
)
async def root() -> RootResponse:
    """Root endpoint to check service status."""
    return RootResponse(name="FastAPI Testing Proxy", status="running")


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Health Check",
    description="Liveness probe endpoint for container orchestration and uptime monitoring",
)
async def health_check() -> HealthResponse:
    """Health check endpoint."""
    return HealthResponse(status="ok")
