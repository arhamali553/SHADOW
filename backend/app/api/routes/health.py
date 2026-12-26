"""Health routes returning backend and database status."""

from fastapi import APIRouter
from app.core.config import settings

from app.core.database import db, is_connected

router = APIRouter()


@router.get(
    "/health",
    summary="Backend health status",
    description="Returns the health status of the backend API.",
)
async def health() -> dict:
    return {
        "status": "healthy",
        "service": "shadow-backend",
    }


@router.get(
    "/health/database",
    summary="Database health status",
    description="Returns the health status of the MongoDB connection.",
)
def database_health() -> dict:
    connected = is_connected()
    return {
        "status": "healthy" if connected else "unhealthy",
        "service": "shadow-backend",
        "database": "mongodb",
        "connected": connected,
        "mode": settings.database_mode,
    }
