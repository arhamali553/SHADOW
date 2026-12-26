"""Root route returning project information."""

from fastapi import APIRouter

router = APIRouter()


@router.get(
    "/",
    summary="Project information",
    description="Returns basic information about the SHADOW platform.",
)
async def root() -> dict:
    return {
        "project": "SHADOW - Security Assessment Platform",
        "phase": 1,
        "stage": "foundation",
        "version": "1.0.0",
        "status": "operational",
    }
