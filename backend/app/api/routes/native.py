"""API routes for SHADOW's offline native passive security analysis engine."""

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.core.dependencies import require_role
from app.core.rate_limiter import rate_limiter
from app.services.native_engine.engine import native_engine

router = APIRouter(prefix="/native", tags=["native-analysis"])


def _check_rate_limit(client_id: str) -> None:
    if not rate_limiter.is_allowed(client_id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
        )


class NativeAnalysisRequest(BaseModel):
    url: str = Field(default="", max_length=2048)
    headers: dict[str, Any] = Field(default_factory=dict)
    set_cookies: list[str] = Field(default_factory=list)
    certificate: Optional[dict[str, Any]] = None
    configuration: Optional[dict[str, Any]] = None


class HarAnalysisRequest(BaseModel):
    har: dict[str, Any]
    max_entries: int = Field(default=50, ge=1, le=200)


@router.get(
    "/status",
    summary="Native analysis engine status",
    description="Confirms the offline native analysis engine is ready without ZAP or Java.",
)
async def native_status() -> dict:
    return {
        "status": "ready",
        "mode": "offline_passive",
        "external_scanner_required": False,
        "java_required": False,
        "capabilities": [
            "http_security_headers",
            "cookie_security_attributes",
            "certificate_metadata",
            "defensive_configuration",
            "har_inspection",
            "evidence_redaction",
            "deduplication",
            "risk_classification",
        ],
    }


@router.post(
    "/analyze",
    summary="Analyze supplied HTTP/certificate/configuration data offline",
)
async def analyze_bundle(
    payload: NativeAnalysisRequest,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    _check_rate_limit(current_user["id"])
    return native_engine.analyze_bundle(
        url=payload.url,
        headers=payload.headers,
        set_cookies=payload.set_cookies,
        certificate=payload.certificate,
        configuration=payload.configuration,
    )


@router.post(
    "/analyze/har",
    summary="Analyze sanitized HAR data offline",
)
async def analyze_har(
    payload: HarAnalysisRequest,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    _check_rate_limit(current_user["id"])
    try:
        return native_engine.analyze_har(payload.har, max_entries=payload.max_entries)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
