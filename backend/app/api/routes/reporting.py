"""Reporting and analytics API routes.

Provides endpoints for report generation, download, listing, and
analytics data (severity distribution, trends, comparisons, remediation progress).
"""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status, Query

from app.core.rate_limiter import rate_limiter
from app.core.dependencies import get_current_user, require_role
from app.services.reporting.analytics_engine import analytics_engine
from app.services.reporting.report_generator import report_generator
from app.models.reporting import (
    ReportFormat,
    ReportGenerationRequest,
    ReportType,
)

router = APIRouter(prefix="/reports", tags=["reports"])


def _check_rate_limit(client_id: str) -> None:
    if not rate_limiter.is_allowed(client_id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
        )


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

@router.post(
    "/generate",
    response_model=dict,
    status_code=status.HTTP_201_CREATED,
    summary="Generate a security assessment report",
    description="Generate a report in PDF, HTML, CSV, or JSON format based on "
    "authorized assessment data. Report generation runs asynchronously.",
)
async def generate_report(
    request: ReportGenerationRequest,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    _check_rate_limit(current_user["id"])
    try:
        result = report_generator.create_report_request(
            title=request.title,
            report_type=ReportType(request.report_type),
            report_format=ReportFormat(request.report_format),
            owner_id=current_user["id"],
            target=request.target,
            include_evidence=request.include_evidence,
            include_remediation=request.include_remediation,
            date_range_days=request.date_range_days,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Report generation failed: {str(exc)}",
        )
    return result


@router.get(
    "",
    response_model=List[dict],
    summary="List reports",
    description="List all reports owned by the current user.",
)
async def list_reports(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> List[dict]:
    _check_rate_limit(current_user["id"])
    reports = report_generator.list_reports(current_user["id"])
    return reports


@router.get(
    "/{report_id}",
    response_model=dict,
    summary="Get report details",
    description="Get metadata and status of a specific report.",
)
async def get_report(
    report_id: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    _check_rate_limit(current_user["id"])
    result = report_generator.get_report(report_id, current_user["id"])
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found or not owned by this user",
        )
    return result


@router.get(
    "/{report_id}/download",
    summary="Download a generated report",
    description="Download a generated report file. Returns the file as a binary "
    "download with appropriate content type.",
)
async def download_report(
    report_id: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
):
    _check_rate_limit(current_user["id"])
    result = report_generator.download_report(report_id, current_user["id"])
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found, not owned by this user, or file not available",
        )
    content, filename, content_type = result
    from fastapi.responses import Response
    return Response(
        content=content,
        media_type=content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )


@router.delete(
    "/{report_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a report",
    description="Delete a report record and its associated file.",
)
async def delete_report(
    report_id: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> None:
    _check_rate_limit(current_user["id"])
    success = report_generator.delete_report(report_id, current_user["id"])
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found or not owned by this user",
        )


# ---------------------------------------------------------------------------
# Analytics endpoints
# ---------------------------------------------------------------------------

@router.get(
    "/analytics/summary",
    response_model=dict,
    summary="Get analytics summary",
    description="Get overall analytics summary including severity distribution, "
    "trend analysis, and remediation progress.",
)
async def get_analytics_summary(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
    days: Optional[int] = Query(
        30, description="Number of days to look back (None for all time)"
    ),
) -> dict:
    _check_rate_limit(current_user["id"])
    return analytics_engine.get_summary(current_user["id"], days=days)


@router.get(
    "/analytics/severity-distribution",
    response_model=dict,
    summary="Get severity distribution",
    description="Get vulnerability severity distribution with counts and percentages.",
)
async def get_severity_distribution(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
    days: Optional[int] = Query(
        30, description="Number of days to look back (None for all time)"
    ),
) -> dict:
    _check_rate_limit(current_user["id"])
    return analytics_engine.get_severity_distribution(current_user["id"], days=days)


@router.get(
    "/analytics/trends",
    response_model=dict,
    summary="Get historical trend analysis",
    description="Get historical assessment trends over time.",
)
async def get_trend_analysis(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
    period: Optional[str] = Query(
        "weekly", description="Grouping period: daily, weekly, monthly"
    ),
    days: Optional[int] = Query(
        90, description="Number of days to look back"
    ),
) -> dict:
    _check_rate_limit(current_user["id"])
    return analytics_engine.get_trend_analysis(
        current_user["id"], period=period, days=days
    )


@router.get(
    "/analytics/comparison",
    response_model=dict,
    summary="Get assessment comparison",
    description="Get comparison data for the same authorized target across "
    "multiple assessments, showing new, recurring, and resolved vulnerabilities.",
)
async def get_comparison_data(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
    target: str = Query(..., description="Target host to compare"),
    days: Optional[int] = Query(
        90, description="Number of days to look back"
    ),
) -> dict:
    _check_rate_limit(current_user["id"])
    return analytics_engine.get_comparison_data(
        current_user["id"], target=target, days=days
    )


@router.get(
    "/analytics/remediation-progress",
    response_model=dict,
    summary="Get remediation progress",
    description="Get remediation progress tracking data showing resolved, "
    "in-progress, and open vulnerabilities.",
)
async def get_remediation_progress(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
    days: Optional[int] = Query(
        30, description="Number of days to look back"
    ),
) -> dict:
    _check_rate_limit(current_user["id"])
    return analytics_engine.get_remediation_progress(
        current_user["id"], days=days
    )
