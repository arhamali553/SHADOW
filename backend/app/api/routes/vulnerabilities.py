"""Vulnerability management API routes."""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status, Query

from app.core.rate_limiter import rate_limiter
from app.core.dependencies import get_current_user, require_role
from app.services.vulnerability.vuln_service import vuln_service
from app.models.vulnerability import VulnerabilityStatus, VulnerabilityUpdate

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


def _check_rate_limit(client_id: str) -> None:
    if not rate_limiter.is_allowed(client_id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
        )


@router.post(
    "/scan",
    summary="Run vulnerability assessment scan",
    description="Run passive vulnerability assessment modules against an authorized "
    "target. Only targets in ASSESSMENT_ALLOWED_HOSTS may be scanned.",
)
async def run_vuln_scan(
    target: str,
    modules: Optional[str] = Query(
        None, description="Comma-separated module list: sqli, xss, misconfig, auth, info_exposure, cookies, headers, all"
    ),
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    _check_rate_limit(current_user["id"])
    module_list = [m.strip() for m in modules.split(",")] if modules else ["all"]
    try:
        result = vuln_service.run_vulnerability_scan(
            target=target,
            modules=module_list,
            owner_id=current_user["id"],
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Vulnerability scan failed: {str(exc)}",
        )
    return result


@router.get(
    "",
    response_model=List[dict],
    summary="List vulnerabilities",
    description="List all vulnerability findings owned by the current user.",
)
async def list_vulnerabilities(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> List[dict]:
    _check_rate_limit(current_user["id"])
    vulns = vuln_service.list_vulnerabilities(current_user["id"])
    return vulns


@router.get(
    "/summary",
    response_model=dict,
    summary="Get vulnerability summary",
    description="Get counts of vulnerabilities by severity and status.",
)
async def get_summary(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    _check_rate_limit(current_user["id"])
    return vuln_service.get_summary(current_user["id"])


@router.get(
    "/{vuln_id}",
    response_model=dict,
    summary="Get vulnerability detail",
    description="Get detailed information about a specific vulnerability finding.",
)
async def get_vulnerability(
    vuln_id: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    _check_rate_limit(current_user["id"])
    result = vuln_service.get_vulnerability(vuln_id, current_user["id"])
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found or not owned by this user",
        )
    return result


@router.patch(
    "/{vuln_id}/status",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Update vulnerability status",
    description="Update the status of a vulnerability finding (Open, Under Review, Confirmed, False Positive, Resolved).",
)
async def update_vuln_status(
    vuln_id: str,
    update: VulnerabilityUpdate,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> None:
    _check_rate_limit(current_user["id"])
    if update.status is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Status is required",
        )
    success = vuln_service.update_status(
        vuln_id, current_user["id"], update.status, update.notes
    )
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found or not owned by this user",
        )
