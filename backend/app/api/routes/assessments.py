"""Assessment management API routes."""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status, Query

from app.core.rate_limiter import rate_limiter
from app.core.dependencies import get_current_user, require_role
from app.services.assessment_engine import engine

from app.models.assessment import (
    AssessmentCreate,
    AssessmentResponse,
    AssessmentStatus,
    FindingCreate,
    FindingResponse,
    Severity,
)

router = APIRouter(prefix="/assessments", tags=["assessments"])


def _check_rate_limit(client_id: str) -> None:
    if not rate_limiter.is_allowed(client_id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
        )


@router.post(
    "",
    response_model=AssessmentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new assessment",
    description="Create a new security assessment for a registered target. "
    "The assessment runs asynchronously in the background.",
)
async def create_assessment(
    assessment_in: AssessmentCreate,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> AssessmentResponse:
    _check_rate_limit(current_user["id"])
    try:
        result = engine.create_assessment_record(
            target_id=assessment_in.target_id,
            owner_id=current_user["id"],
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
    # Start background execution
    engine.start_assessment(result["id"])
    return AssessmentResponse(**result)


@router.get(
    "",
    response_model=List[AssessmentResponse],
    summary="List assessments",
    description="List all assessments owned by the current user.",
)
async def list_assessments(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> List[AssessmentResponse]:
    _check_rate_limit(current_user["id"])
    assessments = engine.list_assessments(current_user["id"])
    return [AssessmentResponse(**a) for a in assessments]


@router.get(
    "/{assessment_id}",
    response_model=AssessmentResponse,
    summary="Get assessment status",
    description="Get the status and details of a specific assessment.",
)
async def get_assessment(
    assessment_id: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> AssessmentResponse:
    _check_rate_limit(current_user["id"])
    result = engine.get_assessment_record(assessment_id, current_user["id"])
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assessment not found or not owned by this user",
        )
    return AssessmentResponse(**result)


@router.post(
    "/{assessment_id}/cancel",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Cancel an assessment",
    description="Cancel a pending or running assessment owned by the current user.",
)
async def cancel_assessment(
    assessment_id: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> None:
    _check_rate_limit(current_user["id"])
    success = engine.cancel_assessment_record(assessment_id, current_user["id"])
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assessment not found, not owned by this user, or not cancellable",
        )


@router.get(
    "/{assessment_id}/findings",
    response_model=List[FindingResponse],
    summary="List assessment findings",
    description="List all security findings for a specific assessment.",
)
async def list_findings(
    assessment_id: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
    severity: Optional[Severity] = Query(
        None, description="Filter findings by severity level"
    ),
) -> List[FindingResponse]:
    _check_rate_limit(current_user["id"])

    # Verify ownership
    assessment = engine.get_assessment_record(assessment_id, current_user["id"])
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assessment not found or not owned by this user",
        )

    from app.crud.assessment import get_findings_by_assessment

    findings = get_findings_by_assessment(assessment_id)
    if severity:
        findings = [f for f in findings if f.get("severity") == severity.value]

    return [FindingResponse(**f) for f in findings]
