"""Target management API routes."""

from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.database import db
from app.core.dependencies import get_current_user, require_role
from app.core.rate_limiter import rate_limiter
from app.services.assessment_engine import engine

from app.models.assessment import TargetCreate, TargetResponse

router = APIRouter(prefix="/targets", tags=["targets"])


def _check_rate_limit(client_id: str) -> None:
    if not rate_limiter.is_allowed(client_id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
        )


@router.post(
    "",
    response_model=TargetResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register an assessment target",
    description="Register a new target for security assessment. Only hosts in the "
    "authorized targets list (ASSESSMENT_ALLOWED_HOSTS) may be registered.",
)
async def register_target(
    target_in: TargetCreate,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> TargetResponse:
    _check_rate_limit(current_user["id"])
    try:
        result = engine.register_target(
            host=target_in.host,
            port=target_in.port,
            protocol=target_in.protocol,
            description=target_in.description,
            owner_id=current_user["id"],
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
    return TargetResponse(**result)


@router.get(
    "",
    response_model=List[TargetResponse],
    summary="List registered targets",
    description="List all assessment targets owned by the current user.",
)
async def list_targets(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> List[TargetResponse]:
    _check_rate_limit(current_user["id"])
    targets = engine.list_targets(current_user["id"])
    return [TargetResponse(**t) for t in targets]


@router.delete(
    "/{target_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete an assessment target",
    description="Delete a target owned by the current user.",
)
async def delete_target(
    target_id: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> None:
    _check_rate_limit(current_user["id"])
    success = engine.remove_target(target_id, current_user["id"])
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target not found or not owned by this user",
        )
