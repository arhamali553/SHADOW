"""Authenticated administrator API routes (/admin/*)."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.core.dependencies import require_role
from app.models.admin import (
    AdminRoleUpdate,
    AdminSettingsUpdate,
    AdminStatusUpdate,
    AdminUserUpdate,
)
from app.services.admin_service import admin_service

router = APIRouter(prefix="/admin", tags=["admin"])


def _handle_db_error(exc: Exception) -> None:
    if isinstance(exc, RuntimeError):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable",
        )
    raise exc


@router.get("/dashboard", summary="Admin overview dashboard")
async def admin_dashboard(
    current_user: dict = Depends(require_role(["admin"])),
) -> dict:
    try:
        return admin_service.get_dashboard()
    except RuntimeError as exc:
        _handle_db_error(exc)


@router.get("/users", summary="List and filter users")
async def admin_list_users(
    search: Optional[str] = Query(default=None, max_length=100),
    role: Optional[str] = Query(default=None, pattern="^(admin|analyst|user)$"),
    is_active: Optional[bool] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    current_user: dict = Depends(require_role(["admin"])),
) -> dict:
    try:
        return admin_service.list_users(
            search=search,
            role=role,
            is_active=is_active,
            page=page,
            page_size=page_size,
        )
    except RuntimeError as exc:
        _handle_db_error(exc)


@router.get("/users/{user_id}", summary="Get user details (no password hash)")
async def admin_get_user(
    user_id: str,
    current_user: dict = Depends(require_role(["admin"])),
) -> dict:
    try:
        user = admin_service.get_user(user_id)
    except RuntimeError as exc:
        _handle_db_error(exc)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return user


@router.patch("/users/{user_id}", summary="Update basic user fields")
async def admin_update_user(
    user_id: str,
    payload: AdminUserUpdate,
    current_user: dict = Depends(require_role(["admin"])),
) -> dict:
    try:
        return admin_service.update_user(
            actor=current_user,
            user_id=user_id,
            updates=payload.model_dump(exclude_none=True),
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except RuntimeError as exc:
        _handle_db_error(exc)


@router.patch("/users/{user_id}/role", summary="Change a user's role safely")
async def admin_update_user_role(
    user_id: str,
    payload: AdminRoleUpdate,
    current_user: dict = Depends(require_role(["admin"])),
) -> dict:
    try:
        return admin_service.update_role(
            actor=current_user,
            user_id=user_id,
            new_role=payload.role,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except RuntimeError as exc:
        _handle_db_error(exc)


@router.patch("/users/{user_id}/status", summary="Activate or deactivate a user account")
async def admin_update_user_status(
    user_id: str,
    payload: AdminStatusUpdate,
    current_user: dict = Depends(require_role(["admin"])),
) -> dict:
    try:
        return admin_service.update_status(
            actor=current_user,
            user_id=user_id,
            is_active=payload.is_active,
            reason=payload.reason,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except RuntimeError as exc:
        _handle_db_error(exc)


@router.get("/statistics", summary="Aggregate platform statistics")
async def admin_statistics(
    current_user: dict = Depends(require_role(["admin"])),
) -> dict:
    try:
        return admin_service.get_statistics()
    except RuntimeError as exc:
        _handle_db_error(exc)


@router.get("/system-health", summary="System health and integration status")
async def admin_system_health(
    current_user: dict = Depends(require_role(["admin"])),
) -> dict:
    return admin_service.get_system_health()


@router.get("/audit-logs", summary="View administrative audit logs")
async def admin_audit_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    current_user: dict = Depends(require_role(["admin"])),
) -> dict:
    try:
        return admin_service.get_audit_logs(page=page, page_size=page_size)
    except RuntimeError as exc:
        _handle_db_error(exc)


@router.get("/settings", summary="Get platform settings")
async def admin_get_settings(
    current_user: dict = Depends(require_role(["admin"])),
) -> dict:
    try:
        return admin_service.get_settings()
    except RuntimeError as exc:
        _handle_db_error(exc)


@router.patch("/settings", summary="Update platform settings")
async def admin_update_settings(
    payload: AdminSettingsUpdate,
    current_user: dict = Depends(require_role(["admin"])),
) -> dict:
    try:
        return admin_service.update_settings(
            actor=current_user,
            updates=payload.model_dump(exclude_none=True),
        )
    except RuntimeError as exc:
        _handle_db_error(exc)
