"""Notification Center API routes (user-scoped + admin announcement)."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.core.dependencies import require_role
from app.models.notification import (
    AdminAnnouncementRequest,
    NotificationPreferencesUpdate,
)
from app.services.notification_service import notification_service

router = APIRouter(tags=["notifications"])


@router.get("/notifications", summary="List current user's notifications")
async def list_notifications(
    is_read: Optional[bool] = Query(default=None),
    category: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    try:
        return notification_service.list_for_user(
            user_id=current_user["id"],
            is_read=is_read,
            category=category,
            page=page,
            page_size=page_size,
        )
    except RuntimeError:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database unavailable")


@router.get("/notifications/unread-count", summary="Get unread notification count")
async def get_unread_count(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    try:
        return notification_service.unread_count(current_user["id"])
    except RuntimeError:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database unavailable")


@router.get("/notifications/preferences", summary="Get notification preferences")
async def get_notification_preferences(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    try:
        return notification_service.get_preferences(current_user["id"])
    except RuntimeError:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database unavailable")


@router.patch("/notifications/preferences", summary="Update notification preferences")
async def update_notification_preferences(
    payload: NotificationPreferencesUpdate,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    try:
        return notification_service.update_preferences(
            current_user["id"], payload.model_dump(exclude_none=True)
        )
    except RuntimeError:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database unavailable")


@router.patch("/notifications/read-all", summary="Mark all notifications as read")
async def mark_all_notifications_read(
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    try:
        return notification_service.mark_all_read(current_user["id"])
    except RuntimeError:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database unavailable")


@router.patch("/notifications/{notification_id}/read", summary="Mark one notification as read")
async def mark_notification_read(
    notification_id: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> dict:
    try:
        updated = notification_service.mark_read(notification_id, current_user["id"])
    except RuntimeError:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database unavailable")
    if not updated:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")
    return updated


@router.delete("/notifications/{notification_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete notification")
async def delete_notification(
    notification_id: str,
    current_user: dict = Depends(require_role(["admin", "analyst", "user"])),
) -> None:
    try:
        deleted = notification_service.delete(notification_id, current_user["id"])
    except RuntimeError:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database unavailable")
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")


@router.post("/admin/notifications/announce", summary="Broadcast platform announcement (admin only)")
async def admin_announce(
    payload: AdminAnnouncementRequest,
    current_user: dict = Depends(require_role(["admin"])),
) -> dict:
    try:
        return notification_service.announce(
            title=payload.title,
            message=payload.message,
            priority=payload.priority,
            action_url=payload.action_url,
        )
    except RuntimeError:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database unavailable")
