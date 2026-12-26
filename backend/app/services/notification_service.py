"""Notification service with ownership checks and safe internal action URLs."""

from datetime import datetime, timezone
from typing import Any, Optional

from app.crud import notification as notif_crud


def sanitize_action_url(url: Optional[str]) -> Optional[str]:
    """Allow only relative internal application paths."""
    if not url:
        return None
    text = str(url).strip()
    if text.startswith("/") and not text.startswith("//") and "://" not in text:
        return text[:200]
    return "/dashboard"


class NotificationService:
    def notify_user(
        self,
        user_id: str,
        title: str,
        message: str,
        category: str = "System",
        priority: str = "normal",
        related_resource_id: Optional[str] = None,
        action_url: Optional[str] = None,
    ) -> dict[str, Any]:
        return notif_crud.create_notification({
            "user_id": user_id,
            "title": title,
            "message": message,
            "category": category,
            "priority": priority,
            "is_read": False,
            "created_at": datetime.now(timezone.utc),
            "read_at": None,
            "related_resource_id": related_resource_id,
            "action_url": sanitize_action_url(action_url),
        })

    def list_for_user(
        self,
        user_id: str,
        is_read: Optional[bool] = None,
        category: Optional[str] = None,
        page: int = 1,
        page_size: int = 25,
    ) -> dict[str, Any]:
        skip = max(0, (page - 1) * page_size)
        items, total = notif_crud.list_notifications(
            user_id=user_id,
            is_read=is_read,
            category=category,
            skip=skip,
            limit=page_size,
        )
        return {"items": items, "total": total, "page": page, "page_size": page_size}

    def unread_count(self, user_id: str) -> dict[str, int]:
        return {"unread_count": notif_crud.count_unread(user_id)}

    def mark_read(self, notification_id: str, user_id: str) -> Optional[dict[str, Any]]:
        return notif_crud.mark_read(notification_id, user_id)

    def mark_all_read(self, user_id: str) -> dict[str, int]:
        return {"updated": notif_crud.mark_all_read(user_id)}

    def delete(self, notification_id: str, user_id: str) -> bool:
        return notif_crud.delete_notification(notification_id, user_id)

    def get_preferences(self, user_id: str) -> dict[str, bool]:
        return notif_crud.get_preferences(user_id)

    def update_preferences(self, user_id: str, updates: dict[str, Any]) -> dict[str, bool]:
        return notif_crud.update_preferences(user_id, updates)

    def announce(
        self,
        title: str,
        message: str,
        priority: str = "normal",
        action_url: Optional[str] = "/dashboard",
    ) -> dict[str, int]:
        safe_url = sanitize_action_url(action_url)
        user_ids = notif_crud.list_active_user_ids()
        created = 0
        for uid in user_ids:
            self.notify_user(
                user_id=uid,
                title=title,
                message=message,
                category="Administration",
                priority=priority,
                action_url=safe_url,
            )
            created += 1
        return {"recipients": created}


notification_service = NotificationService()
