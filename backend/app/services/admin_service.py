"""Business logic for SHADOW administration operations."""

from typing import Any, Optional

from app.core.config import settings
from app.core.database import is_connected
from app.crud import admin as admin_crud


class AdminService:
    """Enforces safety invariants (no last-admin lockout, audit logging)."""

    def get_dashboard(self) -> dict[str, Any]:
        counts = admin_crud.get_aggregate_counts()
        recent_users, _ = admin_crud.list_users(skip=0, limit=5)
        return {
            "counts": counts,
            "recent_registrations": recent_users,
            "system_health": self.get_system_health(),
        }

    def list_users(
        self,
        search: Optional[str] = None,
        role: Optional[str] = None,
        is_active: Optional[bool] = None,
        page: int = 1,
        page_size: int = 25,
    ) -> dict[str, Any]:
        skip = max(0, (page - 1) * page_size)
        items, total = admin_crud.list_users(
            search=search,
            role=role,
            is_active=is_active,
            skip=skip,
            limit=page_size,
        )
        return {
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
        }

    def get_user(self, user_id: str) -> Optional[dict[str, Any]]:
        return admin_crud.get_user_by_id(user_id)

    def update_user(
        self,
        actor: dict[str, Any],
        user_id: str,
        updates: dict[str, Any],
    ) -> dict[str, Any]:
        existing = admin_crud.get_user_by_id(user_id)
        if not existing:
            raise LookupError("User not found")
        clean = {k: v for k, v in updates.items() if v is not None}
        if not clean:
            return existing
        updated = admin_crud.update_user_fields(user_id, clean)
        admin_crud.write_audit_log(
            actor_id=actor["id"],
            actor_email=actor.get("email"),
            action="user.updated",
            target_user_id=user_id,
            details={"fields": sorted(clean.keys())},
        )
        return updated or existing

    def update_role(
        self,
        actor: dict[str, Any],
        user_id: str,
        new_role: str,
    ) -> dict[str, Any]:
        existing = admin_crud.get_user_by_id(user_id)
        if not existing:
            raise LookupError("User not found")
        if actor["id"] == user_id and new_role != "admin":
            raise ValueError("Administrators cannot remove their own admin role.")
        if existing["role"] == "admin" and new_role != "admin":
            if admin_crud.count_active_admins() <= 1:
                raise ValueError("Cannot demote the last active administrator.")
        updated = admin_crud.update_user_fields(user_id, {"role": new_role})
        admin_crud.write_audit_log(
            actor_id=actor["id"],
            actor_email=actor.get("email"),
            action="user.role_changed",
            target_user_id=user_id,
            details={"from": existing["role"], "to": new_role},
        )
        return updated or existing

    def update_status(
        self,
        actor: dict[str, Any],
        user_id: str,
        is_active: bool,
        reason: Optional[str] = None,
    ) -> dict[str, Any]:
        existing = admin_crud.get_user_by_id(user_id)
        if not existing:
            raise LookupError("User not found")
        if actor["id"] == user_id and not is_active:
            raise ValueError("Administrators cannot deactivate their own account.")
        if existing["role"] == "admin" and not is_active:
            if admin_crud.count_active_admins() <= 1:
                raise ValueError("Cannot deactivate the last active administrator.")
        updated = admin_crud.update_user_fields(user_id, {"is_active": is_active})
        admin_crud.write_audit_log(
            actor_id=actor["id"],
            actor_email=actor.get("email"),
            action="user.status_changed",
            target_user_id=user_id,
            details={"is_active": is_active, "reason": reason or ""},
        )
        return updated or existing

    def get_statistics(self) -> dict[str, Any]:
        return admin_crud.get_aggregate_counts()

    def get_system_health(self) -> dict[str, Any]:
        return {
            "backend": "healthy",
            "mongodb_connected": is_connected(),
            "native_engine": "ready",
            "external_scanner_required": False,
            "java_required": False,
            "ai_configured": bool(settings.ai_api_key),
        }

    def get_audit_logs(self, page: int = 1, page_size: int = 50) -> dict[str, Any]:
        skip = max(0, (page - 1) * page_size)
        items = admin_crud.list_audit_logs(skip=skip, limit=page_size)
        return {"items": items, "page": page, "page_size": page_size}

    def get_settings(self) -> dict[str, Any]:
        return admin_crud.get_platform_settings()

    def update_settings(
        self,
        actor: dict[str, Any],
        updates: dict[str, Any],
    ) -> dict[str, Any]:
        saved = admin_crud.update_platform_settings(updates)
        admin_crud.write_audit_log(
            actor_id=actor["id"],
            actor_email=actor.get("email"),
            action="settings.updated",
            details={"fields": sorted(k for k, v in updates.items() if v is not None)},
        )
        return saved


admin_service = AdminService()
