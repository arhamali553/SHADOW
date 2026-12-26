"""Pydantic models for SHADOW administration endpoints."""

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field

AdminRole = Literal["admin", "analyst", "user"]


class AdminUserUpdate(BaseModel):
    username: Optional[str] = Field(default=None, min_length=3, max_length=50)
    display_name: Optional[str] = Field(default=None, max_length=80)


class AdminRoleUpdate(BaseModel):
    role: AdminRole


class AdminStatusUpdate(BaseModel):
    is_active: bool
    reason: Optional[str] = Field(default=None, max_length=250)


class AdminSettingsUpdate(BaseModel):
    allow_public_registration: Optional[bool] = None
    guest_mode_enabled: Optional[bool] = None
    max_upload_size_mb: Optional[int] = Field(default=None, ge=1, le=20)
    ai_enabled: Optional[bool] = None
    maintenance_banner: Optional[str] = Field(default=None, max_length=300)


class AdminAuditEntry(BaseModel):
    id: str
    actor_id: str
    actor_email: Optional[str] = None
    action: str
    target_user_id: Optional[str] = None
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: str
