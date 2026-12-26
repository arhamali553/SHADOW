"""Pydantic models for SHADOW Notification Center."""

from typing import Literal, Optional
from pydantic import BaseModel, Field

NotificationCategory = Literal[
    "Account",
    "Security",
    "Assessment",
    "Report",
    "Remediation",
    "Administration",
    "System",
]

NotificationPriority = Literal["low", "normal", "high", "urgent"]


class NotificationPreferencesUpdate(BaseModel):
    account_alerts: Optional[bool] = None
    security_alerts: Optional[bool] = None
    assessment_alerts: Optional[bool] = None
    report_alerts: Optional[bool] = None
    remediation_alerts: Optional[bool] = None
    system_announcements: Optional[bool] = None


class AdminAnnouncementRequest(BaseModel):
    title: str = Field(min_length=3, max_length=120)
    message: str = Field(min_length=5, max_length=1000)
    priority: NotificationPriority = "normal"
    action_url: Optional[str] = Field(default="/dashboard", max_length=200)
