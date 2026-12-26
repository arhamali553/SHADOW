"""Data models for assessment targets, assessments, and findings.

Fields follow the SHADOW security assessment lifecycle:
- Targets: registered endpoints authorized for assessment
- Assessments: lifecycle records (pending, running, completed, failed, cancelled)
- Findings: structured security findings with severity and remediation
"""

from datetime import datetime
from enum import Enum
from pydantic import BaseModel, Field, HttpUrl, field_validator


class AssessmentStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# Target models
# ---------------------------------------------------------------------------

class TargetBase(BaseModel):
    host: str = Field(..., min_length=1, max_length=253)
    port: int = Field(default=443, ge=1, le=65535)
    protocol: str = Field(default="https", min_length=1, max_length=10)
    description: str = Field(default="", max_length=500)

    @field_validator("host")
    @classmethod
    def _validate_host(cls, v: str) -> str:
        v = v.strip().lower()
        if not v:
            raise ValueError("host must not be empty")
        return v

    @field_validator("protocol")
    @classmethod
    def _validate_protocol(cls, v: str) -> str:
        v = v.strip().lower()
        if v not in ("http", "https"):
            raise ValueError("protocol must be 'http' or 'https'")
        return v


class TargetCreate(TargetBase):
    """Payload for registering a new assessment target."""


class TargetResponse(TargetBase):
    """API response model for a registered target."""

    id: str
    owner_id: str
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------------------
# Assessment models
# ---------------------------------------------------------------------------

class AssessmentBase(BaseModel):
    target_id: str = Field(..., min_length=1)


class AssessmentCreate(AssessmentBase):
    """Payload for creating a new assessment."""


class AssessmentResponse(AssessmentBase):
    """API response model for an assessment record."""

    id: str
    owner_id: str
    status: AssessmentStatus
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error_message: str | None = None
    findings_count: int = 0


# ---------------------------------------------------------------------------
# Finding models
# ---------------------------------------------------------------------------

class FindingBase(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    description: str = Field(..., min_length=1)
    severity: Severity
    evidence: str = Field(..., min_length=1)
    remediation: str = Field(..., min_length=1)

    @field_validator("severity")
    @classmethod
    def _validate_severity(cls, v: Severity) -> Severity:
        return v


class FindingCreate(FindingBase):
    """Payload for creating a new finding (internal use)."""


class FindingResponse(FindingBase):
    """API response model for a finding."""

    id: str
    assessment_id: str
    timestamp: datetime
