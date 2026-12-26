"""Data models for reporting and analytics.

Models cover:
- Report generation requests and metadata
- Report formats (PDF, HTML, CSV, JSON)
- Report statuses (pending, generating, completed, failed)
- Analytics summary data
- Severity distribution, trend data, comparison data
- Remediation progress tracking
"""

from datetime import datetime, timedelta
from enum import Enum
from pydantic import BaseModel, Field, field_validator


class ReportFormat(str, Enum):
    PDF = "pdf"
    HTML = "html"
    CSV = "csv"
    JSON = "json"


class ReportStatus(str, Enum):
    PENDING = "pending"
    GENERATING = "generating"
    COMPLETED = "completed"
    FAILED = "failed"


class ReportType(str, Enum):
    VULNERABILITY = "vulnerability"
    ASSESSMENT = "assessment"
    COMPREHENSIVE = "comprehensive"
    EXECUTIVE = "executive"


# ---------------------------------------------------------------------------
# Report models
# ---------------------------------------------------------------------------

class ReportBase(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    report_type: ReportType = ReportType.COMPREHENSIVE
    report_format: ReportFormat = ReportFormat.PDF
    target: str | None = Field(default=None, max_length=253)
    description: str = Field(default="", max_length=500)


class ReportCreate(ReportBase):
    """Payload for creating a new report."""


class ReportResponse(ReportBase):
    """API response model for a report."""

    id: str
    owner_id: str
    status: ReportStatus
    file_path: str | None = None
    file_size: int | None = None
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None = None
    error_message: str | None = None
    vulnerability_count: int = 0
    findings_by_severity: dict[str, int] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Analytics models
# ---------------------------------------------------------------------------

class SeverityDistribution(BaseModel):
    """Severity distribution data for charts."""

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    total: int = 0


class TrendDataPoint(BaseModel):
    """Single data point for trend analysis."""

    date: str
    count: int
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class TrendAnalysis(BaseModel):
    """Historical trend analysis for assessments."""

    period: str  # "daily", "weekly", "monthly"
    data_points: list[TrendDataPoint] = Field(default_factory=list)
    total_assessments: int = 0
    total_vulnerabilities: int = 0


class ComparisonData(BaseModel):
    """Comparison data for the same target across assessments."""

    target: str
    assessments: list[dict] = Field(default_factory=list)
    vulnerability_count_trend: list[int] = Field(default_factory=list)
    new_vulnerabilities: int = 0
    resolved_vulnerabilities: int = 0
    recurring_vulnerabilities: int = 0


class RemediationProgress(BaseModel):
    """Remediation progress tracking."""

    total_vulnerabilities: int = 0
    resolved: int = 0
    in_progress: int = 0
    open: int = 0
    false_positive: int = 0
    completion_percentage: float = 0.0


class AnalyticsSummary(BaseModel):
    """Complete analytics summary."""

    total_vulnerabilities: int = 0
    total_assessments: int = 0
    severity_distribution: SeverityDistribution = Field(default_factory=SeverityDistribution)
    trend_analysis: TrendAnalysis = Field(default_factory=TrendAnalysis)
    remediation_progress: RemediationProgress = Field(default_factory=RemediationProgress)
    top_targets: list[dict] = Field(default_factory=list)
    recent_activity: list[dict] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Report generation request models
# ---------------------------------------------------------------------------

class ReportGenerationRequest(BaseModel):
    """Payload for generating a report."""

    title: str = Field(..., min_length=1, max_length=200)
    report_type: ReportType = ReportType.COMPREHENSIVE
    report_format: ReportFormat = ReportFormat.PDF
    target: str | None = Field(default=None, max_length=253)
    include_evidence: bool = True
    include_remediation: bool = True
    date_range_days: int | None = Field(default=30, ge=1, le=365)

    @field_validator("title")
    @classmethod
    def _validate_title(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("title must not be empty")
        return v
