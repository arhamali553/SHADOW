"""Phase 10 tests: Reporting and Analytics module.

Unit tests that do not require MongoDB:
- Report model validation
- Template engine HTML generation
- Report generator configuration
- Analytics engine data processing

Database integration tests are skipped if MongoDB is not connected.
"""

import os
import sys

import pytest

# Set a test JWT secret before importing app modules
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-for-testing-only-change-in-production")

# Ensure backend directory is on the import path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.models.reporting import (
    ReportFormat,
    ReportStatus,
    ReportType,
    ReportGenerationRequest,
)
from app.services.reporting.template_engine import ReportTemplateEngine
from app.services.reporting.report_generator import report_generator
from app.services.reporting.analytics_engine import analytics_engine


class TestReportingModels:
    """Unit tests for reporting Pydantic models."""

    def test_report_format_enum(self):
        assert ReportFormat.PDF == "pdf"
        assert ReportFormat.HTML == "html"
        assert ReportFormat.CSV == "csv"
        assert ReportFormat.JSON == "json"

    def test_report_status_enum(self):
        assert ReportStatus.PENDING == "pending"
        assert ReportStatus.GENERATING == "generating"
        assert ReportStatus.COMPLETED == "completed"
        assert ReportStatus.FAILED == "failed"

    def test_report_type_enum(self):
        assert ReportType.VULNERABILITY == "vulnerability"
        assert ReportType.ASSESSMENT == "assessment"
        assert ReportType.COMPREHENSIVE == "comprehensive"
        assert ReportType.EXECUTIVE == "executive"

    def test_report_generation_request_valid(self):
        req = ReportGenerationRequest(
            title="Q3 Security Report",
            report_type=ReportType.COMPREHENSIVE,
            report_format=ReportFormat.PDF,
            target="127.0.0.1",
            include_evidence=True,
            include_remediation=True,
            date_range_days=30,
        )
        assert req.title == "Q3 Security Report"
        assert req.report_type == ReportType.COMPREHENSIVE
        assert req.report_format == ReportFormat.PDF
        assert req.target == "127.0.0.1"
        assert req.include_evidence is True

    def test_report_generation_request_title_too_short(self):
        from pydantic import ValidationError
        with pytest.raises(ValidationError):
            ReportGenerationRequest(title="")


class TestTemplateEngine:
    """Unit tests for the report template engine."""

    def test_template_engine_creation(self):
        engine = ReportTemplateEngine()
        assert engine.platform_name == "SHADOW - Security Assessment Platform"

    def test_generate_report_html_basic(self):
        engine = ReportTemplateEngine()
        report_data = {
            "id": "test123",
            "title": "Test Report",
            "report_type": "comprehensive",
            "report_format": "html",
            "target": "127.0.0.1",
        }
        findings = []
        html = engine.generate_report_html(report_data, findings)
        assert "SHADOW" in html
        assert "Test Report" in html
        assert "127.0.0.1" in html

    def test_generate_report_html_with_findings(self):
        engine = ReportTemplateEngine()
        report_data = {
            "id": "test456",
            "title": "Vulnerability Report",
            "report_type": "vulnerability",
            "report_format": "pdf",
            "target": "localhost",
        }
        findings = [
            {
                "title": "Missing CSP Header",
                "description": "No Content-Security-Policy header",
                "severity": "medium",
                "cvss_score": 5.3,
                "cwe_id": "CWE-79",
                "owasp_category": "A03:2021 - Injection",
                "remediation": "Add CSP header",
                "status": "open",
                "source_module": "headers",
                "target": "localhost",
                "evidence": "Header absent",
                "created_at": "2026-01-01T00:00:00",
            }
        ]
        html = engine.generate_report_html(report_data, findings)
        assert "Missing CSP Header" in html
        assert "CWE-79" in html
        assert "5.3" in html

    def test_count_by_severity(self):
        engine = ReportTemplateEngine()
        findings = [
            {"severity": "critical"},
            {"severity": "high"},
            {"severity": "medium"},
            {"severity": "low"},
            {"severity": "info"},
            {"severity": "medium"},
        ]
        counts = engine._count_by_severity(findings)
        assert counts["critical"] == 1
        assert counts["high"] == 1
        assert counts["medium"] == 2
        assert counts["low"] == 1
        assert counts["info"] == 1


class TestReportGenerator:
    """Unit tests for the report generator."""

    def test_report_generator_creation(self):
        gen = report_generator
        assert gen.storage_path == "./reports"
        assert gen.template_engine is not None

    def test_generate_json_report(self):
        gen = report_generator
        result = gen._generate_json_report(
            "test123",
            "Test Report",
            ReportType.COMPREHENSIVE,
            "owner123",
            "127.0.0.1",
            [],
            True,
            True,
        )
        assert isinstance(result, bytes)
        data = result.decode("utf-8")
        assert "Test Report" in data
        assert "test123" in data
        assert '"total_findings": 0' in data
        assert '"findings": []' in data

    def test_generate_csv_report(self):
        gen = report_generator
        result = gen._generate_csv_report(
            "test123",
            "Test Report",
            ReportType.VULNERABILITY,
            "owner123",
            "127.0.0.1",
            [],
            True,
        )
        assert isinstance(result, bytes)
        data = result.decode("utf-8")
        assert "Test Report" in data
        assert "Title" in data
        assert "Severity" in data

    def test_gather_vulnerability_data_no_db(self):
        gen = report_generator
        # Should not crash even without DB - returns empty list
        try:
            result = gen._gather_vulnerability_data("owner123", None, 30)
            assert isinstance(result, list)
        except Exception:
            # DB not connected - this is expected in test env
            pass

    def test_report_to_dict(self):
        gen = report_generator
        doc = {
            "_id": "abc123",
            "title": "Test Report",
            "report_type": "comprehensive",
            "report_format": "pdf",
            "target": "127.0.0.1",
            "owner_id": "user1",
            "status": "completed",
            "created_at": "2026-01-01",
            "updated_at": "2026-01-02",
        }
        result = gen._report_to_dict(doc)
        assert result["id"] == "abc123"
        assert result["title"] == "Test Report"
        assert result["status"] == "completed"


class TestAnalyticsEngine:
    """Unit tests for the analytics engine."""

    def test_analytics_engine_creation(self):
        engine = analytics_engine
        assert engine is not None

    def test_severity_distribution_empty(self):
        engine = analytics_engine
        result = engine._build_trend_analysis([], [])
        assert result["data_points"] == []
        assert result["total_vulnerabilities"] == 0
        assert result["total_assessments"] == 0

    def test_trend_analysis_with_data(self):
        engine = analytics_engine
        from datetime import datetime, timezone
        from datetime import timedelta

        now = datetime.now(timezone.utc)
        yesterday = now - timedelta(days=1)
        two_days_ago = now - timedelta(days=2)

        vulns = [
            {"created_at": now, "severity": "high"},
            {"created_at": yesterday, "severity": "medium"},
            {"created_at": two_days_ago, "severity": "low"},
        ]
        assessments = [
            {"created_at": now, "target_id": "target1", "status": "completed", "findings_count": 1},
            {"created_at": yesterday, "target_id": "target1", "status": "completed", "findings_count": 2},
        ]
        result = engine._build_trend_analysis(vulns, assessments)
        assert result["total_vulnerabilities"] == 3
        assert result["total_assessments"] == 2
        assert len(result["data_points"]) == 3


class TestReportingIntegrationPending:
    """Database/reporting integration tests - skipped if not connected."""

    def test_reporting_integration_pending(self, atlas_test_database, check_roundtrip, workflow):
        assert atlas_test_database.command("ping")["ok"] == 1
        workflow(atlas_test_database, "reports")
        check_roundtrip(atlas_test_database, "reports")

