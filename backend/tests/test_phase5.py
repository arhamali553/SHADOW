"""Phase 5 tests: assessment engine, passive analyzer, models.

Unit tests that do not require MongoDB:
- PassiveAnalyzer header checks
- Assessment model validation
- Target authorization logic

Database integration tests are skipped if MongoDB is not connected.
"""

import os
import sys
from datetime import timedelta

import pytest

# Set a test JWT secret before importing app modules
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-for-testing-only-change-in-production")

# Ensure backend directory is on the import path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.services.passive_analyzer import PassiveAnalyzer
from app.models.assessment import (
    TargetCreate,
    AssessmentCreate,
    FindingCreate,
    Severity,
    AssessmentStatus,
)
from app.core.config import settings


class TestPassiveAnalyzer:
    """Unit tests for the passive security header analyzer."""

    def test_missing_all_headers(self):
        analyzer = PassiveAnalyzer()
        analyzer.set_response("http://127.0.0.1:8000/", {})
        findings = analyzer.analyze()
        titles = [f["title"] for f in findings]
        assert "Missing Content-Security-Policy header" in titles
        assert "Missing Strict-Transport-Security header" in titles
        assert "Missing X-Frame-Options header" in titles
        assert "Missing X-Content-Type-Options header" in titles
        assert "Missing Referrer-Policy header" in titles

    def test_all_headers_present(self):
        analyzer = PassiveAnalyzer()
        analyzer.set_response("https://127.0.0.1:8000/", {
            "content-security-policy": "default-src 'self'",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "set-cookie": "session=abc123; HttpOnly; Secure; SameSite=Lax",
        })
        findings = analyzer.analyze()
        assert len(findings) == 0, f"Expected no findings, got: {[f['title'] for f in findings]}"

    def test_cookie_security_issues(self):
        analyzer = PassiveAnalyzer()
        analyzer.set_response("http://127.0.0.1:8000/", {
            "set-cookie": "session=abc123",
        })
        findings = analyzer.analyze()
        titles = [f["title"] for f in findings]
        assert any("HttpOnly" in t for t in titles)
        assert any("Secure" in t for t in titles)
        assert any("SameSite" in t for t in titles)

    def test_finding_structure(self):
        analyzer = PassiveAnalyzer()
        analyzer.set_response("http://127.0.0.1:8000/", {})
        findings = analyzer.analyze()
        for f in findings:
            assert "title" in f
            assert "description" in f
            assert "severity" in f
            assert "evidence" in f
            assert "remediation" in f
            assert f["severity"] in ("info", "low", "medium", "high", "critical")

    def test_severity_levels(self):
        analyzer = PassiveAnalyzer()
        analyzer.set_response("http://127.0.0.1:8000/", {})
        findings = analyzer.analyze()
        severities = {f["severity"] for f in findings}
        assert "medium" in severities  # CSP, HSTS
        assert "low" in severities     # XFO, XCTO
        assert "info" in severities    # Referrer-Policy


class TestAssessmentModels:
    """Unit tests for assessment Pydantic models."""

    def test_target_create_valid(self):
        target = TargetCreate(
            host="127.0.0.1",
            port=443,
            protocol="https",
            description="Local dev server",
        )
        assert target.host == "127.0.0.1"
        assert target.port == 443
        assert target.protocol == "https"

    def test_target_create_invalid_protocol(self):
        from pydantic import ValidationError
        with pytest.raises(ValidationError):
            TargetCreate(host="127.0.0.1", port=443, protocol="ftp")

    def test_target_create_invalid_port(self):
        from pydantic import ValidationError
        with pytest.raises(ValidationError):
            TargetCreate(host="127.0.0.1", port=99999, protocol="https")

    def test_target_create_empty_host(self):
        from pydantic import ValidationError
        with pytest.raises(ValidationError):
            TargetCreate(host="", port=443, protocol="https")

    def test_assessment_create_valid(self):
        assessment = AssessmentCreate(target_id="abc123")
        assert assessment.target_id == "abc123"

    def test_finding_create_valid(self):
        finding = FindingCreate(
            title="Missing CSP",
            description="No Content-Security-Policy header",
            severity=Severity.MEDIUM,
            evidence="Header absent",
            remediation="Add CSP header",
        )
        assert finding.severity == Severity.MEDIUM

    def test_finding_create_invalid_severity(self):
        from pydantic import ValidationError
        with pytest.raises(ValidationError):
            FindingCreate(
                title="Test",
                description="Test",
                severity="invalid",
                evidence="Test",
                remediation="Test",
            )


class TestTargetAuthorization:
    """Unit tests for target authorization logic."""

    def test_is_host_authorized_localhost(self):
        assert engine_is_host_authorized("localhost") is True

    def test_is_host_authorized_127(self):
        assert engine_is_host_authorized("127.0.0.1") is True

    def test_is_host_authorized_external(self):
        assert engine_is_host_authorized("evil.com") is False

    def test_is_host_authorized_case_insensitive(self):
        assert engine_is_host_authorized("LOCALHOST") is True
        assert engine_is_host_authorized("127.0.0.1") is True


def engine_is_host_authorized(host: str) -> bool:
    """Replicate engine authorization check for unit testing."""
    host = host.strip().lower()
    allowed = [h.strip().lower() for h in settings.assessment_allowed_hosts if h.strip()]
    return host in allowed


class TestDatabaseIntegrationPending:
    """Database integration tests - skipped if MongoDB not connected."""

    def test_database_integration_pending(self, atlas_test_database, check_roundtrip, workflow):
        assert atlas_test_database.command("ping")["ok"] == 1
        workflow(atlas_test_database, "login")
        check_roundtrip(atlas_test_database, "assessments")

