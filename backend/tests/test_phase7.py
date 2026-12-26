"""Phase 7 tests: vulnerability assessment module.

Unit tests that do not require MongoDB:
- SQL injection analyzer
- XSS analyzer
- Misconfiguration analyzer
- Authentication analyzer
- Info exposure analyzer
- Cookie analyzer
- Missing headers analyzer
- CVSS scorer
- Deduplicator
- Vulnerability model validation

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

from app.services.vulnerability.sqli_analyzer import SQLiAnalyzer
from app.services.vulnerability.xss_analyzer import XSSAnalyzer
from app.services.vulnerability.misconfig_analyzer import MisconfigurationAnalyzer
from app.services.vulnerability.auth_analyzer import AuthAnalyzer
from app.services.vulnerability.info_exposure_analyzer import InfoExposureAnalyzer
from app.services.vulnerability.cookie_analyzer import CookieAnalyzer
from app.services.vulnerability.header_analyzer import MissingHeadersAnalyzer
from app.services.vulnerability.cvss_scorer import CVSSScorer
from app.services.vulnerability.deduplicator import VulnerabilityDeduplicator
from app.models.vulnerability import (
    VulnerabilityStatus,
    Severity,
    ConfidenceLevel,
    OWASPCategory,
)


class TestSQLiAnalyzer:
    """Unit tests for SQL injection analyzer."""

    def test_mysql_error_detected(self):
        analyzer = SQLiAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_body="You have an error in your SQL syntax near 'SELECT * FROM users'",
        )
        assert len(findings) > 0
        assert any("Database Error" in f["title"] for f in findings)

    def test_union_injection_fingerprint(self):
        analyzer = SQLiAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_body="UNION SELECT 1,2,3 FROM users--",
        )
        assert len(findings) > 0
        assert any("SQL Injection Fingerprint" in f["title"] for f in findings)

    def test_no_findings(self):
        analyzer = SQLiAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_body="<html><body>Hello World</body></html>",
        )
        assert len(findings) == 0

    def test_finding_structure(self):
        analyzer = SQLiAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_body="ORA-00942: table or view does not exist",
        )
        for f in findings:
            assert "title" in f
            assert "description" in f
            assert "severity" in f
            assert "evidence" in f
            assert "remediation" in f
            assert "owasp_category" in f
            assert "cwe_id" in f
            assert f["cwe_id"] == "CWE-89"


class TestXSSAnalyzer:
    """Unit tests for XSS analyzer."""

    def test_script_tag_detected(self):
        analyzer = XSSAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_body="<script>alert('xss')</script>",
            response_headers={"content-type": "text/html"},
        )
        assert len(findings) > 0
        assert any("XSS Sink" in f["title"] for f in findings)

    def test_missing_csp(self):
        analyzer = XSSAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_body="<html><body>Hello</body></html>",
            response_headers={"content-type": "text/html"},
        )
        assert any("Content-Security-Policy" in f["title"] for f in findings)

    def test_no_findings(self):
        analyzer = XSSAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_body="<html><body>Hello</body></html>",
            response_headers={
                "content-type": "text/html",
                "content-security-policy": "default-src 'self'",
            },
        )
        assert len(findings) == 0

    def test_finding_structure(self):
        analyzer = XSSAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_body="<script>alert(1)</script>",
            response_headers={"content-type": "text/html"},
        )
        for f in findings:
            assert "cwe_id" in f
            assert f["cwe_id"] == "CWE-79"


class TestMisconfigurationAnalyzer:
    """Unit tests for misconfiguration analyzer."""

    def test_verbose_server_header(self):
        analyzer = MisconfigurationAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_headers={"server": "Apache/2.4.41 (Ubuntu)"},
        )
        assert any("Verbose Server Header" in f["title"] for f in findings)

    def test_missing_security_headers(self):
        analyzer = MisconfigurationAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_headers={"content-type": "text/html"},
        )
        assert any("Missing Security Headers" in f["title"] for f in findings)

    def test_directory_listing(self):
        analyzer = MisconfigurationAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_body="<html><body>Index of /</body></html>",
        )
        assert any("Directory Listing" in f["title"] for f in findings)

    def test_no_findings(self):
        analyzer = MisconfigurationAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_headers={
                "content-security-policy": "default-src 'self'",
                "strict-transport-security": "max-age=31536000",
                "x-frame-options": "DENY",
                "x-content-type-options": "nosniff",
                "referrer-policy": "no-referrer",
                "permissions-policy": "geolocation=()",
            },
            response_body="<html><body>Hello</body></html>",
        )
        assert len(findings) == 0


class TestAuthAnalyzer:
    """Unit tests for authentication analyzer."""

    def test_missing_hsts(self):
        analyzer = AuthAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_headers={},
        )
        assert any("Strict-Transport-Security" in f["title"] for f in findings)

    def test_insecure_cookie(self):
        analyzer = AuthAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_headers={"set-cookie": "session=abc123"},
        )
        assert any("Secure Attribute" in f["title"] for f in findings)
        assert any("HttpOnly Attribute" in f["title"] for f in findings)

    def test_secure_cookie_no_findings(self):
        analyzer = AuthAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_headers={
                "strict-transport-security": "max-age=31536000",
                "set-cookie": "session=abc123; Secure; HttpOnly; SameSite=Lax",
            },
        )
        # Should only have HSTS missing? No, HSTS is present
        cookie_findings = [f for f in findings if "Cookie" in f["title"]]
        assert len(cookie_findings) == 0


class TestInfoExposureAnalyzer:
    """Unit tests for info exposure analyzer."""

    def test_email_exposure(self):
        analyzer = InfoExposureAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_body="Contact admin@example.com for support",
        )
        assert any("Email" in f["title"] for f in findings)

    def test_api_key_exposure(self):
        analyzer = InfoExposureAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_body='api_key = "sk-1234567890abcdef"',
        )
        assert any("API key" in f["title"] for f in findings)

    def test_evidence_redacted(self):
        analyzer = InfoExposureAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_body="admin@example.com",
        )
        for f in findings:
            assert "redacted" in f["evidence"].lower() or "REDACTED" in f["evidence"]

    def test_stack_trace(self):
        analyzer = InfoExposureAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_body="Traceback (most recent call last):\n  File \"app.py\", line 42",
            response_headers={"content-type": "text/html"},
        )
        assert any("Stack Trace" in f["title"] for f in findings)


class TestCookieAnalyzer:
    """Unit tests for cookie analyzer."""

    def test_missing_secure(self):
        analyzer = CookieAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_headers={"set-cookie": "session=abc123; HttpOnly"},
        )
        assert any("Secure Attribute" in f["title"] for f in findings)

    def test_missing_httponly(self):
        analyzer = CookieAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_headers={"set-cookie": "session=abc123; Secure"},
        )
        assert any("HttpOnly Attribute" in f["title"] for f in findings)

    def test_missing_samesite(self):
        analyzer = CookieAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_headers={"set-cookie": "session=abc123; Secure; HttpOnly"},
        )
        assert any("SameSite Attribute" in f["title"] for f in findings)

    def test_secure_cookie_no_findings(self):
        analyzer = CookieAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_headers={"set-cookie": "session=abc123; Secure; HttpOnly; SameSite=Strict"},
        )
        cookie_findings = [f for f in findings if "Cookie" in f["title"]]
        assert len(cookie_findings) == 0

    def test_no_cookie_header(self):
        analyzer = CookieAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_headers={},
        )
        assert len(findings) == 0


class TestMissingHeadersAnalyzer:
    """Unit tests for missing headers analyzer."""

    def test_all_missing(self):
        analyzer = MissingHeadersAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_headers={},
        )
        assert len(findings) == 6  # All 6 required headers missing

    def test_all_present(self):
        analyzer = MissingHeadersAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_headers={
                "content-security-policy": "default-src 'self'",
                "strict-transport-security": "max-age=31536000",
                "x-frame-options": "DENY",
                "x-content-type-options": "nosniff",
                "referrer-policy": "no-referrer",
                "permissions-policy": "geolocation=()",
            },
        )
        assert len(findings) == 0

    def test_some_missing(self):
        analyzer = MissingHeadersAnalyzer()
        findings = analyzer.analyze(
            target="127.0.0.1",
            response_headers={
                "content-security-policy": "default-src 'self'",
            },
        )
        assert len(findings) == 5  # 5 headers still missing


class TestCVSSScorer:
    """Unit tests for CVSS scorer."""

    def test_critical_score(self):
        scorer = CVSSScorer()
        result = scorer.calculate(
            attack_vector="NETWORK",
            attack_complexity="LOW",
            privileges_required="NONE",
            user_interaction="NONE",
            scope="UNCHANGED",
            confidentiality="HIGH",
            integrity="HIGH",
            availability="HIGH",
        )
        assert result.base_score >= 9.0
        assert result.severity == "critical"

    def test_low_score(self):
        scorer = CVSSScorer()
        result = scorer.calculate(
            attack_vector="NETWORK",
            attack_complexity="HIGH",
            privileges_required="HIGH",
            user_interaction="REQUIRED",
            scope="UNCHANGED",
            confidentiality="LOW",
            integrity="NONE",
            availability="NONE",
        )
        assert result.base_score <= 3.9
        assert result.severity in ("low", "none")

    def test_vector_format(self):
        scorer = CVSSScorer()
        result = scorer.calculate()
        assert result.vector.startswith("CVSS:3.1/")

    def test_zero_score(self):
        scorer = CVSSScorer()
        result = scorer.calculate(
            confidentiality="NONE",
            integrity="NONE",
            availability="NONE",
        )
        assert result.base_score == 0.0


class TestDeduplicator:
    """Unit tests for vulnerability deduplicator."""

    def test_duplicate_detected(self):
        dedup = VulnerabilityDeduplicator()
        existing = [
            {
                "title": "Missing Content-Security-Policy header",
                "target": "127.0.0.1",
                "source_module": "headers",
            }
        ]
        new = {
            "title": "Missing Content-Security-Policy header",
            "target": "127.0.0.1",
            "source_module": "headers",
        }
        result = dedup.is_duplicate(new, existing)
        assert result is not None

    def test_not_duplicate_different_target(self):
        dedup = VulnerabilityDeduplicator()
        existing = [
            {
                "title": "Missing CSP header",
                "target": "127.0.0.1",
                "source_module": "headers",
            }
        ]
        new = {
            "title": "Missing CSP header",
            "target": "localhost",
            "source_module": "headers",
        }
        result = dedup.is_duplicate(new, existing)
        assert result is None

    def test_not_duplicate_different_module(self):
        dedup = VulnerabilityDeduplicator()
        existing = [
            {
                "title": "Missing CSP header",
                "target": "127.0.0.1",
                "source_module": "headers",
            }
        ]
        new = {
            "title": "Missing CSP header",
            "target": "127.0.0.1",
            "source_module": "misconfig",
        }
        result = dedup.is_duplicate(new, existing)
        assert result is None

    def test_merge_finding(self):
        dedup = VulnerabilityDeduplicator()
        existing = {
            "id": "abc123",
            "title": "Missing CSP header",
            "target": "127.0.0.1",
            "source_module": "headers",
            "severity": "low",
            "evidence": [],
            "description": "Short desc",
        }
        new = {
            "title": "Missing Content-Security-Policy header",
            "target": "127.0.0.1",
            "source_module": "headers",
            "severity": "medium",
            "evidence": [{"description": "New evidence"}],
            "description": "A much longer and more detailed description of the issue",
            "confidence": "confirmed",
        }
        merged = dedup.merge_finding(existing, new)
        assert merged["severity"] == "medium"
        assert merged["confidence"] == "confirmed"
        assert len(merged["evidence"]) == 1


class TestVulnerabilityModels:
    """Unit tests for vulnerability Pydantic models."""

    def test_severity_values(self):
        assert Severity.INFO == "info"
        assert Severity.LOW == "low"
        assert Severity.MEDIUM == "medium"
        assert Severity.HIGH == "high"
        assert Severity.CRITICAL == "critical"

    def test_status_values(self):
        assert VulnerabilityStatus.OPEN == "open"
        assert VulnerabilityStatus.UNDER_REVIEW == "under_review"
        assert VulnerabilityStatus.CONFIRMED == "confirmed"
        assert VulnerabilityStatus.FALSE_POSITIVE == "false_positive"
        assert VulnerabilityStatus.RESOLVED == "resolved"

    def test_confidence_values(self):
        assert ConfidenceLevel.POTENTIAL == "potential"
        assert ConfidenceLevel.CONFIRMED == "confirmed"

    def test_owasp_categories(self):
        assert OWASPCategory.A03_INJECTION == "A03:2021 - Injection"
        assert OWASPCategory.A05_SECURITY_MISCONFIGURATION == "A05:2021 - Security Misconfiguration"
        assert OWASPCategory.A07_IDENTIFICATION_AUTHENTICATION_FAILURES == "A07:2021 - Identification and Authentication Failures"
        assert OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES == "A02:2021 - Cryptographic Failures"


class TestDatabaseIntegrationPending:
    """Database integration tests - skipped if MongoDB not connected."""

    def test_database_integration_pending(self, atlas_test_database, check_roundtrip, workflow):
        assert atlas_test_database.command("ping")["ok"] == 1
        workflow(atlas_test_database, "admin")
        check_roundtrip(atlas_test_database, "vulnerabilities")

