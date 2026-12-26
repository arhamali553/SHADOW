"""Phase 8 tests: Reconciliation and passive analysis foundation.

Unit tests that do not require MongoDB or external services:
- DNS analyzer record parsing
- SSL analyzer certificate parsing
- Tech detector signature matching
- Header analyzer status/header analysis
- Reconnaissance model validation

Database and external service integration tests are skipped if not connected.
"""

import os
import sys

import pytest

# Set a test JWT secret before importing app modules
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-for-testing-only-change-in-production")

# Ensure backend directory is on the import path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.services.recon.dns_analyzer import DNSAnalyzer
from app.services.recon.ssl_analyzer import SSLAnalyzer
from app.services.recon.tech_detector import TechDetector
from app.services.recon.header_analyzer import HeaderAnalyzer
from app.models.reconnaissance import (
    AssetCreate,
    RecordType,
    AssetType,
    RelationshipType,
)
from app.models.assessment import Severity as AssessmentSeverity


class TestDNSAnalyzer:
    """Unit tests for DNS analyzer (no network calls in unit tests)."""

    def test_supported_types(self):
        """DNSAnalyzer supports all required record types."""
        analyzer = DNSAnalyzer()
        types = {t.value for t in analyzer.SUPPORTED_TYPES}
        assert "A" in types
        assert "AAAA" in types
        assert "MX" in types
        assert "TXT" in types
        assert "NS" in types
        assert "CNAME" in types

    def test_analyze_invalid_domain(self):
        """Analyzing an invalid domain returns empty list (no crash)."""
        analyzer = DNSAnalyzer(timeout=2)
        results = analyzer.analyze("this-domain-does-not-exist-12345.invalid")
        # Should not raise; may return empty list on NXDOMAIN
        assert isinstance(results, list)


class TestSSLAnalyzer:
    """Unit tests for SSL analyzer (no network calls in unit tests)."""

    def test_analyze_invalid_host(self):
        """Analyzing an invalid host returns None (no crash)."""
        analyzer = SSLAnalyzer(timeout=2)
        result = analyzer.analyze("this-host-does-not-exist-12345.invalid", 443)
        assert result is None

    def test_format_name(self):
        """X.509 name formatting produces readable strings."""
        analyzer = SSLAnalyzer()
        # Simulate an issuer tuple: ((('countryName', 'US'),),)
        name = ((('commonName', 'Example'), ('organizationName', 'Example Inc')),)
        result = analyzer._format_name(name)
        assert "commonName=Example" in result
        assert "organizationName=Example Inc" in result

    def test_format_name_empty(self):
        """Empty name tuple returns empty string."""
        analyzer = SSLAnalyzer()
        result = analyzer._format_name(())
        assert result == ""


class TestTechDetector:
    """Unit tests for technology detector."""

    def test_detect_nginx_server(self):
        detector = TechDetector()
        headers = {"server": "nginx/1.24.0"}
        techs = detector.detect(headers)
        names = [t.name for t in techs]
        assert "Nginx" in names

    def test_detect_apache_server(self):
        detector = TechDetector()
        headers = {"server": "Apache/2.4.52 (Unix)"}
        techs = detector.detect(headers)
        names = [t.name for t in techs]
        assert "Apache HTTP Server" in names

    def test_detect_php_powered_by(self):
        detector = TechDetector()
        headers = {"x-powered-by": "PHP/8.1.2"}
        techs = detector.detect(headers)
        names = [t.name for t in techs]
        assert "PHP" in names

    def test_detect_express(self):
        detector = TechDetector()
        headers = {"x-powered-by": "Express"}
        techs = detector.detect(headers)
        names = [t.name for t in techs]
        assert "Express.js" in names

    def test_detect_cloudflare_via(self):
        detector = TechDetector()
        headers = {"via": "1.1 cloudflare"}
        techs = detector.detect(headers)
        names = [t.name for t in techs]
        assert "Cloudflare" in names

    def test_detect_no_tech(self):
        detector = TechDetector()
        headers = {}
        techs = detector.detect(headers)
        assert len(techs) == 0

    def test_detect_duplicate_prevention(self):
        detector = TechDetector()
        headers = {"server": "nginx", "x-powered-by": "nginx"}
        techs = detector.detect(headers)
        names = [t.name for t in techs]
        # Should not duplicate Nginx
        assert names.count("Nginx") <= 1

    def test_tech_structure(self):
        detector = TechDetector()
        headers = {"server": "nginx/1.24.0"}
        techs = detector.detect(headers)
        for t in techs:
            assert t.name
            assert t.confidence >= 0.0 and t.confidence <= 1.0
            assert t.evidence


class TestHeaderAnalyzer:
    """Unit tests for HTTP header analyzer."""

    def test_analyze_success_status(self):
        analyzer = HeaderAnalyzer()
        result = analyzer.analyze(200, {"content-type": "text/html"})
        assert result["status_code"] == 200
        assert result["status_category"] == "success"
        # Missing security headers generate findings even on 200
        assert len(result["findings"]) > 0

    def test_analyze_server_error(self):
        analyzer = HeaderAnalyzer()
        result = analyzer.analyze(500, {})
        assert result["status_category"] == "server_error"
        assert any("Server error" in f["title"] for f in result["findings"])

    def test_analyze_client_error(self):
        analyzer = HeaderAnalyzer()
        result = analyzer.analyze(404, {})
        assert result["status_category"] == "client_error"
        assert any("Client error" in f["title"] for f in result["findings"])

    def test_analyze_missing_csp(self):
        analyzer = HeaderAnalyzer()
        result = analyzer.analyze(200, {})
        assert any("Content-Security-Policy" in f["title"] for f in result["findings"])

    def test_analyze_missing_hsts(self):
        analyzer = HeaderAnalyzer()
        result = analyzer.analyze(200, {})
        assert any("Strict-Transport-Security" in f["title"] for f in result["findings"])

    def test_analyze_present_headers(self):
        analyzer = HeaderAnalyzer()
        headers = {
            "content-security-policy": "default-src 'self'",
            "strict-transport-security": "max-age=31536000",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
        }
        result = analyzer.analyze(200, headers)
        # The 5 main security headers should all be present
        main_headers = [
            "content-security-policy",
            "strict-transport-security",
            "x-frame-options",
            "x-content-type-options",
            "referrer-policy",
        ]
        for h in main_headers:
            assert h in result["security_headers"]
        # The extra headers (permissions-policy, cross-origin-*) may be missing
        # which is expected
        assert len(result["security_headers"]) >= 5

    def test_finding_structure(self):
        analyzer = HeaderAnalyzer()
        result = analyzer.analyze(500, {})
        for f in result["findings"]:
            assert "title" in f
            assert "description" in f
            assert "severity" in f
            assert "evidence" in f
            assert "remediation" in f


class TestReconModels:
    """Unit tests for reconnaissance Pydantic models."""

    def test_target_create_valid(self):
        asset = AssetCreate(
            name="127.0.0.1",
            asset_type=AssetType.IP_ADDRESS,
            description="Local dev",
            owner_id="abc123",
        )
        assert asset.name == "127.0.0.1"
        assert asset.asset_type == AssetType.IP_ADDRESS
        assert asset.owner_id == "abc123"

    def test_record_type_enum(self):
        assert RecordType.A == "A"
        assert RecordType.AAAA == "AAAA"
        assert RecordType.MX == "MX"
        assert RecordType.TXT == "TXT"
        assert RecordType.NS == "NS"
        assert RecordType.CNAME == "CNAME"

    def test_asset_type_enum(self):
        assert AssetType.DOMAIN == "domain"
        assert AssetType.IP_ADDRESS == "ip_address"
        assert AssetType.CERTIFICATE == "certificate"
        assert AssetType.SERVICE == "service"

    def test_relationship_type_enum(self):
        assert RelationshipType.RESOLVES_TO == "resolves_to"
        assert RelationshipType.HAS_CERTIFICATE == "has_certificate"
        assert RelationshipType.RUNS_SERVICE == "runs_service"
        assert RelationshipType.SUBDOMAIN_OF == "subdomain_of"

    def test_severity_values(self):
        assert AssessmentSeverity.INFO == "info"
        assert AssessmentSeverity.LOW == "low"
        assert AssessmentSeverity.MEDIUM == "medium"
        assert AssessmentSeverity.HIGH == "high"
        assert AssessmentSeverity.CRITICAL == "critical"


class TestDatabaseIntegrationPending:
    """Database integration tests - skipped if MongoDB not connected."""

    def test_database_integration_pending(self, atlas_test_database, check_roundtrip, workflow):
        assert atlas_test_database.command("ping")["ok"] == 1
        workflow(atlas_test_database, "audit")
        check_roundtrip(atlas_test_database, "recon_results")

