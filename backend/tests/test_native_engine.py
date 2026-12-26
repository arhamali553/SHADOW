"""Tests for SHADOW's offline native passive security analysis engine."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.core.dependencies import require_role
from app.services.native_engine.certificate_analyzer import native_certificate_analyzer
from app.services.native_engine.cookie_analyzer import native_cookie_analyzer
from app.services.native_engine.deduplication import deduplicator
from app.services.native_engine.engine import native_engine
from app.services.native_engine.evidence_manager import evidence_manager
from app.services.native_engine.header_analyzer import native_header_analyzer
from main import app


class TestEvidenceRedaction:
    def test_redact_url_sensitive_params(self):
        url = "https://example.local/login?token=secret123&page=1&api_key=abc"
        redacted = evidence_manager.redact_url(url)
        assert "secret123" not in redacted
        assert "abc" not in redacted
        assert "page=1" in redacted

    def test_redact_cookie_value_preserved_attrs(self):
        raw = "sessionid=SUPER_SECRET_VALUE; Path=/; HttpOnly; Secure"
        redacted = evidence_manager.redact_cookie_header(raw)
        assert "SUPER_SECRET_VALUE" not in redacted
        assert "sessionid=[REDACTED]" in redacted
        assert "HttpOnly" in redacted
        assert "Secure" in redacted

    def test_redact_headers(self):
        hdrs = {
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.abcdef12345.sig1234567890",
            "Set-Cookie": ["sid=abc123; Path=/"],
            "X-Test": "ok",
        }
        redacted = evidence_manager.redact_headers(hdrs)
        assert redacted["Authorization"] == "[REDACTED]"
        assert "abc123" not in redacted["Set-Cookie"][0]
        assert redacted["X-Test"] == "ok"


class TestNativeAnalyzers:
    def test_header_analyzer_flags_missing_and_weak(self):
        obs, findings = native_header_analyzer.analyze(
            "https://example.local",
            {
                "Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
                "X-Content-Type-Options": "invalid",
                "Strict-Transport-Security": "max-age=0",
            },
        )
        assert len(obs) >= 10
        titles = [f["title"] for f in findings]
        assert any("Weak Content-Security-Policy" in t for t in titles)
        assert any("Invalid X-Content-Type-Options" in t for t in titles)
        assert any("Disabled Strict-Transport-Security" in t for t in titles)
        assert any("Missing X-Frame-Options" in t for t in titles)

    def test_cookie_analyzer_multiple_cookies_no_values(self):
        obs, findings = native_cookie_analyzer.analyze(
            "https://example.local",
            [
                "sid=TOP_SECRET_1; Path=/",
                "prefs=TOP_SECRET_2; Path=/; Secure; HttpOnly; SameSite=Lax",
            ],
        )
        assert len(obs) == 2
        assert all(o["value_stored"] is False for o in obs)
        serialized = str(obs) + str(findings)
        assert "TOP_SECRET_1" not in serialized
        assert "TOP_SECRET_2" not in serialized
        assert any("sid" in f["title"] for f in findings)

    def test_certificate_analyzer_expired_and_mismatch(self):
        past = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
        summary, findings = native_certificate_analyzer.analyze({
            "issuer": "example.local",
            "subject": "example.local",
            "hostname": "api.example.local",
            "san": ["other.local"],
            "valid_to": past,
        })
        assert summary["independently_verified"] is False
        assert summary["status"] == "expired"
        assert summary["hostname_match"] is False
        assert len(findings) >= 3

    def test_deduplication_merges_duplicates(self):
        items = [
            {"category": "cookie", "title": "Missing Secure", "affected_component": "/"},
            {"category": "cookie", "title": "Missing Secure", "affected_component": "/"},
            {"category": "header", "title": "Missing CSP", "affected_component": "/"},
        ]
        unique, dup_count = deduplicator.deduplicate(items)
        assert len(unique) == 2
        assert dup_count == 1
        assert unique[0]["occurrences"] == 2

    def test_bundle_and_har_analysis(self):
        res = native_engine.analyze_bundle(
            url="https://example.local/?token=hidden",
            headers={"Server": "nginx/1.24.0", "X-Powered-By": "Express"},
            set_cookies=["session=never_store; Path=/"],
            configuration={"debug": True, "verbose_errors": True, "https_only": False},
        )
        assert res["mode"] == "offline_passive"
        assert "hidden" not in res["url"]
        assert "never_store" not in str(res)
        assert res["risk_summary"]["total_findings"] == len(res["findings"])

        har_res = native_engine.analyze_har({
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://example.local/api?api_key=leakme",
                            "headers": [{"name": "Authorization", "value": "Bearer secret"}],
                        },
                        "response": {
                            "status": 200,
                            "headers": [
                                {"name": "Content-Type", "value": "application/json"},
                                {"name": "Set-Cookie", "value": "sid=cookieleak; Path=/"},
                            ],
                            "content": {"mimeType": "application/json", "size": 42},
                        },
                        "time": 12,
                    }
                ]
            }
        })
        assert har_res["entries_processed"] == 1
        assert "leakme" not in str(har_res)
        assert "cookieleak" not in str(har_res)
        assert har_res["entries"][0]["request_headers"]["Authorization"] == "[REDACTED]"


class TestNativeApiAndNoZap:
    def test_openapi_has_no_zap_routes(self):
        schema = app.openapi()
        zap_paths = [p for p in schema.get("paths", {}) if p.startswith("/zap")]
        assert zap_paths == []

    def test_native_status_endpoint(self):
        client = TestClient(app)
        resp = client.get("/native/status")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ready"
        assert data["external_scanner_required"] is False
        assert data["java_required"] is False

    def test_native_analyze_requires_auth(self):
        client = TestClient(app)
        resp = client.post("/native/analyze", json={"url": "https://example.local", "headers": {}})
        assert resp.status_code in (401, 403)

    def test_native_analyze_allows_registered_user_role(self):
        from app.core.dependencies import get_current_user

        app.dependency_overrides[get_current_user] = lambda: {
            "id": "user-123",
            "username": "standard_user",
            "email": "user@example.local",
            "role": "user",
            "is_active": True,
        }
        try:
            client = TestClient(app)
            resp = client.post(
                "/native/analyze",
                json={
                    "url": "https://example.local",
                    "headers": {"Server": "nginx/1.24.0"},
                    "set_cookies": ["sid=secret; Path=/"],
                },
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["mode"] == "offline_passive"
            assert "secret" not in str(data)
        finally:
            app.dependency_overrides.clear()
