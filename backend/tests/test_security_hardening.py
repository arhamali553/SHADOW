"""Defensive security regression tests for SHADOW hardening controls."""

from unittest.mock import patch

from fastapi.testclient import TestClient

from app.core.security import create_access_token
from app.services.reporting.report_generator import _safe_csv_cell
from app.services.reporting.template_engine import ReportTemplateEngine
from main import app


class TestSecurityHeadersAndLimits:
    def test_security_headers_present(self):
        client = TestClient(app)
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
        assert "camera=()" in (resp.headers.get("Permissions-Policy") or "")
        assert "frame-ancestors 'none'" in (resp.headers.get("Content-Security-Policy") or "")
        assert resp.headers.get("Cache-Control") == "no-store"

    def test_oversized_non_upload_payload_rejected_413(self):
        client = TestClient(app)
        resp = client.post(
            "/auth/login",
            headers={"Content-Length": str(11 * 1024 * 1024), "Content-Type": "application/json"},
            content="{}",
        )
        assert resp.status_code == 413


class TestOutputEscapingAndCSVSafety:
    def test_html_report_escapes_untrusted_title_and_finding(self):
        engine = ReportTemplateEngine()
        html_out = engine.generate_report_html(
            {"id": "r-1", "title": "<script>alert(1)</script>", "report_type": "comprehensive"},
            [{"title": "<img src=x onerror=alert(1)>", "severity": "medium", "status": "open"}],
        )
        assert "<script>alert(1)</script>" not in html_out
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
        assert "<img src=x onerror=alert(1)>" not in html_out

    def test_csv_formula_injection_neutralized(self):
        assert _safe_csv_cell("=CMD()") == "'=CMD()"
        assert _safe_csv_cell("+1+1") == "'+1+1"
        assert _safe_csv_cell("-2+3") == "'-2+3"
        assert _safe_csv_cell("@SUM(A1)") == "'@SUM(A1)"
        assert _safe_csv_cell("normal text") == "normal text"


class TestDatabaseAndSessionHardening:
    def test_admin_user_search_escapes_regex_metacharacters(self):
        captured = {}

        class FakeCursor:
            def sort(self, *a, **kw): return self
            def skip(self, *a, **kw): return self
            def limit(self, *a, **kw): return self
            def __iter__(self): return iter([])

        class FakeUsers:
            def count_documents(self, q):
                captured["query"] = q
                return 0
            def find(self, q, proj):
                return FakeCursor()

        with patch("app.crud.admin.db.get_collection", return_value=FakeUsers()):
            from app.crud.admin import list_users
            list_users(search=".*(a+)+$")
            regex_pattern = captured["query"]["$or"][0]["username"]["$regex"]
            assert "\\.\\*" in regex_pattern

    def test_stale_jwt_rejected_after_password_reset_token_version_change(self):
        stale_token = create_access_token({"sub": "alice@example.local", "user_id": "u-1", "tv": "old-v1"})

        class FakeUsers:
            def find_one(self, query):
                return {
                    "_id": "u-1",
                    "username": "alice",
                    "email": "alice@example.local",
                    "role": "user",
                    "is_active": True,
                    "token_version": "new-v2",
                }

        with patch("app.core.dependencies.db.get_collection", return_value=FakeUsers()):
            client = TestClient(app)
            resp = client.get("/auth/me", headers={"Authorization": f"Bearer {stale_token}"})
            assert resp.status_code == 401
