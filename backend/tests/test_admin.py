"""Tests for SHADOW administration API routes and safety invariants."""

from unittest.mock import patch

from fastapi.testclient import TestClient

from app.core.dependencies import get_current_user
from app.services.admin_service import admin_service
from main import app

_ADMIN_USER = {
    "id": "admin-1",
    "username": "root_admin",
    "email": "admin@example.local",
    "role": "admin",
    "is_active": True,
}

_STANDARD_USER = {
    "id": "user-1",
    "username": "regular_user",
    "email": "user@example.local",
    "role": "user",
    "is_active": True,
}


class TestAdminAuthorization:
    def test_admin_endpoints_reject_unauthenticated(self):
        client = TestClient(app)
        assert client.get("/admin/dashboard").status_code in (401, 403)
        assert client.get("/admin/users").status_code in (401, 403)
        assert client.get("/admin/settings").status_code in (401, 403)

    def test_admin_endpoints_reject_non_admin_user(self):
        app.dependency_overrides[get_current_user] = lambda: _STANDARD_USER
        try:
            client = TestClient(app)
            assert client.get("/admin/dashboard").status_code == 403
            assert client.get("/admin/users").status_code == 403
            assert client.patch("/admin/users/user-1/role", json={"role": "admin"}).status_code == 403
        finally:
            app.dependency_overrides.clear()

    def test_admin_system_health_and_openapi_count(self):
        app.dependency_overrides[get_current_user] = lambda: _ADMIN_USER
        try:
            client = TestClient(app)
            resp = client.get("/admin/system-health")
            assert resp.status_code == 200
            data = resp.json()
            assert data["native_engine"] == "ready"
            assert data["external_scanner_required"] is False
            assert data["java_required"] is False

            schema = app.openapi()
            admin_paths = sorted(p for p in schema.get("paths", {}) if p.startswith("/admin"))
            assert len(admin_paths) >= 9
        finally:
            app.dependency_overrides.clear()


class TestAdminSafetyInvariants:
    def test_cannot_demote_self(self):
        with patch("app.services.admin_service.admin_crud.get_user_by_id") as mock_get:
            mock_get.return_value = {"id": "admin-1", "role": "admin", "is_active": True}
            try:
                admin_service.update_role(_ADMIN_USER, "admin-1", "user")
                assert False, "Expected ValueError"
            except ValueError as exc:
                assert "own admin role" in str(exc)

    def test_cannot_deactivate_self(self):
        with patch("app.services.admin_service.admin_crud.get_user_by_id") as mock_get:
            mock_get.return_value = {"id": "admin-1", "role": "admin", "is_active": True}
            try:
                admin_service.update_status(_ADMIN_USER, "admin-1", False)
                assert False, "Expected ValueError"
            except ValueError as exc:
                assert "own account" in str(exc)

    def test_cannot_deactivate_last_active_admin(self):
        with patch("app.services.admin_service.admin_crud.get_user_by_id") as mock_get, \
             patch("app.services.admin_service.admin_crud.count_active_admins", return_value=1):
            mock_get.return_value = {"id": "admin-2", "role": "admin", "is_active": True}
            try:
                admin_service.update_status(_ADMIN_USER, "admin-2", False)
                assert False, "Expected ValueError"
            except ValueError as exc:
                assert "last active administrator" in str(exc)

    def test_role_update_writes_audit_log_and_excludes_password(self):
        updated_user = {
            "id": "user-1",
            "username": "regular_user",
            "email": "user@example.local",
            "role": "analyst",
            "is_active": True,
        }
        with patch("app.services.admin_service.admin_crud.get_user_by_id") as mock_get, \
             patch("app.services.admin_service.admin_crud.update_user_fields", return_value=updated_user), \
             patch("app.services.admin_service.admin_crud.write_audit_log") as mock_audit:
            mock_get.return_value = {"id": "user-1", "role": "user", "is_active": True}
            result = admin_service.update_role(_ADMIN_USER, "user-1", "analyst")
            assert result["role"] == "analyst"
            assert "hashed_password" not in result
            mock_audit.assert_called_once()
