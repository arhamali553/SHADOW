"""Tests for password recovery, SMTP mock behavior, and Notification Center."""

from unittest.mock import patch

from fastapi.testclient import TestClient

from app.core.dependencies import get_current_user
from app.services import email_service, password_reset_service
from app.services.notification_service import sanitize_action_url
from main import app

_USER = {
    "id": "u-1",
    "username": "alice",
    "email": "alice@example.local",
    "role": "user",
    "is_active": True,
}

_ADMIN = {
    "id": "a-1",
    "username": "admin",
    "email": "admin@example.local",
    "role": "admin",
    "is_active": True,
}


class TestPasswordRecovery:
    def test_forgot_password_generic_for_unknown_email(self):
        with patch("app.services.password_reset_service.get_user_by_email", return_value=None):
            client = TestClient(app)
            resp = client.post("/auth/forgot-password", json={"email": "nobody@example.local"})
            assert resp.status_code == 200
            assert "If an account exists" in resp.json()["message"]

    def test_hash_reset_token_never_plaintext(self):
        raw = "super-secret-reset-token-1234567890"
        hashed = password_reset_service.hash_reset_token(raw)
        assert hashed != raw
        assert len(hashed) == 64

    def test_reset_password_rejects_mismatch(self):
        client = TestClient(app)
        resp = client.post(
            "/auth/reset-password",
            json={
                "token": "a" * 32,
                "new_password": "Password123!",
                "confirm_password": "DifferentPassword123!",
            },
        )
        assert resp.status_code == 400
        assert "match" in str(resp.json()).lower()

    def test_reset_password_rejects_invalid_or_expired_token(self):
        class FakeCol:
            def find_one_and_update(self, *args, **kwargs):
                return None

        with patch("app.services.password_reset_service.db.get_collection", return_value=FakeCol()):
            client = TestClient(app)
            resp = client.post(
                "/auth/reset-password",
                json={
                    "token": "b" * 32,
                    "new_password": "Password123!",
                    "confirm_password": "Password123!",
                },
            )
            assert resp.status_code == 400

    def test_email_service_handles_unconfigured_smtp_honestly(self):
        with patch("app.services.email_service.is_smtp_configured", return_value=False):
            sent, reason = email_service.send_email("u@example.local", "Test", "<p>Hi</p>", "Hi")
            assert sent is False
            assert reason == "smtp_not_configured"


class TestNotifications:
    def test_sanitize_action_url_blocks_external_urls(self):
        assert sanitize_action_url("/reports") == "/reports"
        assert sanitize_action_url("https://evil.example/phish") == "/dashboard"
        assert sanitize_action_url("//evil.example") == "/dashboard"

    def test_notifications_require_auth(self):
        client = TestClient(app)
        assert client.get("/notifications").status_code in (401, 403)
        assert client.get("/notifications/unread-count").status_code in (401, 403)

    def test_announce_requires_admin(self):
        app.dependency_overrides[get_current_user] = lambda: _USER
        try:
            client = TestClient(app)
            resp = client.post(
                "/admin/notifications/announce",
                json={"title": "Hello", "message": "Maintenance window tonight."},
            )
            assert resp.status_code == 403
        finally:
            app.dependency_overrides.clear()

    def test_user_can_list_notifications_and_unread_count(self):
        app.dependency_overrides[get_current_user] = lambda: _USER
        with patch(
            "app.services.notification_service.notif_crud.list_notifications",
            return_value=([{"id": "n-1", "title": "Ready", "is_read": False}], 1),
        ), patch(
            "app.services.notification_service.notif_crud.count_unread",
            return_value=1,
        ):
            try:
                client = TestClient(app)
                r1 = client.get("/notifications")
                assert r1.status_code == 200
                assert r1.json()["total"] == 1
                r2 = client.get("/notifications/unread-count")
                assert r2.status_code == 200
                assert r2.json()["unread_count"] == 1
            finally:
                app.dependency_overrides.clear()

    def test_admin_can_announce(self):
        app.dependency_overrides[get_current_user] = lambda: _ADMIN
        with patch(
            "app.services.notification_service.notif_crud.list_active_user_ids",
            return_value=["u-1", "u-2"],
        ), patch(
            "app.services.notification_service.notif_crud.create_notification",
            return_value={"id": "n-1"},
        ):
            try:
                client = TestClient(app)
                resp = client.post(
                    "/admin/notifications/announce",
                    json={"title": "Update", "message": "Platform updated cleanly."},
                )
                assert resp.status_code == 200
                assert resp.json()["recipients"] == 2
            finally:
                app.dependency_overrides.clear()
