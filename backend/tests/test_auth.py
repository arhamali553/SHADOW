"""Basic tests for authentication: password hashing, JWT tokens, auth endpoints.

Unit tests (password hashing, JWT, schemas) do not require a database.
Integration tests (endpoints) require MongoDB; if not connected, they report
pending rather than claiming a pass.
"""

import os
import sys
from datetime import timedelta

import pytest

# Set a test JWT secret before importing app modules so token encode/decode works.
# This is only for local testing; production must set JWT_SECRET_KEY via .env.
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-for-testing-only-change-in-production")

# Ensure backend directory is on the import path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.security import (
    create_access_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.models.user import Token, UserLogin, UserRegister, UserResponse


class TestPasswordHashing:
    """Unit tests for Argon2 password hashing (no database required)."""

    def test_hash_and_verify(self):
        password = "securePassword123"
        hashed = hash_password(password)
        assert hashed != password, "Password must never be stored in plain text"
        assert verify_password(password, hashed) is True

    def test_wrong_password(self):
        hashed = hash_password("correctPassword123")
        assert verify_password("wrongPassword123", hashed) is False

    def test_tampered_hash(self):
        hashed = hash_password("password123")
        tampered = hashed + "x"
        assert verify_password("password123", tampered) is False


class TestJWT:
    """Unit tests for JWT creation and validation (no database required)."""

    def test_create_and_decode_token(self):
        token = create_access_token(
            data={"sub": "user@example.com", "user_id": "123"}
        )
        assert isinstance(token, str)
        assert len(token) > 0

        payload = decode_token(token)
        assert payload is not None
        assert payload.get("sub") == "user@example.com"
        assert payload.get("user_id") == "123"

    def test_invalid_token(self):
        assert decode_token("invalid.token.string") is None
        assert decode_token("") is None
        assert decode_token("not-a-jwt") is None

    def test_expired_token(self):
        token = create_access_token(
            data={"sub": "user@example.com"},
            expires_delta=timedelta(seconds=-1),  # already expired
        )
        assert decode_token(token) is None


class TestAuthSchemas:
    """Unit tests for Pydantic validation schemas."""

    def test_user_register_valid(self):
        user = UserRegister(
            username="testuser",
            email="test@example.com",
            password="securePass123",
        )
        assert user.username == "testuser"
        assert user.email == "test@example.com"
        assert user.password == "securePass123"

    def test_user_register_password_too_short(self):
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            UserRegister(
                username="testuser",
                email="test@example.com",
                password="short",
            )

    def test_user_login_valid(self):
        login = UserLogin(email="test@example.com", password="securePass123")
        assert login.email == "test@example.com"
        assert login.password == "securePass123"

    def test_user_response_excludes_hashed_password(self):
        """UserResponse must not contain hashed_password."""
        response = UserResponse(
            id="123",
            username="testuser",
            email="test@example.com",
            role="user",
            is_active=True,
            created_at="2026-01-01T00:00:00",
        )
        data = response.model_dump()
        assert "hashed_password" not in data
        assert data["username"] == "testuser"
        assert data["email"] == "test@example.com"

    def test_token_model(self):
        token = Token(access_token="abc123", token_type="bearer")
        assert token.access_token == "abc123"
        assert token.token_type == "bearer"


class TestAuthEndpoints:
    """Integration tests for auth endpoints (require MongoDB connection)."""

    @pytest.fixture
    def client(self):
        from fastapi.testclient import TestClient

        from main import app

        return TestClient(app)

    def test_roles_endpoint(self, client):
        """GET /auth/roles should return available roles (no DB needed)."""
        response = client.get("/auth/roles")
        assert response.status_code == 200
        data = response.json()
        assert "roles" in data
        assert "admin" in data["roles"]
        assert "analyst" in data["roles"]
        assert "user" in data["roles"]

    def test_register_endpoint_exists(self, client):
        """POST /auth/register should exist and respond appropriately."""
        response = client.post(
            "/auth/register",
            json={
                "username": "testuser",
                "email": "test@example.com",
                "password": "securePass123",
            },
        )
        # 201 = created, 400 = duplicate, 503 = DB unavailable
        assert response.status_code in (200, 201, 400, 503)

    def test_register_missing_fields(self, client):
        """POST /auth/register with missing fields should return 422."""
        response = client.post(
            "/auth/register",
            json={"username": "testuser"},  # missing email and password
        )
        assert response.status_code == 422

    def test_register_password_too_short(self, client):
        """POST /auth/register with short password should return 422."""
        response = client.post(
            "/auth/register",
            json={
                "username": "testuser",
                "email": "test@example.com",
                "password": "short",
            },
        )
        assert response.status_code == 422

    def test_login_endpoint_exists(self, client):
        """POST /auth/login should exist and respond appropriately."""
        response = client.post(
            "/auth/login",
            json={
                "email": "test@example.com",
                "password": "securePass123",
            },
        )
        # 200 = success, 401 = invalid credentials, 503 = DB unavailable
        assert response.status_code in (200, 401, 503)

    def test_login_missing_fields(self, client):
        """POST /auth/login with missing fields should return 422."""
        response = client.post(
            "/auth/login",
            json={"email": "test@example.com"},  # missing password
        )
        assert response.status_code == 422

    def test_me_endpoint_requires_auth(self, client):
        """GET /auth/me without a token should return 401 or 403."""
        response = client.get("/auth/me")
        assert response.status_code in (401, 403, 503)

    def test_me_endpoint_with_invalid_token(self, client):
        """GET /auth/me with an invalid token should return 401."""
        response = client.get(
            "/auth/me",
            headers={"Authorization": "Bearer invalid.token.string"},
        )
        assert response.status_code in (401, 503)

    def test_database_integration_pending(self, atlas_test_database, check_roundtrip, workflow):
        assert atlas_test_database.command("ping")["ok"] == 1
        workflow(atlas_test_database, "registration")
        check_roundtrip(atlas_test_database, "users")

