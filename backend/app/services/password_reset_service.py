"""Password reset service with hashed single-use expiring tokens."""

from datetime import datetime, timedelta, timezone
import hashlib
import secrets
from typing import Any

from app.core.config import settings
from app.core.database import COLLECTION_USERS, db
from app.core.security import hash_password
from app.crud.admin import write_audit_log
from app.crud.user import get_user_by_email
from app.services.email_service import send_password_changed_email, send_password_reset_email

COLLECTION_PASSWORD_RESETS = "password_reset_tokens"


def hash_reset_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def request_password_reset(email: str) -> dict[str, Any]:
    """Generate a single-use hashed token and attempt SMTP delivery.

    Always returns a generic response to prevent account enumeration.
    Never returns or logs raw reset tokens.
    """
    generic_response = {
        "message": "If an account exists for that email address, a password reset link has been sent."
    }
    normalized = (email or "").strip().lower()
    user = get_user_by_email(normalized)
    if not user or not user.get("is_active", False):
        return generic_response

    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_reset_token(raw_token)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.password_reset_expire_minutes)

    col = db.get_collection(COLLECTION_PASSWORD_RESETS)
    # Invalidate any prior unused tokens for this user
    col.update_many(
        {"user_id": str(user["_id"]), "used_at": None},
        {"$set": {"used_at": now, "invalidated": True}},
    )
    col.insert_one({
        "user_id": str(user["_id"]),
        "email": normalized,
        "token_hash": token_hash,
        "created_at": now,
        "expires_at": expires_at,
        "used_at": None,
        "invalidated": False,
    })

    reset_url = f"{settings.frontend_url}/reset-password?token={raw_token}"
    sent, status_reason = send_password_reset_email(
        normalized, reset_url, settings.password_reset_expire_minutes
    )
    write_audit_log(
        actor_id=str(user["_id"]),
        actor_email=normalized,
        action="auth.password_reset_requested",
        target_user_id=str(user["_id"]),
        details={"email_delivery": status_reason, "delivered": sent},
    )
    return generic_response


def confirm_password_reset(raw_token: str, new_password: str) -> dict[str, Any]:
    """Atomically consume a valid reset token and update password using Argon2."""
    if not raw_token or len(raw_token.strip()) < 16:
        raise ValueError("Invalid or expired password reset token.")
    if not new_password or len(new_password) < 8:
        raise ValueError("Password must be at least 8 characters long.")

    now = datetime.now(timezone.utc)
    token_hash = hash_reset_token(raw_token.strip())
    col = db.get_collection(COLLECTION_PASSWORD_RESETS)

    # Atomic single-use consumption
    record = col.find_one_and_update(
        {
            "token_hash": token_hash,
            "used_at": None,
            "invalidated": {"$ne": True},
            "expires_at": {"$gt": now},
        },
        {"$set": {"used_at": now}},
    )
    if not record:
        raise ValueError("Invalid or expired password reset token.")

    user_id = record["user_id"]
    users = db.get_collection(COLLECTION_USERS)
    from bson import ObjectId

    users.update_one(
        {"_id": ObjectId(user_id)},
        {
            "$set": {
                "hashed_password": hash_password(new_password),
                "password_changed_at": now,
                "token_version": now.isoformat(),
            }
        },
    )

    email = record.get("email", "")
    if email:
        send_password_changed_email(email)

    write_audit_log(
        actor_id=user_id,
        actor_email=email,
        action="auth.password_reset_completed",
        target_user_id=user_id,
        details={"session_invalidated": True},
    )
    return {"message": "Your password has been reset successfully. Please sign in with your new password."}
