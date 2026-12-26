"""Authentication routes: register, login, current user."""

from datetime import datetime, timezone

from fastapi import Request, Response, APIRouter, Depends, HTTPException, status

from pydantic import BaseModel, Field

from app.core.database import COLLECTION_USERS, db
from app.core.dependencies import get_current_user, require_role
from app.core.rate_limiter import rate_limiter
from app.core import sessions
from app.core.security import hash_password, verify_password
from app.crud.admin import write_audit_log
from app.crud.user import create_user, get_user_by_email, get_user_by_username
from app.models.user import Token, UserLogin, UserRegister, UserResponse
from app.services.password_reset_service import (
    confirm_password_reset,
    request_password_reset,
)


class ForgotPasswordRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=8, max_length=128)
    confirm_password: str = Field(min_length=8, max_length=128)

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user",
    description="Create a new user account with username, email, and password. "
    "Passwords are hashed with Argon2 before storage.",
)
async def register(user_in: UserRegister) -> UserResponse:
    """Register a new user. Prevents duplicate usernames and email addresses."""
    if not rate_limiter.is_allowed(f"register:{user_in.email.lower()}"):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many registration attempts. Please try again later.",
        )
    try:
        collection = db.get_collection(COLLECTION_USERS)
    except RuntimeError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable",
        )

    # Prevent duplicate email
    if get_user_by_email(user_in.email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered",
        )

    # Prevent duplicate username
    if get_user_by_username(user_in.username):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already taken",
        )

    hashed_password = hash_password(user_in.password)

    user_doc = {
        "username": user_in.username,
        "email": user_in.email,
        "hashed_password": hashed_password,
        "role": "user",
        "is_active": True,
        "created_at": datetime.now(timezone.utc),
    }

    inserted_id = create_user(user_doc)
    try:
        write_audit_log(
            actor_id=str(inserted_id),
            actor_email=user_in.email,
            action="auth.registered",
            target_user_id=str(inserted_id),
            details={"role": "user"},
        )
    except Exception:  # noqa: BLE001
        pass

    return UserResponse(
        id=str(inserted_id),
        username=user_in.username,
        email=user_in.email,
        role="user",
        is_active=True,
        created_at=user_doc["created_at"],
    )


@router.post(
    "/login",
    response_model=Token,
    summary="Log in with email and password",
    description="Authenticate a user and return a JWT access token.",
)
async def login(user_in: UserLogin, request: Request, response: Response) -> Token:
    """Authenticate a user and issue a JWT access token."""
    sessions.guard(request, login=True)
    if not rate_limiter.is_allowed(f"login:{user_in.email.lower()}"):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please try again later.",
        )
    try:
        collection = db.get_collection(COLLECTION_USERS)
    except RuntimeError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable",
        )

    user = get_user_by_email(user_in.email)
    if user is None:
        try:
            write_audit_log(
                actor_id="anonymous",
                actor_email=user_in.email,
                action="auth.login_failed",
                details={"reason": "invalid_credentials"},
            )
        except Exception:  # noqa: BLE001
            pass
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if not verify_password(user_in.password, user["hashed_password"]):
        try:
            write_audit_log(
                actor_id=str(user.get("_id", "")),
                actor_email=user_in.email,
                action="auth.login_failed",
                details={"reason": "invalid_credentials"},
            )
        except Exception:  # noqa: BLE001
            pass
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if not user.get("is_active", False):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive",
        )

    access_token = sessions.issue(request, response, user)
    try:
        write_audit_log(
            actor_id=str(user["_id"]),
            actor_email=user["email"],
            action="auth.login_succeeded",
            target_user_id=str(user["_id"]),
            details={},
        )
    except Exception:  # noqa: BLE001
        pass
    return Token(access_token=access_token, token_type="bearer")


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Get current authenticated user",
    description="Return the profile of the currently authenticated user. "
    "Requires a valid JWT bearer token.",
)
async def get_current_user_profile(
    current_user: dict = Depends(get_current_user),
) -> UserResponse:
    """Return the authenticated user's profile (no sensitive data)."""
    return UserResponse(
        id=current_user["id"],
        username=current_user["username"],
        email=current_user["email"],
        role=current_user.get("role", "user"),
        is_active=current_user.get("is_active", True),
        created_at=current_user["created_at"],
    )


@router.get(
    "/roles",
    summary="List available user roles",
    description="Return the list of supported user roles.",
)
async def list_roles() -> dict:
    """Return available roles (public info)."""
    return {"roles": ["admin", "analyst", "user"]}


@router.post(
    "/forgot-password",
    summary="Request password reset link",
    description="Accepts an email address and sends a single-use expiring reset link if SMTP is configured. Always returns a generic message to prevent account enumeration.",
)
async def forgot_password(payload: ForgotPasswordRequest) -> dict:
    if not rate_limiter.is_allowed(f"forgot:{payload.email.lower()}"):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many password reset requests. Please try again later.",
        )
    try:
        return request_password_reset(payload.email)
    except RuntimeError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable",
        )


@router.post(
    "/reset-password",
    summary="Reset password with single-use token",
    description="Consumes a valid expiring reset token and updates the account password using Argon2.",
)
async def reset_password(payload: ResetPasswordRequest) -> dict:
    if payload.new_password != payload.confirm_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Passwords do not match.",
        )
    try:
        return confirm_password_reset(payload.token, payload.new_password)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
    except RuntimeError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable",
        )


router.add_api_route("/refresh", sessions.rotate, methods=["POST"])
router.add_api_route("/logout", sessions.logout, methods=["POST"])
