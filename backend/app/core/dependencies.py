"""Authentication and role-based authorization dependencies."""

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pymongo.errors import PyMongoError

from app.core.database import COLLECTION_USERS, db
from app.core.security import decode_token


security = HTTPBearer()


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> dict:
    """Validate JWT and retrieve the authenticated user."""

    token = credentials.credentials
    payload = decode_token(token)

    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    email = payload.get("sub")

    if not isinstance(email, str) or not email.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        collection = db.get_collection(COLLECTION_USERS)
        user = collection.find_one({"email": email})

    except (RuntimeError, PyMongoError):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable",
        )

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if user.get("is_active") is not True:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is disabled",
        )

    # Reject tokens issued prior to a password reset / session invalidation
    user_tv = user.get("token_version")
    if user_tv and payload.get("tv") != user_tv:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired after password change",
            headers={"WWW-Authenticate": "Bearer"},
        )

    from app.core.sessions import active
    if not active(payload, user):
        raise HTTPException(status_code=401, detail="Session revoked or expired")
    user["id"] = str(user["_id"])
    user.pop("_id", None)
    user.pop("hashed_password", None)

    return user


def require_role(allowed_roles: list[str]):
    """Restrict endpoint access based on user roles."""

    async def role_checker(
        current_user: dict = Depends(get_current_user),
    ) -> dict:

        user_role = current_user.get("role")

        if user_role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )

        return current_user

    return role_checker