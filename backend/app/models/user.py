"""User data models for authentication and API responses.

Fields: id, username, email, hashed_password, role, is_active, created_at.
Hashed passwords are never included in API response models.
"""

from datetime import datetime
from pydantic import BaseModel, Field


class UserBase(BaseModel):
    username: str = Field(..., min_length=1, max_length=50)
    email: str = Field(..., min_length=1, max_length=254)
    role: str = Field(default="user", max_length=20)
    is_active: bool = True


class UserCreate(UserBase):
    """Internal model for creating a user document in MongoDB."""

    hashed_password: str = Field(..., min_length=1)


class UserRegister(BaseModel):
    """Payload for user registration (plain-text password, hashed server-side)."""

    username: str = Field(..., min_length=1, max_length=50)
    email: str = Field(..., min_length=1, max_length=254)
    password: str = Field(..., min_length=8, max_length=128)


class UserLogin(BaseModel):
    """Payload for user login."""

    email: str = Field(..., min_length=1, max_length=254)
    password: str = Field(..., min_length=1)


class UserResponse(UserBase):
    """API response model — excludes hashed_password."""

    id: str
    created_at: datetime


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class TokenData(BaseModel):
    email: str | None = None


class User(UserBase):
    """Full user document model including hashed_password (internal use only)."""

    id: str
    hashed_password: str
    created_at: datetime
