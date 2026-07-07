"""User and identity models."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import EmailStr, Field

from app.models.base import IdentifiedModel, ACSORootModel


class UserRole(str, Enum):
    ADMIN = "admin"
    RESEARCHER = "researcher"
    OPERATOR = "operator"
    VIEWER = "viewer"


class UserStatus(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    SUSPENDED = "suspended"


class User(IdentifiedModel):
    """Authenticated platform user."""

    email: str
    display_name: str
    role: UserRole = UserRole.RESEARCHER
    status: UserStatus = UserStatus.ACTIVE
    profile: dict[str, Any] = Field(default_factory=dict)


class UserCreate(ACSORootModel):
    email: str
    display_name: str
    password: str
    role: UserRole = UserRole.RESEARCHER


class UserUpdate(ACSORootModel):
    display_name: str | None = None
    role: UserRole | None = None
    status: UserStatus | None = None
    profile: dict[str, Any] | None = None


class UserPublic(ACSORootModel):
    """User representation safe to return in API responses (no password hash)."""

    id: str
    email: str
    display_name: str
    role: UserRole
    status: UserStatus


class TokenResponse(ACSORootModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class LoginRequest(ACSORootModel):
    email: str
    password: str
