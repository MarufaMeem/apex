"""Shared base types and mixins for all ACSO data models."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_uuid() -> str:
    return str(uuid.uuid4())


class ACSORootModel(BaseModel):
    """Base model for all ACSO API models.

    - Forbids extra fields to catch accidental attribute leaks.
    - Uses alias generation for consistent camelCase JSON keys.
    - Validates on assignment so mutation is type-safe.
    """

    model_config = ConfigDict(
        populate_by_name=True,
        validate_assignment=True,
        extra="forbid",
        json_encoders={datetime: lambda v: v.isoformat()},
    )


class TimestampedModel(ACSORootModel):
    """Model with automatic created_at / updated_at timestamps."""

    created_at: datetime = Field(default_factory=_utcnow)
    updated_at: datetime = Field(default_factory=_utcnow)


class IdentifiedModel(TimestampedModel):
    """Model with a UUID primary key."""

    id: str = Field(default_factory=_new_uuid)


class APIResponse(ACSORootModel):
    """Standard envelope for all API responses."""

    success: bool
    data: Any = None
    error: str | None = None
    error_code: str | None = None

    @classmethod
    def ok(cls, data: Any = None) -> "APIResponse":
        return cls(success=True, data=data)

    @classmethod
    def fail(cls, error: str, error_code: str = "ERROR") -> "APIResponse":
        return cls(success=False, error=error, error_code=error_code)


class PaginatedResponse(ACSORootModel):
    """Standard envelope for paginated list responses."""

    items: list[Any]
    total: int
    page: int
    page_size: int
    has_next: bool
