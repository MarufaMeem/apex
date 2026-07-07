"""Shared utility functions."""

from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timezone


def new_transaction_id() -> str:
    return f"tx-{secrets.token_hex(8)}"


def new_uuid() -> str:
    return str(uuid.uuid4())


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def mask_sensitive(value: str, visible_chars: int = 4) -> str:
    """Return a masked version of a sensitive string for display."""
    if len(value) <= visible_chars:
        return "*" * len(value)
    return value[:visible_chars] + "*" * (len(value) - visible_chars)
