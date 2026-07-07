"""
ACSO v2 — Audit types.
"""

from __future__ import annotations

import dataclasses
from datetime import datetime


@dataclasses.dataclass(frozen=True)
class AuditRecord:
    """An immutable, hash-chained audit record."""
    record_id: str
    transaction_id: str
    timestamp: str
    stage: str
    actor: str
    event_type: str
    description: str
    security_mode: str
    risk_score: int | None
    trust_tier: str
    policy_name: str
    previous_hash: str
    record_hash: str


@dataclasses.dataclass(frozen=True)
class AuditVerificationResult:
    """Result of verifying an audit chain."""
    valid: bool
    failed_index: int | None
    reason: str | None
