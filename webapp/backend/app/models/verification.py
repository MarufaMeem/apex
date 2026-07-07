"""Verification request and result models."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import Field

from app.models.base import IdentifiedModel, ACSORootModel


class VerificationMode(str, Enum):
    ZKP = "ZKP"
    SELECTIVE_DISCLOSURE = "SD"
    DIFFERENTIAL_PRIVACY = "DP"
    PLAIN = "PLAIN"
    BLOCKED = "BLOCKED"


class VerificationStatus(str, Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    BLOCKED = "blocked"


class RiskLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    MINIMAL = "MINIMAL"


class VerificationRequest(IdentifiedModel):
    """A request from one agent to verify a claim about another."""

    requester_id: str
    target_id: str
    task: str
    domain: str
    context: dict[str, Any] = Field(default_factory=dict)
    status: VerificationStatus = VerificationStatus.PENDING
    mode: VerificationMode | None = None
    risk_level: RiskLevel | None = None
    transaction_id: str = ""


class VerificationResult(IdentifiedModel):
    """Result of a completed verification request."""

    request_id: str
    mode: VerificationMode
    verified: bool
    risk_level: RiskLevel
    trust_tier: str
    proof_summary: dict[str, Any] = Field(default_factory=dict)
    raw_data_exposed: bool = False
    processing_time_ms: float = 0.0


class VerificationRequestCreate(ACSORootModel):
    requester_id: str
    target_id: str
    task: str
    domain: str
    context: dict[str, Any] = Field(default_factory=dict)


class VerificationProcessResult(ACSORootModel):
    transaction_id: str
    security_mode: str
    risk_level: str
    risk_score: int
    trust_tier: str
    allowed: bool
    timestamp: str
    nonce: str
    integrity_verified: bool
    audit_chain_valid: bool
    proof_present: bool

