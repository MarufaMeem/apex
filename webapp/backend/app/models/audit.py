"""Audit event models for the tamper-evident audit trail."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import Field

from app.models.base import IdentifiedModel, ACSORootModel


class AuditEventType(str, Enum):
    # Verification lifecycle
    VERIFICATION_REQUESTED = "verification_requested"
    VERIFICATION_COMPLETED = "verification_completed"
    VERIFICATION_FAILED = "verification_failed"
    VERIFICATION_BLOCKED = "verification_blocked"

    # ZKP events
    ZKP_PROOF_GENERATED = "zkp_proof_generated"
    ZKP_PROOF_VERIFIED = "zkp_proof_verified"
    ZKP_PROOF_REJECTED = "zkp_proof_rejected"
    ZKP_REPLAY_DETECTED = "zkp_replay_detected"

    # Selective disclosure events
    SD_DISCLOSURE_CREATED = "sd_disclosure_created"
    SD_DISCLOSURE_VERIFIED = "sd_disclosure_verified"
    SD_VERIFICATION_FAILED = "sd_verification_failed"

    # Privacy events
    DP_BUDGET_DEDUCTED = "dp_budget_deducted"
    DP_BUDGET_EXHAUSTED = "dp_budget_exhausted"

    # Trust events
    TRUST_SCORE_MUTATED = "trust_score_mutated"
    TRUST_TIER_CHANGED = "trust_tier_changed"

    # Policy events
    POLICY_EVALUATED = "policy_evaluated"
    POLICY_VIOLATION = "policy_violation"

    # Auth events
    USER_LOGIN = "user_login"
    USER_LOGOUT = "user_logout"
    AUTH_FAILURE = "auth_failure"

    # System events
    SYSTEM_STARTUP = "system_startup"
    SYSTEM_CONFIG_CHANGED = "system_config_changed"


class AuditEvent(IdentifiedModel):
    """A single entry in the tamper-evident audit log.

    chain_hash enables offline verification of log integrity.
    Future implementation: hash chain using SHA-256.
    """

    event_type: AuditEventType
    transaction_id: str
    actor_id: str | None = None
    subject_id: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    chain_hash: str = ""
    previous_hash: str = ""

    # Sensitive values are NEVER stored — only keys and counts
    attribute_keys_touched: list[str] = Field(default_factory=list)


class AuditFilter(ACSORootModel):
    """Query parameters for filtering audit log entries."""

    event_type: AuditEventType | None = None
    transaction_id: str | None = None
    actor_id: str | None = None
    subject_id: str | None = None
    from_timestamp: str | None = None
    to_timestamp: str | None = None
    page: int = 1
    page_size: int = 50
