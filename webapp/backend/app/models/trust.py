"""Trust score and tier models."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import Field

from app.models.base import IdentifiedModel, ACSORootModel


class TrustTier(str, Enum):
    VERIFIED = "VERIFIED"
    ESTABLISHED = "ESTABLISHED"
    PROVISIONAL = "PROVISIONAL"
    RESTRICTED = "RESTRICTED"
    UNTRUSTED = "UNTRUSTED"


_TIER_THRESHOLDS: dict[TrustTier, float] = {
    TrustTier.VERIFIED: 0.85,
    TrustTier.ESTABLISHED: 0.65,
    TrustTier.PROVISIONAL: 0.40,
    TrustTier.RESTRICTED: 0.20,
    TrustTier.UNTRUSTED: 0.0,
}


def score_to_tier(score: float) -> TrustTier:
    """Map a numeric score [0.0, 1.0] to a TrustTier."""
    for tier, threshold in _TIER_THRESHOLDS.items():
        if score >= threshold:
            return tier
    return TrustTier.UNTRUSTED


class TrustScore(IdentifiedModel):
    """Trust score record for a registered agent."""

    agent_id: str
    numeric_score: float = 0.40
    tier: TrustTier = TrustTier.PROVISIONAL
    interaction_count: int = 0
    last_mutation_event: str | None = None
    score_history: list[dict[str, Any]] = Field(default_factory=list)

    def model_post_init(self, __context: Any) -> None:
        self.tier = score_to_tier(self.numeric_score)


class TrustMutationEvent(str, Enum):
    PROOF_VERIFIED = "proof_verified"
    PROOF_FAILED = "proof_failed"
    POLICY_VIOLATION = "policy_violation"
    ANOMALY_DETECTED = "anomaly_detected"
    MANUAL_ADJUSTMENT = "manual_adjustment"
    TIME_DECAY = "time_decay"


class TrustMutation(ACSORootModel):
    """Record of a single trust score change."""

    agent_id: str
    event: TrustMutationEvent
    delta: float
    reason: str = ""
    transaction_id: str | None = None
