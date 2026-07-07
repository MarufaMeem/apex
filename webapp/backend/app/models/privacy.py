"""Differential privacy budget and mechanism models."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import Field

from app.models.base import IdentifiedModel, ACSORootModel


class DPMechanism(str, Enum):
    LAPLACE = "laplace"
    RANDOMIZED_RESPONSE = "randomized_response"
    EXPONENTIAL = "exponential"
    GEOMETRIC = "geometric"
    REDACT = "redact"


class BudgetEntry(IdentifiedModel):
    """A single epsilon deduction from a subject's privacy budget."""

    subject_id: str
    transaction_id: str
    epsilon_consumed: float
    mechanism: DPMechanism
    field_count: int = 0
    timestamp_iso: str = ""


class PrivacyBudget(IdentifiedModel):
    """Cumulative privacy budget state for a subject.

    total_consumed = Σεᵢ  (sequential composition — Dwork 2006 Theorem 3.14)
    """

    subject_id: str
    total_consumed: float = 0.0
    ceiling: float = 10.0
    entry_count: int = 0
    last_transaction_id: str | None = None

    @property
    def remaining(self) -> float:
        return max(0.0, self.ceiling - self.total_consumed)

    @property
    def utilisation_pct(self) -> float:
        return (self.total_consumed / self.ceiling) * 100 if self.ceiling > 0 else 100.0


class FieldPolicy(ACSORootModel):
    """DP policy for a single data field, loaded from epsilon_config.yaml."""

    field_name: str
    mechanism: DPMechanism
    epsilon: float = 1.0
    sensitivity: float = 1.0
    clip_range: list[float] | None = None
    candidates: list[str] | None = None


class PrivacySanitizationResult(ACSORootModel):
    """Result of applying DP mechanisms to a data payload."""

    transaction_id: str
    subject_id: str
    fields_sanitized: list[str]
    fields_redacted: list[str]
    fields_dropped: list[str]
    total_epsilon_consumed: float
    mechanism_log: list[dict[str, Any]] = Field(default_factory=list)
