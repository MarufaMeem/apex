"""Abstract interfaces for the Differential Privacy subsystem.

Concrete implementation will live in acso/privacy/.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class DPMechanismInterface(ABC):
    """Interface for a single DP mechanism."""

    @abstractmethod
    def apply(self, value: Any, epsilon: float) -> Any:
        """Apply the mechanism to a value with the given epsilon."""


class PrivacyBudgetLedgerInterface(ABC):
    """Interface for tracking cumulative epsilon consumption."""

    @abstractmethod
    def total_consumed(self, subject_id: str) -> float:
        """Return Σεᵢ for subject — sequential composition."""

    @abstractmethod
    def deduct(self, subject_id: str, transaction_epsilon: float, tx_id: str) -> None:
        """Deduct epsilon from the subject's budget.  Raises BudgetExhausted."""

    @abstractmethod
    def remaining(self, subject_id: str) -> float:
        """Return ceiling - Σεᵢ."""


class PrivacySanitizerInterface(ABC):
    """Interface for sanitizing a data payload using DP."""

    @abstractmethod
    def sanitize(
        self,
        data: dict[str, Any],
        subject_id: str,
        transaction_id: str,
    ) -> dict[str, Any]:
        """Return sanitized data; side-effect: deducts from budget ledger."""


class PrivacyServiceStub(PrivacySanitizerInterface, PrivacyBudgetLedgerInterface):
    """Stub — raises NotImplementedYetError until Phase 2 is complete."""

    def sanitize(self, data: dict[str, Any], subject_id: str, transaction_id: str) -> dict[str, Any]:
        from app.core.exceptions import NotImplementedYetError
        raise NotImplementedYetError("Differential privacy sanitization")

    def total_consumed(self, subject_id: str) -> float:
        return 0.0  # Safe default — no budget consumed

    def deduct(self, subject_id: str, transaction_epsilon: float, tx_id: str) -> None:
        from app.core.exceptions import NotImplementedYetError
        raise NotImplementedYetError("DP budget deduction")

    def remaining(self, subject_id: str) -> float:
        from app.core.config import get_settings
        return get_settings().dp_global_epsilon_ceiling
