"""
ACSO v2 — Differential privacy type definitions.

Data-only frozen dataclasses for mechanism parameters and budget snapshots.
Imported by mechanisms.py, ledger.py, and DP test modules.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LaplaceMechanismConfig:
    """Validated parameters for a Laplace noise application."""

    sensitivity: float
    epsilon: float

    def __post_init__(self) -> None:
        if self.epsilon <= 0:
            raise ValueError("epsilon must be > 0")
        if self.sensitivity < 0:
            raise ValueError("sensitivity must be >= 0")


@dataclass(frozen=True)
class GaussianMechanismConfig:
    """Validated parameters for a Gaussian noise application."""

    sensitivity: float
    epsilon: float
    delta: float

    def __post_init__(self) -> None:
        if self.epsilon <= 0:
            raise ValueError("epsilon must be > 0")
        if not (0.0 < self.delta < 1.0):
            raise ValueError("delta must be in (0, 1)")
        if self.sensitivity < 0:
            raise ValueError("sensitivity must be >= 0")


@dataclass(frozen=True)
class SubjectBudgetSnapshot:
    """Point-in-time privacy budget state for one subject."""

    subject_id: str
    consumed: float
    remaining: float
    ceiling: float

    def __post_init__(self) -> None:
        if not self.subject_id:
            raise ValueError("subject_id must not be empty")
        if self.ceiling <= 0:
            raise ValueError("ceiling must be > 0")
        if self.consumed < 0:
            raise ValueError("consumed must be >= 0")
        if self.remaining < 0:
            raise ValueError("remaining must be >= 0")
