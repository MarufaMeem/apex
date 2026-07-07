"""
ACSO v2 — Privacy budget ledger (BLOCKER 03 resolution).

Tracks cumulative epsilon consumption per subject using sequential
composition (Dwork 2006, Theorem 3.14)::

    total_privacy_loss = Σ εᵢ

The ledger is in-memory and process-scoped; no persistence is required
for this research prototype.
"""

from __future__ import annotations

from acso.core.exceptions import BudgetExhausted
from acso.privacy.types import SubjectBudgetSnapshot


class PrivacyBudgetLedger:
    """
    In-memory sequential privacy budget tracker.

    Parameters
    ----------
    max_budget : float
        Maximum cumulative epsilon permitted per subject.  Defaults to
        ``10.0``.
    """

    def __init__(self, max_budget: float = 10.0) -> None:
        if max_budget <= 0:
            raise ValueError("max_budget must be > 0")
        self._max_budget = max_budget
        self._consumed: dict[str, float] = {}

    @property
    def max_budget(self) -> float:
        """Configured per-subject epsilon ceiling."""
        return self._max_budget

    def consume(self, subject_id: str, epsilon: float) -> None:
        """
        Deduct ``epsilon`` from the subject's remaining budget.

        Raises ``BudgetExhausted`` **before** recording consumption when
        ``consumed + epsilon > max_budget``.

        Parameters
        ----------
        subject_id : str
            Subject identifier whose budget is charged.
        epsilon : float
            Privacy cost of the current operation.  Must be ``> 0``.
        """
        if not subject_id:
            raise ValueError("subject_id must not be empty")
        if epsilon <= 0:
            raise ValueError("epsilon must be > 0")

        current = self.consumed_budget(subject_id)
        projected = current + epsilon
        if projected > self._max_budget:
            raise BudgetExhausted(subject_id, current, self._max_budget)

        self._consumed[subject_id] = projected

    def remaining_budget(self, subject_id: str) -> float:
        """Return unused epsilon budget for ``subject_id``."""
        return self._max_budget - self.consumed_budget(subject_id)

    def remaining(self, subject_id: str, domain: str) -> float:
        """
        Return unused epsilon budget for ``subject_id`` in ``domain``.

        Read-only query added for APEX's Risk-aware Budget Allocator
        (Research Implementation Blueprint, Part 3.3 / Part 5.4,
        Equation 4; Task Plan IU-04, T-004). Does not mutate ledger
        state.

        .. note::
           This ledger currently tracks one global epsilon budget per
           ``subject_id``, not one budget per ``(subject_id, domain)``
           pair: :meth:`consume` has no ``domain`` parameter, and
           ``configs/dp_budgets.yaml``'s per-domain ceilings are not
           wired into this class (a pre-existing repository gap,
           distinct from and unrelated to this method). ``domain`` is
           therefore accepted here — so this method's call signature
           matches what APEX's allocator invokes — but is not yet used
           to scope consumption; the result is identical to
           :meth:`remaining_budget`. Making the ledger genuinely
           domain-aware would require changing :meth:`consume`'s
           signature, which is out of scope for this method and would
           affect every existing caller.

        Parameters
        ----------
        subject_id : str
            Subject identifier whose remaining budget is queried.
        domain : str
            Domain the request concerns. Accepted for signature
            compatibility; not yet used to scope the result (see note
            above).
        """
        if not domain:
            raise ValueError("domain must not be empty")
        return self.remaining_budget(subject_id)

    def consumed_budget(self, subject_id: str) -> float:
        """Return cumulative epsilon consumed by ``subject_id``."""
        return self._consumed.get(subject_id, 0.0)

    def snapshot(self, subject_id: str) -> SubjectBudgetSnapshot:
        """Return a frozen point-in-time budget view for ``subject_id``."""
        consumed = self.consumed_budget(subject_id)
        return SubjectBudgetSnapshot(
            subject_id=subject_id,
            consumed=consumed,
            remaining=self._max_budget - consumed,
            ceiling=self._max_budget,
        )
