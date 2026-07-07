"""
ACSO v2 — Exposure Ledger (APEX Algorithm 3: Exposure Ledger Manager).

Tracks which exact facts about a subject have already been disclosed via
Zero-Knowledge Proof or Selective Disclosure, as a non-numeric, absorbing
set. This is deliberately independent of the Differential Privacy budget
ledger (``acso.privacy.ledger.PrivacyBudgetLedger``): the two states are
never combined into one equation, per the APEX design (Research
Implementation Blueprint, Part 2.2 and Part 5).

A "fact" is any (subject, fact_id) pair, where ``fact_id`` identifies
either an attribute name (Selective Disclosure / PLAIN) or a predicate
outcome (Zero-Knowledge Proof). Once a fact is recorded it is never
removed for the lifetime of the process — this is an absorbing state,
matching Equation 5-6 of the blueprint.
"""

from __future__ import annotations

from acso.message.format import SecurityMode


class ExposureLedgerManager:
    """
    In-memory, per-subject absorbing set of exactly-disclosed facts.

    This ledger is intentionally non-numeric: it never assigns a
    privacy-loss value to a disclosed fact, and it is never read
    alongside a Differential Privacy epsilon value in the same
    computation (blueprint Part 2.2, Part 5.6).
    """

    def __init__(self) -> None:
        self._facts: dict[str, set[str]] = {}

    def add_fact(self, subject_id: str, fact_id: str) -> None:
        """
        Record ``fact_id`` as exactly disclosed for ``subject_id``.

        Idempotent: adding an already-recorded fact has no effect
        beyond the no-op it already is (set semantics).

        Parameters
        ----------
        subject_id : str
            Subject the disclosed fact is about.
        fact_id : str
            Identifier of the disclosed fact, e.g. ``"attr:diagnosis"``
            or ``"pred:eligible_for_claim:true"``.
        """
        if not subject_id:
            raise ValueError("subject_id must not be empty")
        if not fact_id:
            raise ValueError("fact_id must not be empty")

        self._facts.setdefault(subject_id, set()).add(fact_id)

    def contains_fact(self, subject_id: str, fact_id: str) -> bool:
        """Return whether ``fact_id`` is already recorded for ``subject_id``."""
        if not subject_id:
            raise ValueError("subject_id must not be empty")
        if not fact_id:
            raise ValueError("fact_id must not be empty")

        return fact_id in self._facts.get(subject_id, set())

    def facts_for_subject(self, subject_id: str) -> set[str]:
        """
        Return a copy of the set of facts recorded for ``subject_id``.

        A copy is returned so callers cannot mutate ledger state through
        the returned set.
        """
        if not subject_id:
            raise ValueError("subject_id must not be empty")

        return set(self._facts.get(subject_id, set()))

    def check(
        self,
        candidate_mode: SecurityMode,
        subject_id: str,
        fact_id: str,
    ) -> tuple[bool, str]:
        """
        Evaluate state feasibility for ``candidate_mode`` and update the
        ledger as a side effect, per Algorithm 3.

        Parameters
        ----------
        candidate_mode : SecurityMode
            The mode under consideration for this request.
        subject_id : str
            Subject the request concerns.
        fact_id : str
            Identifier of the fact this request would disclose or noise.

        Returns
        -------
        tuple[bool, str]
            ``(feasible, rationale)``. ``rationale`` is one of
            ``"already_exactly_known"``, ``"known_redundant"``,
            ``"newly_disclosed"``, or ``"not_applicable"``.

        Notes
        -----
        - ``candidate_mode == DP`` against an already-known fact is
          infeasible: noising an exactly-known value provides no
          protection (blueprint Section 1.2, Equation 5).
        - ``candidate_mode`` in ``{SD, ZKP}`` always succeeds; a novel
          fact is recorded (absorbing-state transition), a known fact
          is treated as a redundant, zero-marginal-exposure disclosure.
        - ``candidate_mode`` in ``{PLAIN, BLOCKED}`` is unaffected by
          this check and is always feasible.
        """
        if not subject_id:
            raise ValueError("subject_id must not be empty")
        if not fact_id:
            raise ValueError("fact_id must not be empty")

        known = self.contains_fact(subject_id, fact_id)

        if candidate_mode == SecurityMode.DP and known:
            return False, "already_exactly_known"

        if candidate_mode in (SecurityMode.SD, SecurityMode.ZKP):
            if not known:
                self.add_fact(subject_id, fact_id)
                return True, "newly_disclosed"
            return True, "known_redundant"

        return True, "not_applicable"
