"""
ACSO v2 — APEX adaptive DP epsilon allocation.

Implements the Research Implementation Blueprint's Algorithm 5
(Risk-aware Budget Allocator), Algorithm 6 (Trust-aware Decision
Engine), and the horizon estimator used by Algorithm 5, Equations 7-11.

This module operates entirely within the standard Differential Privacy
framework: it reads remaining epsilon budget from
``acso.privacy.ledger.PrivacyBudgetLedger`` (via the read-only
``remaining()`` query added for APEX) and allocates epsilon for one
request. It never reads or references the Exposure Ledger
(``acso.privacy.exposure_state``) and never combines a DP quantity with
any other kind of leakage measure (Blueprint Part 2.2, Part 5).

Repository note on domain scoping
----------------------------------
``PrivacyBudgetLedger`` currently tracks one global epsilon budget per
subject, not one budget per ``(subject_id, domain)`` pair (see the
docstring on ``PrivacyBudgetLedger.remaining()``). ``AuditRecord``
(``acso.audit.types``) likewise has no ``domain`` field, so historical
DP-mode request counts cannot be filtered by domain either. Both
functions in this module therefore treat ``domain`` as significant only
where the repository actually has domain-scoped data to offer —
``configs/apex_control.yaml``'s per-domain ``horizons``/``kappa`` — and
otherwise count and allocate per-subject, globally. This is the
smallest change consistent with the already-resolved ledger behaviour;
filtering by domain against a domain-blind pool would *understate* true
demand on that pool and weaken, not strengthen, Theorem 1's practical
safety property.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from acso.audit.engine import AuditEngine
from acso.privacy.ledger import PrivacyBudgetLedger

if TYPE_CHECKING:
    # Deferred: acso.orchestration's package __init__ eagerly imports
    # pipeline.py, which imports acso.crypto.zkp.protocol, which imports
    # acso.privacy.randomness — a real import-time cycle back into this
    # package. PolicyLoader is used here only as a type annotation
    # (never constructed), and `from __future__ import annotations`
    # already makes annotations lazy strings, so this import is safe to
    # skip entirely at runtime. Matches the existing function-local
    # deferred-import pattern already used elsewhere in this repository
    # (e.g. webapp/backend/app/services/zkp_service.py) for the same
    # reason.
    from acso.orchestration.policy_loader import PolicyLoader


class TrustAwareDecisionEngine:
    """
    Supplies the trust-tier reserve-factor multiplier used by
    ``RiskAwareBudgetAllocator`` (Algorithm 6, Equation 8).

    Parameters
    ----------
    policy_loader : PolicyLoader
        Source for ``configs/apex_control.yaml``'s ``reserve_factors``.
    """

    def __init__(self, policy_loader: PolicyLoader) -> None:
        self._policy_loader = policy_loader

    def reserve_factor(self, trust_tier: str) -> float:
        """
        Return the configured reserve-factor multiplier for ``trust_tier``.

        Parameters
        ----------
        trust_tier : str
            One of the five existing trust tier names (``TrustEngine``
            is the sole source of truth for which tiers exist).

        Raises
        ------
        KeyError
            If ``trust_tier`` is not one of the five configured tiers.
            This should never occur in practice since ``trust_tier``
            always originates from the existing, unmodified
            ``TrustEngine``; the caller's Recovery Logic (Algorithm 10)
            is responsible for handling this if it ever does.
        """
        return self._policy_loader.apex_control().reserve_factors[trust_tier]


def estimate_horizon(
    subject_id: str,
    domain: str,
    audit_engine: AuditEngine,
    policy_loader: PolicyLoader,
) -> int:
    """
    Estimate N_rem(s,d), the expected number of further DP-mode requests
    for ``subject_id`` within the configured horizon.

    Counts prior DP-mode audit records for ``subject_id`` (``actor``
    field) across the entire audit trail — not filtered by ``domain``,
    since ``AuditRecord`` has no domain field (see module docstring).
    Falls back to the configured default ``horizons[domain]`` when no
    history exists, and caps the estimate at that default so a past
    burst of requests cannot force overly conservative allocation.

    Parameters
    ----------
    subject_id : str
        Subject whose historical DP-mode request count is estimated.
    domain : str
        Domain used only to select the configured default horizon
        ``horizons[domain]``.
    audit_engine : AuditEngine
        Existing, unmodified audit trail to read from (read-only).
    policy_loader : PolicyLoader
        Source for ``configs/apex_control.yaml``'s ``horizons``.

    Returns
    -------
    int
        Estimated remaining DP-mode request count, always ``>= 1``.
    """
    if not subject_id:
        raise ValueError("subject_id must not be empty")
    if not domain:
        raise ValueError("domain must not be empty")

    default_horizon = policy_loader.apex_control().horizons[domain]

    past_dp_requests = sum(
        1
        for record in audit_engine.records()
        if record.actor == subject_id and record.security_mode == "DP"
    )

    if past_dp_requests == 0:
        return default_horizon
    return min(default_horizon, past_dp_requests)


def _risk_discount(risk_score: int, policy_loader: PolicyLoader) -> float:
    """Equation 7: ``risk_discount(rho) = 1 - (rho/100) * risk_discount_max``."""
    if not (0 <= risk_score <= 100):
        raise ValueError("risk_score must be in [0, 100]")

    risk_discount_max = policy_loader.apex_control().risk_discount_max
    return 1.0 - (risk_score / 100.0) * risk_discount_max


class RiskAwareBudgetAllocator:
    """
    Allocates DP epsilon for one request from remaining budget, an
    estimated horizon, a risk-based discount, and a trust-based reserve
    factor (Algorithm 5, Equations 7, 9-11).

    Parameters
    ----------
    ledger : PrivacyBudgetLedger
        Existing, unmodified budget ledger; only its read-only
        ``remaining()`` query is used (never ``consume()`` — budget
        deduction remains the pipeline's own responsibility, unchanged).
    policy_loader : PolicyLoader
        Source for ``configs/apex_control.yaml``.
    audit_engine : AuditEngine
        Existing, unmodified audit trail, read-only, used by the
        horizon estimator.
    trust_engine : TrustAwareDecisionEngine
        Supplies the reserve-factor multiplier for Equation 9.
    """

    def __init__(
        self,
        ledger: PrivacyBudgetLedger,
        policy_loader: PolicyLoader,
        audit_engine: AuditEngine,
        trust_engine: TrustAwareDecisionEngine,
    ) -> None:
        self._ledger = ledger
        self._policy_loader = policy_loader
        self._audit_engine = audit_engine
        self._trust_engine = trust_engine

    def allocate(
        self,
        subject_id: str,
        domain: str,
        risk_score: int,
        trust_tier: str,
    ) -> float | None:
        """
        Allocate epsilon for one DP-mode request.

        Parameters
        ----------
        subject_id : str
            Subject the request concerns.
        domain : str
            Domain the request concerns.
        risk_score : int
            Risk score in ``[0, 100]`` from the existing, unmodified
            ``RiskAnalyzer``.
        trust_tier : str
            Trust tier from the existing, unmodified ``TrustEngine``.

        Returns
        -------
        float | None
            The allocated epsilon, or ``None`` if even the minimum
            allocation would exceed remaining budget (budget
            infeasibility — the caller's Conflict Resolution, Algorithm
            9, is responsible for routing this to ``BLOCKED``).
        """
        if not subject_id:
            raise ValueError("subject_id must not be empty")
        if not domain:
            raise ValueError("domain must not be empty")

        remaining_budget = self._ledger.remaining(subject_id, domain)
        if remaining_budget <= 0:
            return None

        allocation_rule = self._policy_loader.apex_control().allocation_rule
        if allocation_rule == "geometric_decay":
            base = self._geometric_decay_base(subject_id, domain, remaining_budget)
        else:
            base = self._equal_division_base(
                subject_id, domain, remaining_budget, trust_tier
            )

        discount = _risk_discount(risk_score, self._policy_loader)
        epsilon = base * discount
        if epsilon <= 0:
            return None

        return min(epsilon, remaining_budget)

    def _equal_division_base(
        self,
        subject_id: str,
        domain: str,
        remaining_budget: float,
        trust_tier: str,
    ) -> float:
        """Equation 9: ``epsilon*_equal = B(s,d) / max(1, N_rem(s,d) * reserve(t))``."""
        horizon = estimate_horizon(
            subject_id, domain, self._audit_engine, self._policy_loader
        )
        reserve = self._trust_engine.reserve_factor(trust_tier)
        return remaining_budget / max(1.0, horizon * reserve)

    def _geometric_decay_base(
        self,
        subject_id: str,
        domain: str,
        remaining_budget: float,
    ) -> float:
        """
        Equation 11: ``epsilon*_geo = B(s,d) * (1 - gamma) /
        (1 - gamma^(N_rem(s,d)+1))``.

        Implemented literally as written in the Blueprint: unlike
        ``_equal_division_base``, this does not fold the trust-tier
        reserve factor into the horizon term, since Equation 11 does
        not specify one. This asymmetry is intentional — it reflects
        exactly what the Blueprint states rather than an invented
        composition rule.
        """
        horizon = estimate_horizon(
            subject_id, domain, self._audit_engine, self._policy_loader
        )
        gamma = self._policy_loader.apex_control().gamma
        return (
            remaining_budget
            * (1.0 - gamma)
            / (1.0 - gamma ** (horizon + 1))
        )
