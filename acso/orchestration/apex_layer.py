"""
ACSO v2 — APEX Adaptive Privacy Controller.

Implements the Research Implementation Blueprint's Algorithm 1 (Adaptive
Privacy Controller), Algorithm 9 (Conflict Resolution), and Algorithm 10
(Recovery Logic). This is the future pipeline stage 6, inserted between
strategy selection and policy evaluation (Blueprint Part 3.1) — wiring
this controller into
``acso.orchestration.pipeline.SecurityOrchestrator`` is IU-07's
responsibility, not this module's; nothing here is called by the
pipeline yet.

Deviations from the Blueprint's illustrative pseudocode
---------------------------------------------------------
Resolved here because each has exactly one backward-compatible option
(``decide()`` is a brand-new method with no existing callers, so
nothing is broken by these additions):

- The Blueprint's Algorithm 1 catches ``APEXStateError``, a class that
  does not exist anywhere in this repository and was never defined by
  IU-01 or IU-05. Those units actually raise plain ``ValueError``
  (empty identifiers, out-of-range risk_score) and ``KeyError``
  (unknown trust tier) — see ``acso/privacy/exposure_state.py`` and
  ``acso/privacy/adaptive_allocation.py``. Recovery Logic here catches
  those concrete types instead of inventing a new exception class.
- Algorithm 10's Recovery Logic calls Audit Logging (Algorithm 7) with
  a transaction_id, but the Blueprint's stated Inputs list for
  ``decide()`` does not include one. ``decide()`` gains a
  ``transaction_id`` parameter to make this possible.
- Audit Logging is invoked only from the failure path (Recovery
  Logic), exactly as Algorithm 1's own pseudocode shows; the two
  success return paths do not write an audit entry themselves.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from acso.audit.engine import AuditEngine
from acso.message.format import SecurityMode
from acso.orchestration.risk_analyzer import RiskAssessment
from acso.orchestration.trust_engine import TrustAssessment
from acso.privacy.adaptive_allocation import RiskAwareBudgetAllocator
from acso.privacy.exposure_state import ExposureLedgerManager


@dataclass(frozen=True)
class APEXDecision:
    """
    Immutable outcome of one ``APEXController.decide()`` call.

    Attributes
    ----------
    mode : SecurityMode
        Final security mode (possibly downgraded from the candidate
        mode strategy selection produced).
    epsilon : float | None
        Allocated DP epsilon; set only when ``mode == SecurityMode.DP``.
    rationale : str
        One of ``"not_applicable"``, ``"newly_disclosed"``,
        ``"known_redundant"``, ``"allocated"``, ``"state_infeasible"``,
        ``"budget_infeasible"``, ``"policy_forbidden"``, or
        ``"apex_internal_error: <detail>"``.
    """

    mode: SecurityMode
    epsilon: float | None
    rationale: str


def _resolve_conflict(reason_code: str) -> APEXDecision:
    """
    Algorithm 9 (Conflict Resolution): deterministic precedence
    policy > state > budget (Blueprint Part 5.15's Corollary).

    Only ``"state_infeasible"`` and ``"budget_infeasible"`` are ever
    reached from ``APEXController.decide()`` in this repository, since
    policy evaluation (the existing, unmodified ``PolicyEngine``) is
    its own pipeline stage and does not call into this function.
    ``"policy_forbidden"`` is included for completeness, matching the
    Blueprint's full three-branch precedence table.
    """
    if reason_code == "policy_forbidden":
        return APEXDecision(SecurityMode.BLOCKED, None, "policy_forbidden")
    if reason_code == "state_infeasible":
        return APEXDecision(SecurityMode.BLOCKED, None, "state_infeasible")
    if reason_code == "budget_infeasible":
        return APEXDecision(SecurityMode.BLOCKED, None, "budget_infeasible")
    raise ValueError(f"Unknown reason_code: {reason_code!r}")


class APEXController:
    """
    Adaptive Privacy Controller (Algorithm 1).

    Parameters
    ----------
    exposure_ledger : ExposureLedgerManager
        Non-numeric Exposure Ledger (Algorithm 3, IU-01).
    budget_allocator : RiskAwareBudgetAllocator
        Adaptive DP epsilon allocator (Algorithms 5-6, IU-05).
    audit_engine : AuditEngine
        Existing, unmodified audit trail. Used only by Recovery Logic
        to record internal failures (Algorithm 10) — the success paths
        below do not write an audit entry themselves.
    """

    def __init__(
        self,
        exposure_ledger: ExposureLedgerManager,
        budget_allocator: RiskAwareBudgetAllocator,
        audit_engine: AuditEngine,
    ) -> None:
        self._exposure_ledger = exposure_ledger
        self._budget_allocator = budget_allocator
        self._audit_engine = audit_engine

    def decide(
        self,
        candidate_mode: SecurityMode,
        risk_assessment: RiskAssessment,
        trust_assessment: TrustAssessment,
        subject_id: str,
        domain: str,
        fact_id: str,
        transaction_id: str,
    ) -> APEXDecision:
        """
        Determine the final security mode and (if DP) allocated
        epsilon for one request (Algorithm 1).

        Parameters
        ----------
        candidate_mode : SecurityMode
            The mode produced by the existing, unmodified
            ``StrategySelector``.
        risk_assessment : RiskAssessment
            From the existing, unmodified ``RiskAnalyzer``.
        trust_assessment : TrustAssessment
            From the existing, unmodified ``TrustEngine``.
        subject_id : str
            Subject the request concerns.
        domain : str
            Domain the request concerns.
        fact_id : str
            Identifier of the fact this request would disclose or
            noise (see ``ExposureLedgerManager.check()``).
        transaction_id : str
            Used only if Recovery Logic must record an internal
            failure; not otherwise consumed on the success paths.

        Returns
        -------
        APEXDecision
            Never raises: any exception from the Exposure Ledger or
            the budget allocator is caught and converted into a safe,
            audited ``BLOCKED`` decision (Algorithm 10).
        """
        try:
            feasible, rationale = self._exposure_ledger.check(
                candidate_mode, subject_id, fact_id
            )
            if not feasible:
                return _resolve_conflict("state_infeasible")

            if candidate_mode != SecurityMode.DP:
                return APEXDecision(candidate_mode, None, rationale)

            epsilon = self._budget_allocator.allocate(
                subject_id,
                domain,
                risk_assessment.risk_score,
                trust_assessment.trust_tier,
            )
            if epsilon is None:
                return _resolve_conflict("budget_infeasible")

            return APEXDecision(SecurityMode.DP, epsilon, "allocated")

        except (ValueError, KeyError) as exc:
            return self._on_failure(exc, subject_id, transaction_id)

    def _on_failure(
        self,
        error: Exception,
        subject_id: str,
        transaction_id: str,
    ) -> APEXDecision:
        """
        Algorithm 10 (Recovery Logic): fail closed, always audited.

        Never re-raises; always returns a ``BLOCKED`` decision so no
        exception from this controller's own dependencies can reach
        the pipeline unhandled.
        """
        description = f"apex_internal_error: {error}"
        self._audit_engine.append(
            transaction_id=transaction_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            stage="apex_control",
            actor=subject_id,
            event_type="orchestration",
            description=description,
            security_mode=SecurityMode.BLOCKED.value,
        )
        return APEXDecision(SecurityMode.BLOCKED, None, "apex_internal_error")
