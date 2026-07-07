"""Privacy budget and DP service — wired to the production acso privacy subsystems."""

from __future__ import annotations

from app.core.logging import get_logger
from app.models.privacy import PrivacyBudget

_log = get_logger("services.privacy")


def _get_ledger():
    from app.services.verification_service import get_privacy_ledger
    return get_privacy_ledger()


def _get_dp_mechanism():
    from app.services.verification_service import get_orchestrator
    return get_orchestrator()._dp_mechanism


def _get_exposure_ledger():
    """
    IU-11: the same shared ExposureLedgerManager instance the
    pipeline's APEXController owns (Stage 5b, IU-07) and sd_service.py
    already writes to (IU-10) -- not a new, second ledger. No public
    accessor exists at either level (SecurityOrchestrator._apex_controller,
    APEXController._exposure_ledger), matching this file's existing
    precedent (_get_dp_mechanism() above reaches a private attribute
    the same way, since none is exposed for it either).
    """
    from app.services.verification_service import get_orchestrator
    return get_orchestrator()._apex_controller._exposure_ledger


def _get_acso_audit_engine():
    """
    IU-11: the acso-level AuditEngine (acso.audit.engine.AuditEngine),
    distinct from the webapp-level app.audit.engine one IU-08 uses.
    This is the engine IU-07's pipeline wiring actually writes APEX
    decision records to (stages "stage-5b-apex_control" and
    "apex_control"); the webapp-level engine has no such records at
    all. No public getter exists for it in verification_service.py
    (only get_orchestrator(), get_privacy_ledger(), get_policy_loader()
    are exported), so this reaches the same private attribute
    verification_service.py itself already uses internally
    (_audit_engine.verify() in VerificationService.process()).
    """
    from app.services.verification_service import get_orchestrator
    return get_orchestrator()._audit_engine


class PrivacyService:
    def get_budget(self, subject_id: str) -> PrivacyBudget:
        ledger = _get_ledger()
        snap = ledger.snapshot(subject_id)
        return PrivacyBudget(
            subject_id=snap.subject_id,
            total_consumed=snap.consumed,
            ceiling=snap.ceiling,
            entry_count=0,
        )

    def list_budgets(self) -> list[PrivacyBudget]:
        ledger = _get_ledger()
        return [
            PrivacyBudget(
                subject_id=subject_id,
                total_consumed=consumed,
                ceiling=ledger.max_budget,
                entry_count=0,
            )
            for subject_id, consumed in ledger._consumed.items()
        ]

    def remaining_budget(self, subject_id: str) -> float:
        return _get_ledger().remaining_budget(subject_id)

    def sanitize(
        self,
        data: dict,
        subject_id: str,
        transaction_id: str,
    ) -> dict:
        """
        Sanitize numeric fields in ``data`` via Differential Privacy.

        Queries the subject's remaining budget via
        ``PrivacyBudgetLedger.remaining_budget(subject_id)`` (an
        existing, canonical, domain-free method -- see
        acso/privacy/ledger.py:67-69 -- not the newer
        ``remaining(subject_id, domain)`` added for APEX in IU-04,
        which exists only to match the call signature APEX's allocator
        uses at pipeline call sites that do have a domain) to size
        epsilon to whatever budget actually remains, rather than always
        requesting a fixed 1.0-per-field constant and failing outright
        if that fixed amount does not fit.

        Scope note (IU-08): this endpoint's request contract has no
        domain, task, or agent-identity anywhere in its call chain --
        confirmed by reading webapp/backend/app/api/routes/privacy.py's
        ``sanitize_data`` route handler (accepts only ``data``,
        ``subject_id``, ``transaction_id`` from the request body), this
        method's own signature, and this subsystem's abstract contract
        in webapp/backend/app/privacy/interfaces.py's
        ``PrivacySanitizerInterface.sanitize()`` (all three independently
        define the same 3-parameter shape). The full APEX
        ``RiskAwareBudgetAllocator.allocate()`` (acso/privacy/
        adaptive_allocation.py) and ``APEXController.decide()``
        (acso/orchestration/apex_layer.py) both require
        ``risk_score``/``trust_tier`` as hard, non-optional parameters,
        so neither can be invoked here without either fabricating
        risk/trust signals or changing this endpoint's public contract
        -- this method therefore reuses only the ledger's existing
        remaining-budget query and applies no risk- or trust-based
        adjustment, and introduces no domain value of any kind, real or
        placeholder.

        Exactly one allocation, one ``ledger.consume()`` call, and one
        audit event are made per request that actually applies DP (i.e.
        contains at least one numeric field and has remaining budget).
        The audit event is written via the existing, public
        ``app.audit.engine.get_audit_engine()`` accessor (already
        imported and used by ``VerificationService.create_request()``
        in this same package) using its ``.record()`` method and the
        existing ``AuditEventType.DP_BUDGET_DEDUCTED`` enum value
        (webapp/backend/app/models/audit.py, "Privacy events" section)
        -- both pre-existing infrastructure, not new audit machinery.
        This is a deliberately different choice from the acso-level
        ``acso.audit.engine.AuditEngine.append()`` API IU-06/IU-07 use
        for pipeline-internal stages: that engine has no public
        accessor from this module (only reachable via a private
        instance attribute, ``get_orchestrator()._audit_engine``, with
        no dedicated getter), whereas the webapp-level engine used here
        already has one and is already the established pattern for
        webapp-service-level events distinct from pipeline stages.

        No policy evaluation occurs -- this endpoint does not construct
        an ``AgentRequest`` or call ``PolicyEngine``, matching its
        existing, unchanged scope. A request with no numeric fields, or
        one that raises ``BudgetExhausted`` before any consumption
        occurs, performs zero allocations, zero consumptions, and
        writes no audit record, keeping all three invariants consistent
        with each other.
        """
        from acso.core.exceptions import BudgetExhausted
        from app.audit.engine import get_audit_engine
        from app.models.audit import AuditEventType

        ledger = _get_ledger()
        mechanism = _get_dp_mechanism()

        numeric_keys = [k for k, v in data.items() if isinstance(v, (int, float)) and not isinstance(v, bool)]
        if not numeric_keys:
            return dict(data)

        remaining = ledger.remaining_budget(subject_id)
        if remaining <= 0:
            raise BudgetExhausted(subject_id, ledger.consumed_budget(subject_id), ledger.max_budget)

        # Adaptive: use the same 1.0-per-field baseline as before when
        # the remaining budget supports it, otherwise scale down to fit
        # exactly within what remains rather than failing outright --
        # this is the one piece of "adaptive allocation" available
        # without risk/trust data (see docstring above).
        baseline_total = 1.0 * len(numeric_keys)
        total_epsilon = min(baseline_total, remaining)
        epsilon_per_field = total_epsilon / len(numeric_keys)

        result = {}
        for key, value in data.items():
            if key in numeric_keys:
                result[key] = mechanism.laplace(float(value), sensitivity=1.0, epsilon=epsilon_per_field)
            else:
                result[key] = value

        ledger.consume(subject_id, total_epsilon)

        get_audit_engine().record(
            AuditEventType.DP_BUDGET_DEDUCTED,
            transaction_id=transaction_id,
            subject_id=subject_id,
            epsilon=total_epsilon,
            remaining_before=remaining,
            fields_noised=len(numeric_keys),
        )

        _log.info("DP sanitization: subject=%s epsilon=%.4f (adaptive, remaining_was=%.4f) fields=%d tx=%s",
                  subject_id, total_epsilon, remaining, len(numeric_keys), transaction_id)
        return result

    def get_exposure(self, subject_id: str) -> dict:
        """
        Return the set of exposed facts recorded for ``subject_id`` in
        the shared ExposureLedgerManager (the same instance the
        pipeline's APEXController and sd_service.py already use --
        IU-07, IU-10 -- not a new, second ledger). Read-only: does not
        mutate ledger state, consume budget, evaluate policy, or write
        an audit event.
        """
        ledger = _get_exposure_ledger()
        facts = ledger.facts_for_subject(subject_id)
        return {"subject_id": subject_id, "facts": sorted(facts)}

    def get_apex_decisions(self, limit: int = 50) -> list[dict]:
        """
        Return recent APEX decision audit entries, read from the
        existing, shared acso-level AuditEngine (the same one IU-07's
        pipeline wiring already writes to at Stage 5b) -- not a new,
        second audit store. Filters for the two stage values APEX
        decisions are actually recorded under: "stage-5b-apex_control"
        (every pipeline-processed request, success or downgrade) and
        "apex_control" (APEXController's own internal Recovery Logic
        failure path, acso/orchestration/apex_layer.py). Read-only:
        does not append a new record, evaluate policy, or touch the
        privacy ledger.
        """
        audit_engine = _get_acso_audit_engine()
        relevant_stages = {"stage-5b-apex_control", "apex_control"}
        records = [r for r in audit_engine.records() if r.stage in relevant_stages]
        recent = records[-limit:]
        return [
            {
                "transaction_id": r.transaction_id,
                "timestamp": r.timestamp,
                "stage": r.stage,
                "security_mode": r.security_mode,
                "description": r.description,
            }
            for r in recent
        ]
