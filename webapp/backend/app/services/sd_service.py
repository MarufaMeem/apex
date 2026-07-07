"""Selective Disclosure service — wraps the production acso SD engine."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.core.logging import get_logger

_log = get_logger("services.sd")

_MAX_RECENT = 50
_recent_disclosures: list[dict[str, Any]] = []


def add_disclosure_record(record: dict[str, Any]) -> None:
    """Add a disclosure record from the pipeline. Called by verification_service."""
    global _recent_disclosures
    _recent_disclosures.append(record)
    if len(_recent_disclosures) > _MAX_RECENT:
        _recent_disclosures = _recent_disclosures[-_MAX_RECENT:]


def _build_policy(domain: str):
    from acso.crypto.selective_disclosure.engine import SimpleDomainPolicy
    from app.services.verification_service import get_policy_loader
    cfg = get_policy_loader().security_policies()
    defn = cfg.policies.get(domain) or cfg.policies.get("generic")
    if defn is None:
        return SimpleDomainPolicy()
    return SimpleDomainPolicy(
        forbidden_attributes=frozenset(getattr(defn, "forbidden_attributes", [])),
        disclosure_schema=dict(getattr(defn, "disclosure_schema", {})),
    )


def _get_exposure_ledger():
    from app.services.verification_service import get_orchestrator
    return get_orchestrator()._apex_controller._exposure_ledger


class SDService:
    def disclose(
        self,
        requester_id: str,
        target_id: str,
        task: str,
        domain: str,
        data: dict[str, Any],
    ) -> dict[str, Any]:
        from acso.crypto.selective_disclosure.engine import SelectiveDisclosureEngine

        policy = _build_policy(domain)
        engine = SelectiveDisclosureEngine(domain_policy=policy)
        presentation = engine.disclose(
            data=data,
            task=task,
            requester=requester_id,
            issuer=target_id,
            subject_id=requester_id,
        )
        pres_dict = presentation.to_dict()

        # IU-10: record exactly one exposure fact for this disclosure.
        # Unlike IU-09's ZKPService.prove() finding, requester_id here
        # IS a real ACSO agent identity: DiscloseRequest.requester_id
        # (webapp/backend/app/api/routes/sd.py) is the same field/
        # convention the pipeline itself uses for this exact SD engine
        # call (acso/orchestration/pipeline.py Stage 6:
        # subject_id=request.requester), not a webapp user_id. Reuses
        # the SAME ExposureLedgerManager instance the pipeline's
        # APEXController already owns (not a second, disconnected
        # ledger), so cross-mechanism tracking stays unified for the
        # same subject across both the standalone endpoint and the
        # full pipeline. Task-level granularity matches IU-07's
        # existing convention for the pipeline's own exposure tracking
        # (one fact per request, not per attribute). Only recorded when
        # something was actually disclosed -- an all-redacted call
        # reveals nothing, so nothing is recorded; a raised exception
        # (empty task/requester/issuer) never reaches this line at all.
        if presentation.disclosed_count > 0:
            _get_exposure_ledger().add_fact(requester_id, f"task:{task}")

        record: dict[str, Any] = {
            "requester_id": requester_id,
            "target_id": target_id,
            "task": task,
            "domain": domain,
            "disclosed_count": presentation.disclosed_count,
            "redacted_count": presentation.redacted_count,
            "presentation": pres_dict,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        add_disclosure_record(record)
        _log.info(
            "SD disclose: task=%r disclosed=%d redacted=%d",
            task, presentation.disclosed_count, presentation.redacted_count,
        )
        return record

    def get_recent(self) -> list[dict[str, Any]]:
        return list(_recent_disclosures)
