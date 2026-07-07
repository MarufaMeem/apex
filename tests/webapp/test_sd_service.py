"""
Tests for webapp/backend/app/services/sd_service.py's SDService.disclose()
after IU-10's Exposure Ledger integration.

Unlike IU-09's ZKPService.prove() finding, this endpoint's
requester_id (DiscloseRequest.requester_id) IS a real ACSO agent
identity -- the same field/convention the pipeline itself uses
(subject_id=request.requester) for this exact SD engine call -- so
IU-10 was not blocked and records exactly one exposure fact per
successful disclosure, reusing the same ExposureLedgerManager instance
the pipeline's own APEXController owns.

Test IDs
--------
U-SD-01  Successful disclosure records exactly one exposure fact
U-SD-02  Retrying the same requester/task does not duplicate the exposure entry
U-SD-03  A raised exception (empty task) records no exposure fact
U-SD-04  An all-redacted disclosure (nothing actually disclosed) records no exposure fact
U-SD-05  disclose() writes no duplicate audit events (acso-level or webapp-level)
U-SD-06  disclose() performs no policy evaluation
U-SD-07  Existing disclose()/get_recent() behavior is unchanged
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.services.sd_service import SDService, _get_exposure_ledger, _recent_disclosures


def _reset_recent_disclosures() -> None:
    _recent_disclosures.clear()


def test_u_sd_01_successful_disclosure_records_one_exposure_fact(
    client: TestClient,
) -> None:
    """U-SD-01: Successful disclosure records exactly one exposure fact."""
    _reset_recent_disclosures()
    svc = SDService()
    ledger = _get_exposure_ledger()

    subject_id = "hospital-agent-01"
    before = ledger.facts_for_subject(subject_id)
    svc.disclose(
        requester_id=subject_id,
        target_id="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        data={"insurance_active": True, "age": 30},
    )
    after = ledger.facts_for_subject(subject_id)

    assert after - before == {"task:eligibility_check"}


def test_u_sd_02_retry_does_not_duplicate_exposure_entry(client: TestClient) -> None:
    """U-SD-02: Retrying the same requester/task does not duplicate the exposure entry."""
    _reset_recent_disclosures()
    svc = SDService()
    ledger = _get_exposure_ledger()

    subject_id = "hospital-agent-02"
    kwargs = dict(
        requester_id=subject_id,
        target_id="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        data={"insurance_active": True, "age": 30},
    )
    svc.disclose(**kwargs)
    svc.disclose(**kwargs)

    facts = ledger.facts_for_subject(subject_id)
    assert facts == {"task:eligibility_check"}


def test_u_sd_03_exception_records_no_exposure_fact(client: TestClient) -> None:
    """U-SD-03: A raised exception (empty task) records no exposure fact."""
    _reset_recent_disclosures()
    svc = SDService()
    ledger = _get_exposure_ledger()

    subject_id = "hospital-agent-03"
    before = ledger.facts_for_subject(subject_id)
    with pytest.raises(ValueError):
        svc.disclose(
            requester_id=subject_id,
            target_id="insurance-agent-01",
            task="",
            domain="medical",
            data={"insurance_active": True},
        )
    after = ledger.facts_for_subject(subject_id)

    assert after == before


def test_u_sd_04_all_redacted_records_no_exposure_fact(client: TestClient) -> None:
    """U-SD-04: An all-redacted disclosure (nothing actually disclosed) records no exposure fact."""
    _reset_recent_disclosures()
    svc = SDService()
    ledger = _get_exposure_ledger()

    subject_id = "hospital-agent-04"
    before = ledger.facts_for_subject(subject_id)
    result = svc.disclose(
        requester_id=subject_id,
        target_id="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        data={"ssn": "123-45-6789"},  # ALWAYS_PROTECT -- always redacted
    )
    after = ledger.facts_for_subject(subject_id)

    assert result["disclosed_count"] == 0
    assert after == before


def test_u_sd_05_no_duplicate_audit_events(client: TestClient) -> None:
    """
    U-SD-05: disclose() writes no duplicate audit events (acso-level or
    webapp-level) -- in fact it writes none at all, since it does not
    call either audit engine (matching its pre-existing, unchanged
    behavior; see sd_service.py's disclose() for why no new audit call
    was added in this unit).
    """
    _reset_recent_disclosures()
    svc = SDService()

    from app.audit.engine import get_audit_engine
    from app.services.verification_service import _audit_engine as acso_audit_engine

    webapp_audit_engine = get_audit_engine()
    before_webapp_count = webapp_audit_engine.count()
    before_acso_count = acso_audit_engine.count()

    svc.disclose(
        requester_id="hospital-agent-05",
        target_id="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        data={"insurance_active": True},
    )

    assert webapp_audit_engine.count() == before_webapp_count
    assert acso_audit_engine.count() == before_acso_count


def test_u_sd_06_no_policy_evaluation_occurs(client: TestClient) -> None:
    """U-SD-06: disclose() performs no policy evaluation."""
    _reset_recent_disclosures()
    svc = SDService()

    with patch(
        "acso.orchestration.policy_engine.PolicyEngine.evaluate"
    ) as mock_evaluate:
        svc.disclose(
            requester_id="hospital-agent-06",
            target_id="insurance-agent-01",
            task="eligibility_check",
            domain="medical",
            data={"insurance_active": True},
        )
        mock_evaluate.assert_not_called()


def test_u_sd_07_existing_behavior_unchanged(client: TestClient) -> None:
    """U-SD-07: Existing disclose()/get_recent() behavior is unchanged."""
    _reset_recent_disclosures()
    svc = SDService()

    assert svc.get_recent() == []
    result = svc.disclose(
        requester_id="hospital-agent-07",
        target_id="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        data={"insurance_active": True, "age": 30},
    )

    assert set(result.keys()) == {
        "requester_id", "target_id", "task", "domain",
        "disclosed_count", "redacted_count", "presentation", "timestamp",
    }
    assert result["disclosed_count"] == 2
    assert len(svc.get_recent()) == 1
