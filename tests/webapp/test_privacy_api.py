"""
Tests for the /privacy/sanitize endpoint and PrivacyService.sanitize()
after IU-08's adaptive budget integration.

Test IDs
--------
U-PRIV-01  Sufficient budget: numeric fields noised, non-numeric untouched
U-PRIV-02  Sufficient budget: ledger consumption matches exactly one allocation
U-PRIV-03  Tight remaining budget: epsilon scales down instead of failing
U-PRIV-04  Fully exhausted budget: request fails via the existing BudgetExhausted mapping
U-PRIV-05  No numeric fields: payload returned unchanged, no budget consumed
U-PRIV-06  Exactly one audit event is written per successful sanitize request
U-PRIV-07  No audit event is written when there are no numeric fields
U-PRIV-08  No audit event is written when the budget is fully exhausted
U-PRIV-09  Two separate requests each allocate/consume/audit exactly once (no duplication)
U-PRIV-10  No policy evaluation occurs during sanitize()
U-PRIV-11  GET /privacy/exposure/{subject_id} returns facts from the shared ExposureLedgerManager
U-PRIV-12  GET /privacy/apex/decisions returns entries from the shared acso-level audit trail
U-PRIV-13  get_exposure() is read-only: repeated calls do not change ledger state
U-PRIV-14  get_apex_decisions() is read-only: repeated calls do not add audit records
U-PRIV-15  Neither new endpoint performs policy evaluation
"""

from __future__ import annotations

from unittest.mock import patch

from fastapi.testclient import TestClient

from app.audit.engine import get_audit_engine
from app.models.audit import AuditEventType
from app.services.privacy_service import PrivacyService
from app.services.sd_service import SDService
from app.services.verification_service import _privacy_ledger


def _reset_ledger() -> None:
    _privacy_ledger._consumed.clear()


def test_u_priv_01_sufficient_budget_noises_numeric_only(client: TestClient) -> None:
    """U-PRIV-01: Sufficient budget: numeric fields noised, non-numeric untouched."""
    _reset_ledger()
    response = client.post(
        "/api/v1/privacy/sanitize",
        json={
            "data": {"age": 30, "name": "Jane"},
            "subject_id": "priv-test-subject-1",
            "transaction_id": "tx-1",
        },
        headers={"Authorization": "Bearer test-token"},
    )
    assert response.status_code == 200
    result = response.json()["data"]["result"]
    assert result["name"] == "Jane"
    assert isinstance(result["age"], float)


def test_u_priv_02_ledger_consumption_matches_single_allocation(
    client: TestClient,
) -> None:
    """U-PRIV-02: Sufficient budget: ledger consumption matches exactly one allocation."""
    _reset_ledger()
    subject_id = "priv-test-subject-2"
    svc = PrivacyService()

    before = svc.remaining_budget(subject_id)
    svc.sanitize({"age": 30, "income": 50000}, subject_id, "tx-2")
    after = svc.remaining_budget(subject_id)

    consumed = before - after
    assert consumed > 0.0
    # Baseline is 1.0 per numeric field (2 fields) when budget is abundant.
    assert consumed == 2.0


def test_u_priv_03_tight_budget_scales_down_instead_of_failing(
    client: TestClient,
) -> None:
    """U-PRIV-03: Tight remaining budget: epsilon scales down instead of failing."""
    _reset_ledger()
    subject_id = "priv-test-subject-3"
    svc = PrivacyService()

    # Leave only 0.5 remaining (less than the 2.0 baseline for 2 fields).
    from app.services.verification_service import get_privacy_ledger

    ledger = get_privacy_ledger()
    ledger.consume(subject_id, ledger.max_budget - 0.5)

    result = svc.sanitize({"age": 30, "income": 50000}, subject_id, "tx-3")
    assert isinstance(result["age"], float)
    assert isinstance(result["income"], float)

    # Must not raise BudgetExhausted, and must not exceed what remained.
    assert ledger.remaining_budget(subject_id) == 0.0


def test_u_priv_04_fully_exhausted_budget_fails(client: TestClient) -> None:
    """U-PRIV-04: Fully exhausted budget: request fails via the existing BudgetExhausted mapping."""
    _reset_ledger()
    subject_id = "priv-test-subject-4"
    from app.services.verification_service import get_privacy_ledger

    ledger = get_privacy_ledger()
    ledger.consume(subject_id, ledger.max_budget)

    response = client.post(
        "/api/v1/privacy/sanitize",
        json={
            "data": {"age": 30},
            "subject_id": subject_id,
            "transaction_id": "tx-4",
        },
        headers={"Authorization": "Bearer test-token"},
    )
    assert response.status_code == 429
    json_data = response.json()
    assert json_data["success"] is False
    assert json_data["error_code"] == "BUDGET_EXHAUSTED"


def test_u_priv_05_no_numeric_fields_no_consumption(client: TestClient) -> None:
    """U-PRIV-05: No numeric fields: payload returned unchanged, no budget consumed."""
    _reset_ledger()
    subject_id = "priv-test-subject-5"
    svc = PrivacyService()

    before = svc.remaining_budget(subject_id)
    result = svc.sanitize({"name": "Jane", "active": True}, subject_id, "tx-5")
    after = svc.remaining_budget(subject_id)

    assert result == {"name": "Jane", "active": True}
    assert after == before


def test_u_priv_06_exactly_one_audit_event_per_request(client: TestClient) -> None:
    """U-PRIV-06: Exactly one audit event is written per successful sanitize request."""
    _reset_ledger()
    subject_id = "priv-test-subject-6"
    svc = PrivacyService()
    audit_engine = get_audit_engine()

    before_count = audit_engine.count()
    svc.sanitize({"age": 30, "income": 50000}, subject_id, "tx-6")
    after_count = audit_engine.count()

    assert after_count == before_count + 1

    records = audit_engine.list_events(transaction_id="tx-6")
    assert len(records) == 1
    record = records[0]
    assert record.event_type == AuditEventType.DP_BUDGET_DEDUCTED
    assert record.subject_id == subject_id
    assert record.details["epsilon"] > 0
    assert record.details["fields_noised"] == 2
    assert audit_engine.verify_chain_integrity() is True


def test_u_priv_07_no_audit_event_without_numeric_fields(client: TestClient) -> None:
    """U-PRIV-07: No audit event is written when there are no numeric fields."""
    _reset_ledger()
    subject_id = "priv-test-subject-7"
    svc = PrivacyService()
    audit_engine = get_audit_engine()

    before_count = audit_engine.count()
    svc.sanitize({"name": "Jane", "active": True}, subject_id, "tx-7")
    after_count = audit_engine.count()

    assert after_count == before_count


def test_u_priv_08_no_audit_event_on_budget_exhausted(client: TestClient) -> None:
    """U-PRIV-08: No audit event is written when the budget is fully exhausted."""
    _reset_ledger()
    subject_id = "priv-test-subject-8"
    svc = PrivacyService()
    audit_engine = get_audit_engine()

    from app.services.verification_service import get_privacy_ledger

    ledger = get_privacy_ledger()
    ledger.consume(subject_id, ledger.max_budget)

    before_count = audit_engine.count()
    from acso.core.exceptions import BudgetExhausted

    try:
        svc.sanitize({"age": 30}, subject_id, "tx-8")
        assert False, "expected BudgetExhausted"
    except BudgetExhausted:
        pass
    after_count = audit_engine.count()

    assert after_count == before_count


def test_u_priv_09_two_requests_each_allocate_consume_audit_exactly_once(
    client: TestClient,
) -> None:
    """U-PRIV-09: Two separate requests each allocate/consume/audit exactly once (no duplication)."""
    _reset_ledger()
    subject_id = "priv-test-subject-9"
    svc = PrivacyService()
    audit_engine = get_audit_engine()

    before_count = audit_engine.count()
    before_budget = svc.remaining_budget(subject_id)

    svc.sanitize({"age": 30}, subject_id, "tx-9a")
    mid_count = audit_engine.count()
    mid_budget = svc.remaining_budget(subject_id)

    svc.sanitize({"age": 31}, subject_id, "tx-9b")
    after_count = audit_engine.count()
    after_budget = svc.remaining_budget(subject_id)

    assert mid_count == before_count + 1
    assert after_count == before_count + 2

    first_consumed = before_budget - mid_budget
    second_consumed = mid_budget - after_budget
    assert first_consumed == 1.0
    assert second_consumed == 1.0


def test_u_priv_10_no_policy_evaluation_occurs(client: TestClient) -> None:
    """U-PRIV-10: No policy evaluation occurs during sanitize()."""
    _reset_ledger()
    subject_id = "priv-test-subject-10"
    svc = PrivacyService()

    with patch(
        "acso.orchestration.policy_engine.PolicyEngine.evaluate"
    ) as mock_evaluate:
        svc.sanitize({"age": 30}, subject_id, "tx-10")
        mock_evaluate.assert_not_called()


def test_u_priv_11_get_exposure_returns_shared_ledger_facts(
    client: TestClient,
) -> None:
    """U-PRIV-11: GET /privacy/exposure/{subject_id} returns facts from the shared ExposureLedgerManager."""
    subject_id = "priv-test-subject-11"
    SDService().disclose(
        requester_id=subject_id,
        target_id="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        data={"insurance_active": True, "age": 30},
    )

    response = client.get(
        f"/api/v1/privacy/exposure/{subject_id}",
        headers={"Authorization": "Bearer test-token"},
    )
    assert response.status_code == 200
    data = response.json()["data"]
    assert data["subject_id"] == subject_id
    assert data["facts"] == ["task:eligibility_check"]


def test_u_priv_12_get_apex_decisions_returns_shared_audit_trail(
    client: TestClient,
) -> None:
    """U-PRIV-12: GET /privacy/apex/decisions returns entries from the shared acso-level audit trail."""
    from app.models.verification import VerificationRequest, VerificationStatus
    from app.storage.repository import get_repository

    repo = get_repository()
    req = VerificationRequest(
        requester_id="hospital-agent-01",
        target_id="insurance-agent-01",
        task="generic_query",
        domain="medical",
        context={},
        status=VerificationStatus.PENDING,
    )
    repo.verification_requests.save(req)
    client.post(
        f"/api/v1/verification/{req.id}/process",
        headers={"Authorization": "Bearer test-token"},
    )

    response = client.get(
        "/api/v1/privacy/apex/decisions",
        headers={"Authorization": "Bearer test-token"},
    )
    assert response.status_code == 200
    decisions = response.json()["data"]["decisions"]
    assert len(decisions) >= 1
    assert any(d["stage"] == "stage-5b-apex_control" for d in decisions)


def test_u_priv_13_get_exposure_is_read_only(client: TestClient) -> None:
    """U-PRIV-13: get_exposure() is read-only: repeated calls do not change ledger state."""
    subject_id = "priv-test-subject-13"
    SDService().disclose(
        requester_id=subject_id,
        target_id="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        data={"insurance_active": True},
    )
    svc = PrivacyService()

    first = svc.get_exposure(subject_id)
    second = svc.get_exposure(subject_id)
    third = svc.get_exposure(subject_id)

    assert first == second == third


def test_u_priv_14_get_apex_decisions_is_read_only(client: TestClient) -> None:
    """U-PRIV-14: get_apex_decisions() is read-only: repeated calls do not add audit records."""
    svc = PrivacyService()

    first = svc.get_apex_decisions()
    second = svc.get_apex_decisions()

    assert first == second


def test_u_priv_15_new_endpoints_perform_no_policy_evaluation(
    client: TestClient,
) -> None:
    """U-PRIV-15: Neither new endpoint performs policy evaluation."""
    svc = PrivacyService()

    with patch(
        "acso.orchestration.policy_engine.PolicyEngine.evaluate"
    ) as mock_evaluate:
        svc.get_exposure("priv-test-subject-15")
        svc.get_apex_decisions()
        mock_evaluate.assert_not_called()
