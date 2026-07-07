"""
Tests for webapp/backend/app/services/zkp_service.py's ZKPService.prove().

IU-09 could not wire ExposureLedgerManager integration into this
standalone endpoint: ProveRequest/prove() carry no ACSO agent identity,
and the only identity available (the authenticated webapp user) is a
different namespace than the agent IDs ExposureLedgerManager and the
rest of APEX use, with no mapping between the two anywhere in this
codebase. See zkp_service.py's prove() docstring for the full
investigation. These tests confirm that existing behavior is
unaffected and that no Exposure Ledger interaction occurs.

Test IDs
--------
U-ZKP-01  prove() generates exactly one proof record per call
U-ZKP-02  prove() returns the same response shape as before
U-ZKP-03  A failing predicate evaluation does not add a proof record
U-ZKP-04  Retrying the same statement/working_data creates two independent
          records (no deduplication -- this endpoint has never deduplicated)
U-ZKP-05  prove() never touches ExposureLedgerManager
U-ZKP-06  get_recent() and statements_for() are unaffected
U-ZKP-07  prove() writes no duplicate audit events (acso-level or webapp-level)
U-ZKP-08  prove() performs no policy evaluation
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.services.zkp_service import ZKPService, _recent_proofs


def _reset_recent_proofs() -> None:
    _recent_proofs.clear()


def test_u_zkp_01_prove_generates_exactly_one_proof_record(
    client: TestClient,
) -> None:
    """U-ZKP-01: prove() generates exactly one proof record per call."""
    _reset_recent_proofs()
    svc = ZKPService()

    before = len(svc.get_recent())
    svc.prove("insurance_active", {"insurance_active": True})
    after = len(svc.get_recent())

    assert after == before + 1


def test_u_zkp_02_prove_response_shape_unchanged(client: TestClient) -> None:
    """U-ZKP-02: prove() returns the same response shape as before."""
    _reset_recent_proofs()
    svc = ZKPService()

    result = svc.prove("insurance_active", {"insurance_active": True})

    assert set(result.keys()) == {"proof", "verified", "statement"}
    assert result["statement"] == "insurance_active"
    assert result["verified"] is True
    assert "commitment" in result["proof"]


def test_u_zkp_03_unknown_statement_raises_and_records_nothing(
    client: TestClient,
) -> None:
    """U-ZKP-03: An unknown statement does not add a proof record."""
    _reset_recent_proofs()
    svc = ZKPService()

    from acso.core.exceptions import UnknownStatementError

    before = len(svc.get_recent())
    with pytest.raises(UnknownStatementError):
        svc.prove("not_a_real_statement", {})
    after = len(svc.get_recent())

    assert after == before


def test_u_zkp_04_retry_creates_two_independent_records(
    client: TestClient,
) -> None:
    """
    U-ZKP-04: Retrying the same statement/working_data creates two
    independent records (no deduplication -- this endpoint has never
    deduplicated, and IU-09 does not change that).
    """
    _reset_recent_proofs()
    svc = ZKPService()

    svc.prove("insurance_active", {"insurance_active": True})
    svc.prove("insurance_active", {"insurance_active": True})

    records = svc.get_recent()
    assert len(records) == 2
    # Distinct proofs: each prove() call generates a fresh nonce.
    assert records[0]["proof"]["nonce"] != records[1]["proof"]["nonce"]


def test_u_zkp_05_prove_never_touches_exposure_ledger(client: TestClient) -> None:
    """U-ZKP-05: prove() never touches ExposureLedgerManager."""
    _reset_recent_proofs()
    svc = ZKPService()

    with patch(
        "acso.privacy.exposure_state.ExposureLedgerManager.add_fact"
    ) as mock_add_fact, patch(
        "acso.privacy.exposure_state.ExposureLedgerManager.check"
    ) as mock_check:
        svc.prove("insurance_active", {"insurance_active": True})
        mock_add_fact.assert_not_called()
        mock_check.assert_not_called()


def test_u_zkp_06_get_recent_and_statements_for_unaffected(
    client: TestClient,
) -> None:
    """U-ZKP-06: get_recent() and statements_for() are unaffected."""
    _reset_recent_proofs()
    svc = ZKPService()

    assert svc.get_recent() == []
    svc.prove("insurance_active", {"insurance_active": True})
    assert len(svc.get_recent()) == 1

    statements = svc.statements_for("eligibility_check")
    assert isinstance(statements, list)


def test_u_zkp_07_no_duplicate_audit_events(client: TestClient) -> None:
    """
    U-ZKP-07: prove() writes no duplicate audit events (acso-level or
    webapp-level) -- in fact it writes none at all, since it does not
    call either audit engine.
    """
    _reset_recent_proofs()
    svc = ZKPService()

    from app.audit.engine import get_audit_engine
    from app.services.verification_service import _audit_engine as acso_audit_engine

    webapp_audit_engine = get_audit_engine()
    before_webapp_count = webapp_audit_engine.count()
    before_acso_count = acso_audit_engine.count()

    svc.prove("insurance_active", {"insurance_active": True})

    assert webapp_audit_engine.count() == before_webapp_count
    assert acso_audit_engine.count() == before_acso_count


def test_u_zkp_08_no_policy_evaluation_occurs(client: TestClient) -> None:
    """U-ZKP-08: prove() performs no policy evaluation."""
    _reset_recent_proofs()
    svc = ZKPService()

    with patch(
        "acso.orchestration.policy_engine.PolicyEngine.evaluate"
    ) as mock_evaluate:
        svc.prove("insurance_active", {"insurance_active": True})
        mock_evaluate.assert_not_called()
