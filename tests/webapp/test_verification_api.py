import pytest
from unittest.mock import patch
from fastapi.testclient import TestClient

from app.storage.repository import get_repository
from app.models.verification import VerificationRequest, VerificationStatus, VerificationMode, RiskLevel
from app.services.verification_service import _privacy_ledger, _nonce_manager, _orchestrator
from acso.core.exceptions import IntegrityCheckFailed

# Reuse the client fixture from conftest.py

def test_successful_plain_request(client: TestClient) -> None:
    # 1. Create a request in DB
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

    # 2. Call the process endpoint
    response = client.post(
        f"/api/v1/verification/{req.id}/process",
        headers={"Authorization": "Bearer test-token"},
    )
    assert response.status_code == 200
    json_data = response.json()
    assert json_data["success"] is True
    
    result = json_data["data"]["result"]
    assert result["security_mode"] == "PLAIN"
    assert result["risk_level"] == "LOW"
    assert result["allowed"] is True
    assert result["integrity_verified"] is True
    assert result["audit_chain_valid"] is True


def test_successful_sd_request(client: TestClient) -> None:
    repo = get_repository()
    req = VerificationRequest(
        requester_id="hospital-agent-01",
        target_id="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        context={"age": 30},
        status=VerificationStatus.PENDING,
    )
    repo.verification_requests.save(req)

    response = client.post(
        f"/api/v1/verification/{req.id}/process",
        headers={"Authorization": "Bearer test-token"},
    )
    assert response.status_code == 200
    json_data = response.json()
    assert json_data["success"] is True
    
    result = json_data["data"]["result"]
    assert result["security_mode"] == "SD"
    assert result["risk_level"] == "MEDIUM"
    assert result["allowed"] is True
    # SD proof is embedded inside the presentation payload, so proof_present is False
    assert result["proof_present"] is False


def test_successful_zkp_request(client: TestClient) -> None:
    repo = get_repository()
    req = VerificationRequest(
        requester_id="hospital-agent-01",
        target_id="insurance-agent-01",
        task="claim_verification",
        domain="medical",
        context={"insurance_active": True},
        status=VerificationStatus.PENDING,
    )
    repo.verification_requests.save(req)

    response = client.post(
        f"/api/v1/verification/{req.id}/process",
        headers={"Authorization": "Bearer test-token"},
    )
    assert response.status_code == 200
    json_data = response.json()
    assert json_data["success"] is True
    
    result = json_data["data"]["result"]
    assert result["security_mode"] == "ZKP"
    assert result["risk_level"] == "HIGH"
    assert result["allowed"] is True
    assert result["proof_present"] is True


def test_successful_dp_request(client: TestClient) -> None:
    repo = get_repository()
    req = VerificationRequest(
        requester_id="financial-agent-01",
        target_id="hospital-agent-01",
        task="claim_verification",
        domain="medical",
        context={"age": 30},
        status=VerificationStatus.PENDING,
    )
    repo.verification_requests.save(req)

    response = client.post(
        f"/api/v1/verification/{req.id}/process",
        headers={"Authorization": "Bearer test-token"},
    )
    assert response.status_code == 200
    json_data = response.json()
    assert json_data["success"] is True
    
    result = json_data["data"]["result"]
    assert result["security_mode"] == "DP"
    assert result["risk_level"] == "HIGH"
    assert result["allowed"] is True


def test_blocked_policy_request(client: TestClient) -> None:
    repo = get_repository()
    req = VerificationRequest(
        requester_id="hospital-agent-01",
        target_id="insurance-agent-01",
        task="treatment_authorisation",
        domain="medical",
        context={"disease": "cancer", "ssn": "123"},
        status=VerificationStatus.PENDING,
    )
    repo.verification_requests.save(req)

    response = client.post(
        f"/api/v1/verification/{req.id}/process",
        headers={"Authorization": "Bearer test-token"},
    )
    assert response.status_code == 403
    json_data = response.json()
    assert json_data["success"] is False
    assert "aborted" in json_data["error"].lower() or "policy" in json_data["error"].lower() or "blocked" in json_data["error"].lower()
    assert json_data["error_code"] == "PIPELINE_ABORTED"


def test_replay_attack(client: TestClient) -> None:
    repo = get_repository()
    req1 = VerificationRequest(
        requester_id="hospital-agent-01",
        target_id="insurance-agent-01",
        task="generic_query",
        domain="medical",
        context={},
        status=VerificationStatus.PENDING,
    )
    repo.verification_requests.save(req1)

    fake_nonce = "f" * 64
    with patch("app.services.verification_service._nonce_manager.generate", return_value=fake_nonce):
        response1 = client.post(
            f"/api/v1/verification/{req1.id}/process",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response1.status_code == 200

        # Try processing another request using the same generated nonce
        req2 = VerificationRequest(
            requester_id="hospital-agent-01",
            target_id="insurance-agent-01",
            task="generic_query",
            domain="medical",
            context={},
            status=VerificationStatus.PENDING,
        )
        repo.verification_requests.save(req2)

        response2 = client.post(
            f"/api/v1/verification/{req2.id}/process",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response2.status_code == 409
        json_data = response2.json()
        assert json_data["success"] is False
        assert json_data["error_code"] == "REPLAY_DETECTED"


def test_budget_exhaustion(client: TestClient) -> None:
    """
    A fully exhausted DP budget aborts the request.

    APEX's adaptive allocator (pipeline Stage 5b) checks remaining
    budget and returns None when it is fully exhausted, which routes
    through APEX's Conflict Resolution to PipelineAborted (reason
    'budget_infeasible') rather than the ledger's own consume() ever
    raising BudgetExhausted directly — BudgetExhausted is no longer
    reachable via this code path now that allocation is proactive
    rather than reactive. This changes the HTTP status/error_code from
    the previous 429/BUDGET_EXHAUSTED to 403/PIPELINE_ABORTED, matching
    error_handler.py's existing pipeline_aborted_handler; whether
    budget-infeasible PipelineAborted should map to a distinct status
    code is a separate, not-yet-scoped webapp error-handling question.
    """
    # Reset privacy ledger consumed dict for clean test state
    _privacy_ledger._consumed.clear()

    # Reset trust score: earlier tests in this module (e.g. test_successful_dp_request)
    # process a successful financial-agent-01 verification, which auto-increases its
    # trust score and can cross the PROVISIONAL->ESTABLISHED tier threshold. That would
    # change strategy_matrix mode selection from DP to ZKP for this same request shape.
    _orchestrator._trust_engine.reset("financial-agent-01")

    # Fully consume the DP budget for financial-agent-01
    _privacy_ledger.consume("financial-agent-01", 10.0)

    repo = get_repository()
    req = VerificationRequest(
        requester_id="financial-agent-01",
        target_id="hospital-agent-01",
        task="claim_verification",
        domain="medical",
        context={"age": 30},
        status=VerificationStatus.PENDING,
    )
    repo.verification_requests.save(req)

    response = client.post(
        f"/api/v1/verification/{req.id}/process",
        headers={"Authorization": "Bearer test-token"},
    )
    assert response.status_code == 403
    json_data = response.json()
    assert json_data["success"] is False
    assert json_data["error_code"] == "PIPELINE_ABORTED"
    assert json_data["error"] == "budget_infeasible"


def test_unknown_agent(client: TestClient) -> None:
    repo = get_repository()
    req = VerificationRequest(
        requester_id="unknown-agent-xyz",
        target_id="insurance-agent-01",
        task="generic_query",
        domain="medical",
        context={},
        status=VerificationStatus.PENDING,
    )
    repo.verification_requests.save(req)

    response = client.post(
        f"/api/v1/verification/{req.id}/process",
        headers={"Authorization": "Bearer test-token"},
    )
    assert response.status_code == 404
    json_data = response.json()
    assert json_data["success"] is False
    assert json_data["error_code"] == "AGENT_NOT_REGISTERED"


def test_integrity_failure(client: TestClient) -> None:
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

    with patch("app.services.verification_service._orchestrator._integrity_layer.verify", side_effect=IntegrityCheckFailed("Invalid HMAC tag")):
        response = client.post(
            f"/api/v1/verification/{req.id}/process",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code == 400
        json_data = response.json()
        assert json_data["success"] is False
        assert json_data["error_code"] == "INTEGRITY_CHECK_FAILED"
