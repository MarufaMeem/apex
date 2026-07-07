"""API tests for the Policy Engine endpoints.

Covers: list, get, create, update, evaluate, delete.
"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from app.storage.repository import get_repository

# Reuse the client fixture from conftest.py

AUTH = {"Authorization": "Bearer test-token"}

_POLICY_NS = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")


def _yaml_policy_id(name: str) -> str:
    return str(uuid.uuid5(_POLICY_NS, f"acso:policy:{name}"))


MEDICAL_ID = _yaml_policy_id("medical")
HIPAA_BASIC_ID = _yaml_policy_id("HIPAA-Basic")
FINANCIAL_ID = _yaml_policy_id("financial")


# ─── List ────────────────────────────────────────────────────────────────────

def test_list_policies_returns_yaml_defaults(client: TestClient) -> None:
    res = client.get("/api/v1/policies/", headers=AUTH)
    assert res.status_code == 200
    body = res.json()
    assert body["success"] is True
    policies = body["data"]["policies"]
    names = {p["name"] for p in policies}
    assert {"HIPAA-Basic", "medical", "financial", "legal", "generic"} <= names


def test_list_policies_includes_at_least_five(client: TestClient) -> None:
    res = client.get("/api/v1/policies/", headers=AUTH)
    assert res.status_code == 200
    policies = res.json()["data"]["policies"]
    assert len(policies) >= 5


# ─── Get ─────────────────────────────────────────────────────────────────────

def test_get_policy_by_id(client: TestClient) -> None:
    res = client.get(f"/api/v1/policies/{MEDICAL_ID}", headers=AUTH)
    assert res.status_code == 200
    body = res.json()
    assert body["success"] is True
    assert body["data"]["policy"]["name"] == "medical"
    assert body["data"]["policy"]["domain"] == "medical"


def test_get_unknown_policy_returns_404(client: TestClient) -> None:
    res = client.get("/api/v1/policies/nonexistent-id", headers=AUTH)
    assert res.status_code == 404
    assert res.json()["error_code"] == "NOT_FOUND"


# ─── Create ──────────────────────────────────────────────────────────────────

def test_create_policy_returns_policy(client: TestClient) -> None:
    payload = {
        "name": "test-policy-create",
        "domain": "generic",
        "regulation": "none",
        "max_risk_allowed": 70,
    }
    res = client.post("/api/v1/policies/", json=payload, headers=AUTH)
    assert res.status_code == 200
    body = res.json()
    assert body["success"] is True
    policy = body["data"]["policy"]
    assert policy["name"] == "test-policy-create"
    assert policy["domain"] == "generic"
    assert policy["max_risk_allowed"] == 70
    assert policy["id"]

    # Clean up
    get_repository().policies.delete(policy["id"])


def test_create_policy_appears_in_list(client: TestClient) -> None:
    payload = {"name": "test-policy-list-check", "domain": "legal"}
    res = client.post("/api/v1/policies/", json=payload, headers=AUTH)
    assert res.status_code == 200
    created_id = res.json()["data"]["policy"]["id"]

    list_res = client.get("/api/v1/policies/", headers=AUTH)
    ids = {p["id"] for p in list_res.json()["data"]["policies"]}
    assert created_id in ids

    get_repository().policies.delete(created_id)


def test_create_policy_invalid_domain_rejected(client: TestClient) -> None:
    payload = {"name": "bad", "domain": "invalid_domain_xyz"}
    res = client.post("/api/v1/policies/", json=payload, headers=AUTH)
    assert res.status_code == 422


# ─── Update ──────────────────────────────────────────────────────────────────

def test_update_user_created_policy(client: TestClient) -> None:
    payload = {"name": "update-test-original", "domain": "generic", "max_risk_allowed": 80}
    create_res = client.post("/api/v1/policies/", json=payload, headers=AUTH)
    assert create_res.status_code == 200
    policy_id = create_res.json()["data"]["policy"]["id"]

    update_res = client.put(
        f"/api/v1/policies/{policy_id}",
        json={"name": "update-test-renamed", "max_risk_allowed": 60},
        headers=AUTH,
    )
    assert update_res.status_code == 200
    updated = update_res.json()["data"]["policy"]
    assert updated["name"] == "update-test-renamed"
    assert updated["max_risk_allowed"] == 60
    assert updated["domain"] == "generic"  # unchanged field preserved

    get_repository().policies.delete(policy_id)


def test_update_yaml_policy_returns_404(client: TestClient) -> None:
    """YAML-sourced policies are not stored in repo — update should return 404."""
    res = client.put(
        f"/api/v1/policies/{MEDICAL_ID}",
        json={"name": "should-fail"},
        headers=AUTH,
    )
    assert res.status_code == 404
    assert res.json()["error_code"] == "NOT_FOUND"


# ─── Evaluate ────────────────────────────────────────────────────────────────

def test_evaluate_medical_policy_allowed(client: TestClient) -> None:
    payload = {"task": "eligibility_check", "attributes": ["age", "insurance_active"], "risk_score": 50}
    res = client.post(f"/api/v1/policies/{MEDICAL_ID}/evaluate", json=payload, headers=AUTH)
    assert res.status_code == 200
    data = res.json()["data"]
    assert data["allowed"] is True
    assert data["recommended_mode"] == "SD"
    assert data["blocked_reason"] is None


def test_evaluate_medical_policy_forbidden_attribute(client: TestClient) -> None:
    payload = {"task": "eligibility_check", "attributes": ["disease", "age"], "risk_score": 50}
    res = client.post(f"/api/v1/policies/{MEDICAL_ID}/evaluate", json=payload, headers=AUTH)
    assert res.status_code == 200
    data = res.json()["data"]
    assert data["allowed"] is False
    assert data["recommended_mode"] == "BLOCKED"
    assert "disease" in data["blocked_reason"]
    assert "disease" in data["attribute_restrictions"]


def test_evaluate_medical_policy_risk_too_high(client: TestClient) -> None:
    payload = {"task": "eligibility_check", "attributes": ["age"], "risk_score": 80}
    res = client.post(f"/api/v1/policies/{MEDICAL_ID}/evaluate", json=payload, headers=AUTH)
    assert res.status_code == 200
    data = res.json()["data"]
    assert data["allowed"] is False
    assert data["recommended_mode"] == "BLOCKED"
    assert "80" in data["blocked_reason"]


def test_evaluate_with_strategy_override_force_zkp(client: TestClient) -> None:
    payload = {
        "name": "zkp-force-test",
        "domain": "financial",
        "strategy_override": "force_zkp",
    }
    create_res = client.post("/api/v1/policies/", json=payload, headers=AUTH)
    assert create_res.status_code == 200
    policy_id = create_res.json()["data"]["policy"]["id"]

    eval_res = client.post(
        f"/api/v1/policies/{policy_id}/evaluate",
        json={"task": "any_task", "attributes": ["age"], "risk_score": 20},
        headers=AUTH,
    )
    assert eval_res.status_code == 200
    data = eval_res.json()["data"]
    assert data["allowed"] is True
    assert data["recommended_mode"] == "ZKP"

    get_repository().policies.delete(policy_id)


def test_evaluate_with_strategy_override_block(client: TestClient) -> None:
    payload = {"name": "block-override-test", "domain": "generic", "strategy_override": "block"}
    create_res = client.post("/api/v1/policies/", json=payload, headers=AUTH)
    assert create_res.status_code == 200
    policy_id = create_res.json()["data"]["policy"]["id"]

    eval_res = client.post(
        f"/api/v1/policies/{policy_id}/evaluate",
        json={"task": "any_task", "attributes": ["age"], "risk_score": 0},
        headers=AUTH,
    )
    assert eval_res.status_code == 200
    data = eval_res.json()["data"]
    assert data["allowed"] is False
    assert data["recommended_mode"] == "BLOCKED"
    assert "override" in data["blocked_reason"].lower()

    get_repository().policies.delete(policy_id)


def test_evaluate_disclosure_schema_restricts_attributes(client: TestClient) -> None:
    """medical policy with eligibility_check schema only allows insurance_active, age, disease_category."""
    payload = {
        "task": "eligibility_check",
        "attributes": ["age", "insurance_active", "policy_number"],
        "risk_score": 40,
    }
    res = client.post(f"/api/v1/policies/{MEDICAL_ID}/evaluate", json=payload, headers=AUTH)
    assert res.status_code == 200
    data = res.json()["data"]
    assert data["allowed"] is True
    assert "policy_number" in data["attribute_restrictions"]


def test_evaluate_unknown_policy_returns_404(client: TestClient) -> None:
    res = client.post(
        "/api/v1/policies/no-such-policy/evaluate",
        json={"task": "any", "attributes": [], "risk_score": 0},
        headers=AUTH,
    )
    assert res.status_code == 404


# ─── Delete ──────────────────────────────────────────────────────────────────

def test_delete_user_created_policy(client: TestClient) -> None:
    payload = {"name": "delete-me", "domain": "generic"}
    create_res = client.post("/api/v1/policies/", json=payload, headers=AUTH)
    assert create_res.status_code == 200
    policy_id = create_res.json()["data"]["policy"]["id"]

    del_res = client.delete(f"/api/v1/policies/{policy_id}", headers=AUTH)
    assert del_res.status_code == 200
    assert del_res.json()["data"]["deleted"] is True

    # Confirm gone
    get_res = client.get(f"/api/v1/policies/{policy_id}", headers=AUTH)
    assert get_res.status_code == 404


def test_delete_yaml_policy_returns_false(client: TestClient) -> None:
    """YAML policies are not in repo; delete returns deleted=False but HTTP 200."""
    res = client.delete(f"/api/v1/policies/{MEDICAL_ID}", headers=AUTH)
    assert res.status_code == 200
    assert res.json()["data"]["deleted"] is False


# ─── Auth ─────────────────────────────────────────────────────────────────────

def test_missing_auth_returns_401(client: TestClient) -> None:
    res = client.get("/api/v1/policies/")
    assert res.status_code == 401
