"""
Unit tests for acso.orchestration.apex_layer.APEXController.

Test IDs
--------
U-APEX-01  Candidate mode passthrough when state feasible and mode != DP
U-APEX-02  State-infeasible DP request downgrades to BLOCKED
U-APEX-03  Budget-infeasible DP request downgrades to BLOCKED
U-APEX-04  Successful DP allocation returns epsilon and 'allocated' rationale
U-APEX-05  SD/ZKP requests record novel facts and report the ledger's rationale
U-APEX-06  PLAIN/BLOCKED candidate modes are always feasible regardless of ledger state
U-APEX-07  Recovery Logic catches ValueError, returns a safe BLOCKED decision, audited
U-APEX-08  Recovery Logic catches KeyError, returns a safe BLOCKED decision, audited
U-APEX-09  decide() never raises, even under injected failures
U-APEX-10  _resolve_conflict handles all three reason codes deterministically
U-APEX-11  _resolve_conflict raises ValueError for an unknown reason_code
"""

from __future__ import annotations

from pathlib import Path

import pytest

from acso.audit.engine import AuditEngine
from acso.message.format import SecurityMode
from acso.orchestration.apex_layer import APEXController, APEXDecision, _resolve_conflict
from acso.orchestration.policy_loader import PolicyLoader
from acso.orchestration.risk_analyzer import RiskAssessment, RiskLevel
from acso.orchestration.trust_engine import TrustAssessment
from acso.privacy.adaptive_allocation import RiskAwareBudgetAllocator, TrustAwareDecisionEngine
from acso.privacy.exposure_state import ExposureLedgerManager
from acso.privacy.ledger import PrivacyBudgetLedger

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG_DIR = PROJECT_ROOT / "configs"


@pytest.fixture()
def policy_loader() -> PolicyLoader:
    loader = PolicyLoader(DEFAULT_CONFIG_DIR)
    loader.load_all()
    return loader


@pytest.fixture()
def exposure_ledger() -> ExposureLedgerManager:
    return ExposureLedgerManager()


@pytest.fixture()
def ledger() -> PrivacyBudgetLedger:
    return PrivacyBudgetLedger(max_budget=10.0)


@pytest.fixture()
def audit_engine() -> AuditEngine:
    return AuditEngine()


@pytest.fixture()
def budget_allocator(
    ledger: PrivacyBudgetLedger,
    policy_loader: PolicyLoader,
    audit_engine: AuditEngine,
) -> RiskAwareBudgetAllocator:
    trust_engine = TrustAwareDecisionEngine(policy_loader)
    return RiskAwareBudgetAllocator(ledger, policy_loader, audit_engine, trust_engine)


@pytest.fixture()
def controller(
    exposure_ledger: ExposureLedgerManager,
    budget_allocator: RiskAwareBudgetAllocator,
    audit_engine: AuditEngine,
) -> APEXController:
    return APEXController(exposure_ledger, budget_allocator, audit_engine)


def _risk(score: int) -> RiskAssessment:
    return RiskAssessment(
        risk_score=score,
        risk_level=RiskLevel.LOW,
        matched_attributes=frozenset(),
        reasons=("test",),
    )


def _trust(tier: str) -> TrustAssessment:
    return TrustAssessment(
        agent_id="test-agent",
        trust_score=50,
        trust_tier=tier,
        reasons=("test",),
    )


def test_u_apex_01_candidate_passthrough_for_non_dp(
    controller: APEXController,
) -> None:
    """U-APEX-01: Candidate mode passthrough when state feasible and mode != DP."""
    decision = controller.decide(
        SecurityMode.PLAIN,
        _risk(10),
        _trust("PROVISIONAL"),
        "subject-a",
        "medical",
        "attr:diagnosis",
        "txn-1",
    )
    assert decision.mode == SecurityMode.PLAIN
    assert decision.epsilon is None
    assert decision.rationale == "not_applicable"


def test_u_apex_02_state_infeasible_dp_downgrades_to_blocked(
    controller: APEXController,
    exposure_ledger: ExposureLedgerManager,
) -> None:
    """U-APEX-02: State-infeasible DP request downgrades to BLOCKED."""
    exposure_ledger.add_fact("subject-a", "attr:income")

    decision = controller.decide(
        SecurityMode.DP,
        _risk(10),
        _trust("PROVISIONAL"),
        "subject-a",
        "medical",
        "attr:income",
        "txn-1",
    )
    assert decision.mode == SecurityMode.BLOCKED
    assert decision.epsilon is None
    assert decision.rationale == "state_infeasible"


def test_u_apex_03_budget_infeasible_dp_downgrades_to_blocked(
    controller: APEXController,
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-APEX-03: Budget-infeasible DP request downgrades to BLOCKED."""
    ledger.consume("subject-a", 10.0)

    decision = controller.decide(
        SecurityMode.DP,
        _risk(10),
        _trust("PROVISIONAL"),
        "subject-a",
        "medical",
        "attr:income",
        "txn-1",
    )
    assert decision.mode == SecurityMode.BLOCKED
    assert decision.epsilon is None
    assert decision.rationale == "budget_infeasible"


def test_u_apex_04_successful_dp_allocation(
    controller: APEXController,
) -> None:
    """U-APEX-04: Successful DP allocation returns epsilon and 'allocated' rationale."""
    decision = controller.decide(
        SecurityMode.DP,
        _risk(10),
        _trust("PROVISIONAL"),
        "subject-a",
        "medical",
        "attr:income",
        "txn-1",
    )
    assert decision.mode == SecurityMode.DP
    assert decision.epsilon is not None
    assert decision.epsilon > 0
    assert decision.rationale == "allocated"


def test_u_apex_05_sd_zkp_requests_record_facts(
    controller: APEXController,
    exposure_ledger: ExposureLedgerManager,
) -> None:
    """U-APEX-05: SD/ZKP requests record novel facts and report the ledger's rationale."""
    decision = controller.decide(
        SecurityMode.SD,
        _risk(10),
        _trust("PROVISIONAL"),
        "subject-a",
        "medical",
        "attr:diagnosis",
        "txn-1",
    )
    assert decision.mode == SecurityMode.SD
    assert decision.epsilon is None
    assert decision.rationale == "newly_disclosed"
    assert exposure_ledger.contains_fact("subject-a", "attr:diagnosis") is True

    decision_again = controller.decide(
        SecurityMode.ZKP,
        _risk(10),
        _trust("PROVISIONAL"),
        "subject-a",
        "medical",
        "attr:diagnosis",
        "txn-1",
    )
    assert decision_again.rationale == "known_redundant"


def test_u_apex_06_plain_and_blocked_always_feasible(
    controller: APEXController,
    exposure_ledger: ExposureLedgerManager,
) -> None:
    """U-APEX-06: PLAIN/BLOCKED candidate modes are always feasible regardless of ledger state."""
    exposure_ledger.add_fact("subject-a", "attr:diagnosis")

    decision = controller.decide(
        SecurityMode.PLAIN,
        _risk(10),
        _trust("PROVISIONAL"),
        "subject-a",
        "medical",
        "attr:diagnosis",
        "txn-1",
    )
    assert decision.mode == SecurityMode.PLAIN
    assert decision.rationale == "not_applicable"

    decision = controller.decide(
        SecurityMode.BLOCKED,
        _risk(10),
        _trust("PROVISIONAL"),
        "subject-a",
        "medical",
        "attr:diagnosis",
        "txn-1",
    )
    assert decision.mode == SecurityMode.BLOCKED
    assert decision.rationale == "not_applicable"


def test_u_apex_07_recovery_logic_catches_value_error(
    controller: APEXController,
    audit_engine: AuditEngine,
) -> None:
    """U-APEX-07: Recovery Logic catches ValueError, returns a safe BLOCKED decision, audited."""
    before_count = audit_engine.count()

    decision = controller.decide(
        SecurityMode.DP,
        _risk(10),
        _trust("PROVISIONAL"),
        "",  # empty subject_id -> ExposureLedgerManager.check() raises ValueError
        "medical",
        "attr:income",
        "txn-failure-1",
    )

    assert decision.mode == SecurityMode.BLOCKED
    assert decision.epsilon is None
    assert decision.rationale == "apex_internal_error"

    assert audit_engine.count() == before_count + 1
    record = audit_engine.latest()
    assert record is not None
    assert record.transaction_id == "txn-failure-1"
    assert record.stage == "apex_control"
    assert record.security_mode == "BLOCKED"
    assert "apex_internal_error" in record.description


def test_u_apex_08_recovery_logic_catches_key_error(
    controller: APEXController,
    audit_engine: AuditEngine,
) -> None:
    """U-APEX-08: Recovery Logic catches KeyError, returns a safe BLOCKED decision, audited."""
    before_count = audit_engine.count()

    decision = controller.decide(
        SecurityMode.DP,
        _risk(10),
        _trust("SUPREME"),  # unknown trust tier -> reserve_factor() raises KeyError
        "subject-a",
        "medical",
        "attr:income",
        "txn-failure-2",
    )

    assert decision.mode == SecurityMode.BLOCKED
    assert decision.epsilon is None
    assert decision.rationale == "apex_internal_error"
    assert audit_engine.count() == before_count + 1


def test_u_apex_09_decide_never_raises(
    controller: APEXController,
) -> None:
    """U-APEX-09: decide() never raises, even under injected failures."""
    # A battery of malformed inputs that would raise inside the try block;
    # decide() must convert every one of them into a BLOCKED APEXDecision.
    bad_inputs = [
        ("", "medical", "attr:x"),
        ("subject-a", "", "attr:x"),
        ("subject-a", "medical", ""),
    ]
    for subject_id, domain, fact_id in bad_inputs:
        decision = controller.decide(
            SecurityMode.DP,
            _risk(10),
            _trust("PROVISIONAL"),
            subject_id,
            domain,
            fact_id,
            "txn-batch",
        )
        assert isinstance(decision, APEXDecision)
        assert decision.mode == SecurityMode.BLOCKED
        assert decision.rationale == "apex_internal_error"


def test_u_apex_10_resolve_conflict_handles_all_reason_codes() -> None:
    """U-APEX-10: _resolve_conflict handles all three reason codes deterministically."""
    assert _resolve_conflict("policy_forbidden") == APEXDecision(
        SecurityMode.BLOCKED, None, "policy_forbidden"
    )
    assert _resolve_conflict("state_infeasible") == APEXDecision(
        SecurityMode.BLOCKED, None, "state_infeasible"
    )
    assert _resolve_conflict("budget_infeasible") == APEXDecision(
        SecurityMode.BLOCKED, None, "budget_infeasible"
    )


def test_u_apex_11_resolve_conflict_rejects_unknown_reason_code() -> None:
    """U-APEX-11: _resolve_conflict raises ValueError for an unknown reason_code."""
    with pytest.raises(ValueError):
        _resolve_conflict("something_else")
