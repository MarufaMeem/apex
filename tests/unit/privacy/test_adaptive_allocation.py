"""
Unit tests for acso.privacy.adaptive_allocation.

Test IDs
--------
U-ALLOC-01  reserve_factor returns configured value per tier
U-ALLOC-02  reserve_factor raises KeyError for unknown tier
U-ALLOC-03  estimate_horizon falls back to configured default with no history
U-ALLOC-04  estimate_horizon caps at configured default when history exceeds it
U-ALLOC-05  estimate_horizon counts only DP-mode records for the given subject
U-ALLOC-06  allocate returns None when remaining budget is zero
U-ALLOC-07  allocate returns a positive epsilon within remaining budget
U-ALLOC-08  Higher risk_score yields a smaller allocation
U-ALLOC-09  allocate never exceeds remaining budget
U-ALLOC-10  allocate uses geometric_decay when configured
U-ALLOC-11  Empty subject_id/domain raise ValueError
U-ALLOC-12  risk_score out of [0,100] raises ValueError
U-ALLOC-13  Theorem 1: cumulative equal_division spend never exceeds starting budget
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from acso.audit.engine import AuditEngine
from acso.orchestration.policy_loader import PolicyLoader
from acso.privacy.adaptive_allocation import (
    RiskAwareBudgetAllocator,
    TrustAwareDecisionEngine,
    estimate_horizon,
)
from acso.privacy.ledger import PrivacyBudgetLedger

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG_DIR = PROJECT_ROOT / "configs"


def _copy_configs_to(tmp_path: Path) -> Path:
    config_dir = tmp_path / "configs"
    shutil.copytree(DEFAULT_CONFIG_DIR, config_dir)
    return config_dir


@pytest.fixture()
def policy_loader() -> PolicyLoader:
    loader = PolicyLoader(DEFAULT_CONFIG_DIR)
    loader.load_all()
    return loader


@pytest.fixture()
def ledger() -> PrivacyBudgetLedger:
    return PrivacyBudgetLedger(max_budget=10.0)


@pytest.fixture()
def audit_engine() -> AuditEngine:
    return AuditEngine()


@pytest.fixture()
def trust_engine(policy_loader: PolicyLoader) -> TrustAwareDecisionEngine:
    return TrustAwareDecisionEngine(policy_loader)


@pytest.fixture()
def allocator(
    ledger: PrivacyBudgetLedger,
    policy_loader: PolicyLoader,
    audit_engine: AuditEngine,
    trust_engine: TrustAwareDecisionEngine,
) -> RiskAwareBudgetAllocator:
    return RiskAwareBudgetAllocator(ledger, policy_loader, audit_engine, trust_engine)


def _add_dp_record(audit_engine: AuditEngine, subject_id: str) -> None:
    audit_engine.append(
        transaction_id="txn-1",
        timestamp="2026-01-01T00:00:00+00:00",
        stage="security_transform",
        actor=subject_id,
        event_type="orchestration",
        description="test record",
        security_mode="DP",
    )


def test_u_alloc_01_reserve_factor_returns_configured_value(
    trust_engine: TrustAwareDecisionEngine,
) -> None:
    """U-ALLOC-01: reserve_factor returns configured value per tier."""
    assert trust_engine.reserve_factor("VERIFIED") == pytest.approx(0.7)
    assert trust_engine.reserve_factor("UNTRUSTED") == pytest.approx(1.6)


def test_u_alloc_02_reserve_factor_raises_for_unknown_tier(
    trust_engine: TrustAwareDecisionEngine,
) -> None:
    """U-ALLOC-02: reserve_factor raises KeyError for unknown tier."""
    with pytest.raises(KeyError):
        trust_engine.reserve_factor("SUPREME")


def test_u_alloc_03_estimate_horizon_falls_back_to_default(
    audit_engine: AuditEngine,
    policy_loader: PolicyLoader,
) -> None:
    """U-ALLOC-03: estimate_horizon falls back to configured default with no history."""
    horizon = estimate_horizon("subject-a", "medical", audit_engine, policy_loader)
    assert horizon == 20  # configs/apex_control.yaml: horizons.medical


def test_u_alloc_04_estimate_horizon_caps_at_default(
    audit_engine: AuditEngine,
    policy_loader: PolicyLoader,
) -> None:
    """U-ALLOC-04: estimate_horizon caps at configured default when history exceeds it."""
    for _ in range(25):
        _add_dp_record(audit_engine, "subject-a")

    horizon = estimate_horizon("subject-a", "medical", audit_engine, policy_loader)
    assert horizon == 20  # capped, not 25


def test_u_alloc_05_estimate_horizon_counts_only_matching_subject(
    audit_engine: AuditEngine,
    policy_loader: PolicyLoader,
) -> None:
    """U-ALLOC-05: estimate_horizon counts only DP-mode records for the given subject."""
    for _ in range(5):
        _add_dp_record(audit_engine, "subject-a")
    for _ in range(3):
        _add_dp_record(audit_engine, "subject-b")
    audit_engine.append(
        transaction_id="txn-2",
        timestamp="2026-01-01T00:00:00+00:00",
        stage="security_transform",
        actor="subject-a",
        event_type="orchestration",
        description="non-DP record",
        security_mode="SD",
    )

    horizon_a = estimate_horizon("subject-a", "medical", audit_engine, policy_loader)
    horizon_b = estimate_horizon("subject-b", "medical", audit_engine, policy_loader)
    assert horizon_a == 5
    assert horizon_b == 3


def test_u_alloc_06_allocate_returns_none_when_budget_exhausted(
    allocator: RiskAwareBudgetAllocator,
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-ALLOC-06: allocate returns None when remaining budget is zero."""
    ledger.consume("subject-a", 10.0)
    result = allocator.allocate("subject-a", "medical", risk_score=10, trust_tier="PROVISIONAL")
    assert result is None


def test_u_alloc_07_allocate_returns_positive_epsilon(
    allocator: RiskAwareBudgetAllocator,
) -> None:
    """U-ALLOC-07: allocate returns a positive epsilon within remaining budget."""
    epsilon = allocator.allocate(
        "subject-a", "medical", risk_score=10, trust_tier="PROVISIONAL"
    )
    assert epsilon is not None
    assert 0 < epsilon <= 10.0


def test_u_alloc_08_higher_risk_yields_smaller_allocation(
    ledger: PrivacyBudgetLedger,
    policy_loader: PolicyLoader,
    audit_engine: AuditEngine,
    trust_engine: TrustAwareDecisionEngine,
) -> None:
    """U-ALLOC-08: Higher risk_score yields a smaller allocation."""
    allocator_low_risk = RiskAwareBudgetAllocator(
        PrivacyBudgetLedger(max_budget=10.0), policy_loader, AuditEngine(), trust_engine
    )
    allocator_high_risk = RiskAwareBudgetAllocator(
        PrivacyBudgetLedger(max_budget=10.0), policy_loader, AuditEngine(), trust_engine
    )

    low = allocator_low_risk.allocate(
        "subject-a", "medical", risk_score=0, trust_tier="PROVISIONAL"
    )
    high = allocator_high_risk.allocate(
        "subject-a", "medical", risk_score=100, trust_tier="PROVISIONAL"
    )
    assert low is not None and high is not None
    assert high < low


def test_u_alloc_09_allocate_never_exceeds_remaining_budget(
    allocator: RiskAwareBudgetAllocator,
    ledger: PrivacyBudgetLedger,
) -> None:
    """U-ALLOC-09: allocate never exceeds remaining budget."""
    ledger.consume("subject-a", 9.95)
    epsilon = allocator.allocate(
        "subject-a", "medical", risk_score=0, trust_tier="VERIFIED"
    )
    assert epsilon is not None
    assert epsilon <= 0.05 + 1e-9


def test_u_alloc_10_allocate_uses_geometric_decay_when_configured(
    tmp_path: Path,
    ledger: PrivacyBudgetLedger,
    audit_engine: AuditEngine,
) -> None:
    """U-ALLOC-10: allocate uses geometric_decay when configured."""
    config_dir = _copy_configs_to(tmp_path)
    apex_control_path = config_dir / "apex_control.yaml"
    apex_control_path.write_text(
        apex_control_path.read_text(encoding="utf-8").replace(
            "allocation_rule: equal_division",
            "allocation_rule: geometric_decay",
            1,
        ),
        encoding="utf-8",
    )

    loader = PolicyLoader(config_dir)
    loader.load_all()
    trust_engine = TrustAwareDecisionEngine(loader)
    allocator = RiskAwareBudgetAllocator(ledger, loader, audit_engine, trust_engine)

    epsilon = allocator.allocate(
        "subject-a", "medical", risk_score=0, trust_tier="PROVISIONAL"
    )
    assert epsilon is not None
    assert 0 < epsilon <= 10.0

    # Sanity check against Equation 11 directly (N_rem=20 with no history, gamma=0.85).
    gamma = 0.85
    horizon = 20
    expected_base = 10.0 * (1 - gamma) / (1 - gamma ** (horizon + 1))
    assert epsilon == pytest.approx(expected_base)


def test_u_alloc_11_empty_identifiers_raise_value_error(
    allocator: RiskAwareBudgetAllocator,
) -> None:
    """U-ALLOC-11: Empty subject_id/domain raise ValueError."""
    with pytest.raises(ValueError):
        allocator.allocate("", "medical", risk_score=10, trust_tier="PROVISIONAL")
    with pytest.raises(ValueError):
        allocator.allocate("subject-a", "", risk_score=10, trust_tier="PROVISIONAL")


def test_u_alloc_12_risk_score_out_of_range_raises_value_error(
    allocator: RiskAwareBudgetAllocator,
) -> None:
    """U-ALLOC-12: risk_score out of [0,100] raises ValueError."""
    with pytest.raises(ValueError):
        allocator.allocate("subject-a", "medical", risk_score=-1, trust_tier="PROVISIONAL")
    with pytest.raises(ValueError):
        allocator.allocate("subject-a", "medical", risk_score=101, trust_tier="PROVISIONAL")


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5])
def test_u_alloc_13_theorem_1_budget_safety_invariant(
    policy_loader: PolicyLoader,
    seed: int,
) -> None:
    """
    U-ALLOC-13: Theorem 1 (Budget-Safety Invariant), simulated directly.

    Under the equal-division rule, if the actual number of DP-mode
    requests does not exceed the estimated horizon, cumulative spend
    never exceeds the starting budget (Blueprint Part 5.13).
    """
    import random

    rng = random.Random(seed)
    ledger = PrivacyBudgetLedger(max_budget=10.0)
    audit_engine = AuditEngine()
    trust_engine = TrustAwareDecisionEngine(policy_loader)
    allocator = RiskAwareBudgetAllocator(ledger, policy_loader, audit_engine, trust_engine)

    starting_budget = ledger.max_budget
    horizon = policy_loader.apex_control().horizons["medical"]
    total_spent = 0.0

    for _ in range(horizon):
        risk_score = rng.randint(0, 100)
        epsilon = allocator.allocate(
            "subject-a", "medical", risk_score=risk_score, trust_tier="PROVISIONAL"
        )
        if epsilon is None:
            break
        ledger.consume("subject-a", epsilon)
        _add_dp_record(audit_engine, "subject-a")
        total_spent += epsilon

        assert total_spent <= starting_budget + 1e-9
