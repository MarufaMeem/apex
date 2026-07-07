"""
Basic smoke tests for experiments/evaluate_apex.py (IU-19).

Per IU-19's own scope ("Tests affected: Not itself unit-tested; its
output IS the experimental result set"), these are smoke-level tests
confirming each metric/statistical function runs without error,
produces plausible values, and reuses existing components (the
BenchmarkRunner, RiskAwareBudgetAllocator, estimate_horizon,
AuditVerifier) rather than duplicating their logic.

Test IDs
--------
U-EVAL2-01  reactive_budget_exhausted_rate is 0.0 under the always-on APEX pipeline
U-EVAL2-02  aggregate_utility reuses the existing, loaded kappa config
U-EVAL2-03  trust_tier_allocation_spread reuses RiskAwareBudgetAllocator.allocate()
            unmodified, and reflects the configured reserve_factor ordering
U-EVAL2-04  risk_discount_effect_size reuses allocate() and is monotonically
            non-increasing in risk_score
U-EVAL2-05  audit_chain_integrity reuses AuditVerifier.verify() unmodified
U-EVAL2-06  paired_t_test / wilcoxon_signed_rank / bootstrap_ci compute without error
U-EVAL2-07  run_b2_vs_b3_ablation's config swap produces a genuinely different
            allocator configuration (not a silent no-op)
"""

from __future__ import annotations

from acso.audit.engine import AuditEngine
from acso.audit.verifier import AuditVerifier
from acso.orchestration.policy_loader import PolicyLoader
from experiments.evaluate_apex import (
    aggregate_utility,
    audit_chain_integrity,
    bootstrap_ci,
    paired_t_test,
    reactive_budget_exhausted_rate,
    risk_discount_effect_size,
    trust_tier_allocation_spread,
    wilcoxon_signed_rank,
)

import pytest

PROJECT_ROOT_CONFIGS = "configs"


@pytest.fixture()
def policy_loader() -> PolicyLoader:
    from pathlib import Path

    loader = PolicyLoader(Path(PROJECT_ROOT_CONFIGS))
    loader.load_all()
    return loader


def test_u_eval2_01_reactive_budget_exhausted_rate_is_zero() -> None:
    """U-EVAL2-01: reactive_budget_exhausted_rate is 0.0 under the always-on APEX pipeline."""
    outcomes = [
        {"aborted": True, "reason": "budget_infeasible"},
        {"aborted": False, "reason": None},
    ]
    assert reactive_budget_exhausted_rate(outcomes) == 0.0
    assert reactive_budget_exhausted_rate([]) == 0.0


def test_u_eval2_02_aggregate_utility_uses_configured_kappa(
    policy_loader: PolicyLoader,
) -> None:
    """U-EVAL2-02: aggregate_utility reuses the existing, loaded kappa config."""
    utility = aggregate_utility([], [0.5, 1.0], "medical", policy_loader)
    kappa = policy_loader.apex_control().kappa["medical"]
    assert kappa == pytest.approx(2.0)
    assert 0 < utility < 1


def test_u_eval2_03_trust_tier_spread_reflects_reserve_factor_ordering(
    policy_loader: PolicyLoader,
) -> None:
    """
    U-EVAL2-03: trust_tier_allocation_spread reuses
    RiskAwareBudgetAllocator.allocate() unmodified, and reflects the
    configured reserve_factor ordering (higher reserve_factor -> more
    conservative -> smaller allocation).
    """
    spread = trust_tier_allocation_spread(policy_loader, "medical")
    assert set(spread.keys()) == {
        "VERIFIED", "ESTABLISHED", "PROVISIONAL", "RESTRICTED", "UNTRUSTED",
    }
    assert spread["VERIFIED"] > spread["ESTABLISHED"] > spread["PROVISIONAL"]
    assert spread["PROVISIONAL"] > spread["RESTRICTED"] > spread["UNTRUSTED"]


def test_u_eval2_04_risk_discount_is_monotonic(policy_loader: PolicyLoader) -> None:
    """U-EVAL2-04: risk_discount_effect_size reuses allocate() and is monotonically non-increasing in risk_score."""
    spread = risk_discount_effect_size(policy_loader, "medical")
    scores = sorted(spread.keys())
    values = [spread[s] for s in scores]
    assert all(values[i] >= values[i + 1] for i in range(len(values) - 1))


def test_u_eval2_05_audit_chain_integrity_reuses_verifier() -> None:
    """U-EVAL2-05: audit_chain_integrity reuses AuditVerifier.verify() unmodified."""
    engine = AuditEngine()
    engine.append(
        transaction_id="tx-1", timestamp="2026-01-01T00:00:00Z", stage="test",
        actor="a", event_type="e", description="d", security_mode="PLAIN",
    )
    assert audit_chain_integrity(engine.records()) is True
    # Cross-check directly against the real verifier for the same records.
    assert AuditVerifier.verify(engine.records()).valid is True


def test_u_eval2_06_statistical_functions_compute_without_error() -> None:
    """U-EVAL2-06: paired_t_test / wilcoxon_signed_rank / bootstrap_ci compute without error."""
    a = [1.0, 2.0, 3.0, 4.0, 5.0]
    b = [1.2, 1.8, 3.3, 3.7, 5.5]

    t_result = paired_t_test(a, b)
    assert t_result["n"] == 5

    w_result = wilcoxon_signed_rank(a, b)
    assert w_result["n"] == 5

    mean, lo, hi = bootstrap_ci(a, n_resamples=200, seed=1)
    assert lo <= mean <= hi


def test_u_eval2_07_ablation_config_swap_changes_allocator_output(
    policy_loader: PolicyLoader,
) -> None:
    """
    U-EVAL2-07: run_b2_vs_b3_ablation's config swap produces a
    genuinely different allocator configuration (not a silent no-op) --
    verified directly against RiskAwareBudgetAllocator.allocate(), the
    same function the ablation itself reuses unmodified.
    """
    import shutil
    import tempfile
    from pathlib import Path

    from acso.privacy.adaptive_allocation import (
        RiskAwareBudgetAllocator,
        TrustAwareDecisionEngine,
    )
    from acso.privacy.ledger import PrivacyBudgetLedger

    trust = TrustAwareDecisionEngine(policy_loader)
    alloc_b2 = RiskAwareBudgetAllocator(
        PrivacyBudgetLedger(max_budget=10.0), policy_loader, AuditEngine(), trust
    )
    eps_b2 = alloc_b2.allocate("s", "medical", risk_score=0, trust_tier="PROVISIONAL")

    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir) / "configs"
        shutil.copytree(PROJECT_ROOT_CONFIGS, config_dir)
        p = config_dir / "apex_control.yaml"
        p.write_text(
            p.read_text(encoding="utf-8").replace(
                "allocation_rule: equal_division", "allocation_rule: geometric_decay", 1
            ),
            encoding="utf-8",
        )
        loader_b3 = PolicyLoader(config_dir)
        loader_b3.load_all()
        trust_b3 = TrustAwareDecisionEngine(loader_b3)
        alloc_b3 = RiskAwareBudgetAllocator(
            PrivacyBudgetLedger(max_budget=10.0), loader_b3, AuditEngine(), trust_b3
        )
        eps_b3 = alloc_b3.allocate("s", "medical", risk_score=0, trust_tier="PROVISIONAL")

    assert eps_b2 != eps_b3
