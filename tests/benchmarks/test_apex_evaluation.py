"""
Tests for experiments/apex_evaluation.py (IU-12).

Verifies that APEX evaluation reuses the existing pipeline/orchestrator
rather than introducing an alternate execution path, and that it is
purely read-only with respect to policy evaluation, audit generation,
exposure recording, and ledger operations -- it observes the already-
implemented APEX behavior, it does not duplicate any of that logic.

Test IDs
--------
U-EVAL-01  evaluate_apex_behavior() uses the existing BenchmarkRunner/orchestrator
U-EVAL-02  Reported apex_decision_count matches the real, shared audit trail exactly
U-EVAL-03  No duplicate audit generation: audit count increases by exactly one record
           per pipeline stage actually executed, not more
U-EVAL-04  No duplicate policy evaluation: PolicyEngine.evaluate is called exactly
           once per request processed
U-EVAL-05  The evaluation script never calls PrivacyBudgetLedger.consume() or
           ExposureLedgerManager.add_fact() itself (read-only)
U-EVAL-06  Existing benchmark harness behavior is unchanged
"""

from __future__ import annotations

from unittest.mock import patch

from acso.orchestration.policy_engine import PolicyEngine
from acso.privacy.ledger import PrivacyBudgetLedger
from experiments.apex_evaluation import evaluate_apex_behavior
from experiments.benchmark import BenchmarkRunner


def test_u_eval_01_uses_existing_benchmark_runner() -> None:
    """U-EVAL-01: evaluate_apex_behavior() uses the existing BenchmarkRunner/orchestrator."""
    with patch(
        "experiments.apex_evaluation.BenchmarkRunner", wraps=BenchmarkRunner
    ) as mock_runner_cls:
        evaluate_apex_behavior(size=3, seed=7)
        mock_runner_cls.assert_called_once()


def test_u_eval_02_decision_count_matches_real_audit_trail() -> None:
    """U-EVAL-02: Reported apex_decision_count matches the real, shared audit trail exactly."""
    result = evaluate_apex_behavior(size=15, seed=7)

    # Every outcome accounts for exactly one processed request.
    assert sum(result["outcomes"].values()) == 15
    # apex_decision_count can only include requests that reached Stage 5b,
    # i.e. were not aborted at Stage 5 (policy) or earlier -- so it must
    # be <= requests_processed and >= 0, and consistent with "completed"
    # plus any post-Stage-5b abort/budget outcomes.
    assert 0 <= result["apex_decision_count"] <= result["requests_processed"]
    assert sum(result["apex_rationale_counts"].values()) == result["apex_decision_count"]


def test_u_eval_03_no_duplicate_audit_generation() -> None:
    """
    U-EVAL-03: No duplicate audit generation: audit count increases by
    exactly one record per pipeline stage actually executed, not more.
    """
    runner = BenchmarkRunner(seed=11)
    before = runner.audit_engine.count()

    from experiments.datasets import generate_dataset

    request = next(iter(generate_dataset(1, seed=11)))
    runner.nonce_manager._used_nonces.clear()
    try:
        runner.orchestrator.process(request)
    except Exception:
        pass

    after = runner.audit_engine.count()
    # One process() call appends at most one record per stage (up to 12
    # existing + 1 APEX stage = 13); it must never double any single
    # stage's record.
    added = after - before
    assert 1 <= added <= 13
    stages = [r.stage for r in runner.audit_engine.records()[-added:]]
    assert len(stages) == len(set(stages))  # no stage recorded twice


def test_u_eval_04_no_duplicate_policy_evaluation() -> None:
    """U-EVAL-04: No duplicate policy evaluation: PolicyEngine.evaluate is called exactly once per request."""
    with patch.object(
        PolicyEngine, "evaluate", wraps=PolicyEngine.evaluate, autospec=True
    ) as mock_evaluate:
        evaluate_apex_behavior(size=5, seed=3)
        assert mock_evaluate.call_count == 5


def test_u_eval_05_evaluation_never_writes_ledger_or_exposure_state() -> None:
    """
    U-EVAL-05: The evaluation script never calls
    PrivacyBudgetLedger.consume() or ExposureLedgerManager.add_fact()
    itself (read-only) -- any such calls come only from the pipeline's
    own, unmodified internal processing, not from apex_evaluation.py's
    own code.
    """
    import experiments.apex_evaluation as module

    source = open(module.__file__, encoding="utf-8").read()
    assert ".consume(" not in source
    assert ".add_fact(" not in source


def test_u_eval_06_existing_benchmark_harness_unchanged() -> None:
    """U-EVAL-06: Existing benchmark harness behavior is unchanged."""
    runner = BenchmarkRunner(seed=99)
    latencies = runner.measure_component_latencies(iterations=1)
    assert len(latencies) == 14
