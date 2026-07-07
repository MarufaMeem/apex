"""
Basic smoke tests for experiments/synthetic_workload.py (IU-18).

Per IU-18's own scope, this module is not itself unit-tested beyond a
basic smoke test -- its OUTPUT is what a future evaluation unit
analyzes. These tests confirm it reuses the existing pipeline/dataset
generator rather than introducing a parallel implementation, and that
the required functions behave sanely.

Test IDs
--------
U-SWL-01  generate_sequence() is deterministic for a given seed
U-SWL-02  generate_sequence() uses a single, consistent subject throughout
U-SWL-03  run_sequence() reuses the existing BenchmarkRunner/orchestrator
U-SWL-04  run_sequence() returns exactly one outcome per input request
U-SWL-05  Invalid arguments raise ValueError
"""

from __future__ import annotations

from unittest.mock import patch

from experiments.benchmark import BenchmarkRunner
from experiments.synthetic_workload import generate_sequence, run_sequence

import pytest


def test_u_swl_01_generate_sequence_is_deterministic() -> None:
    """U-SWL-01: generate_sequence() is deterministic for a given seed."""
    seq_a = generate_sequence(
        "hospital-agent-01", "medical", "poisson", {"DP": 1.0}, seed=7, length=5
    )
    seq_b = generate_sequence(
        "hospital-agent-01", "medical", "poisson", {"DP": 1.0}, seed=7, length=5
    )
    assert [s.request.task for s in seq_a] == [s.request.task for s in seq_b]
    assert [s.arrival_offset_seconds for s in seq_a] == [
        s.arrival_offset_seconds for s in seq_b
    ]


def test_u_swl_02_single_consistent_subject() -> None:
    """U-SWL-02: generate_sequence() uses a single, consistent subject throughout."""
    seq = generate_sequence(
        "hospital-agent-01", "medical", "uniform", {"DP": 1.0}, seed=3, length=10
    )
    assert all(s.request.requester == "hospital-agent-01" for s in seq)
    assert all(s.request.domain == "medical" for s in seq)


def test_u_swl_03_run_sequence_uses_existing_benchmark_runner() -> None:
    """U-SWL-03: run_sequence() reuses the existing BenchmarkRunner/orchestrator."""
    seq = generate_sequence(
        "hospital-agent-01", "medical", "poisson", {"DP": 1.0}, seed=5, length=2
    )
    with patch(
        "experiments.benchmark.BenchmarkRunner", wraps=BenchmarkRunner
    ) as mock_runner_cls:
        run_sequence(seq)
        mock_runner_cls.assert_called_once()


def test_u_swl_04_one_outcome_per_request() -> None:
    """U-SWL-04: run_sequence() returns exactly one outcome per input request."""
    seq = generate_sequence(
        "hospital-agent-01", "medical", "poisson", {"DP": 0.5, "ZKP": 0.5}, seed=9, length=6
    )
    outcomes = run_sequence(seq)
    assert len(outcomes) == 6
    for outcome in outcomes:
        assert set(outcome.keys()) == {
            "transaction_id", "security_mode", "arrival_offset_seconds",
            "aborted", "reason",
        }
        assert outcome["aborted"] in (True, False)


def test_u_swl_05_invalid_arguments_raise_value_error() -> None:
    """U-SWL-05: Invalid arguments raise ValueError."""
    with pytest.raises(ValueError):
        generate_sequence("", "medical", "poisson", {}, seed=1)
    with pytest.raises(ValueError):
        generate_sequence("hospital-agent-01", "", "poisson", {}, seed=1)
    with pytest.raises(ValueError):
        generate_sequence("hospital-agent-01", "medical", "not_a_process", {}, seed=1)
    with pytest.raises(ValueError):
        generate_sequence("hospital-agent-01", "medical", "poisson", {}, seed=1, length=0)
