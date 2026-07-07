"""
Lightweight validation tests for the ACSO v2 Benchmarking Harness.
"""

from pathlib import Path
import tempfile
import pytest

from experiments.benchmark import BenchmarkRunner
from experiments.datasets import generate_dataset
from experiments.metrics import compute_metrics, compute_percentile
from experiments.reproducibility import get_reproducibility_metadata
from experiments.results import export_results


def test_dataset_generation() -> None:
    """Verify deterministic dataset generation."""
    dataset = list(generate_dataset(size=10, seed=123))
    assert len(dataset) == 10
    
    # Confirm determinism
    dataset2 = list(generate_dataset(size=10, seed=123))
    assert [r.requester for r in dataset] == [r.requester for r in dataset2]
    assert [r.task for r in dataset] == [r.task for r in dataset2]


def test_metrics_calculation() -> None:
    """Verify statistical calculation calculations."""
    durations = [1.0, 2.0, 3.0, 4.0, 5.0]
    metrics = compute_metrics(durations, total_time_seconds=15.0, memory_bytes=1024, cpu_seconds=2.0)
    
    assert metrics["mean"] == 3.0
    assert metrics["median"] == 3.0
    assert metrics["min"] == 1.0
    assert metrics["max"] == 5.0
    assert metrics["std_dev"] == pytest.approx(1.581138, rel=1e-5)
    assert metrics["p95"] == 4.8
    assert metrics["p99"] == 4.96
    assert metrics["throughput_rps"] == pytest.approx(5.0 / 15.0)
    assert metrics["memory_mb"] == pytest.approx(1024 / (1024 * 1024))
    assert metrics["cpu_time_seconds"] == 2.0


def test_percentile_empty() -> None:
    """Verify empty input returns 0."""
    assert compute_percentile([], 95.0) == 0.0


def test_export_serialization() -> None:
    """Verify result serialization creates correct formats."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        
        metadata = get_reproducibility_metadata(seed=42)
        summary_data = {
            "metadata": metadata,
            "latencies": {
                "risk_analysis": {
                    "mean": 0.01, "median": 0.01, "min": 0.005, "max": 0.02,
                    "std_dev": 0.002, "p95": 0.018, "p99": 0.019
                }
            },
            "throughput": [{"requests": 10, "threads": 1, "throughput_rps": 100.0, "cpu_time_seconds": 0.1}],
            "scalability": [{"workload_size": 10, "memory_mb": 15.0, "audit_count": 10, "nonce_cache_size": 10}]
        }
        
        latency_rows = [{"component": "risk_analysis", "iteration": 0, "latency_seconds": 0.01}]
        throughput_rows = [{"requests": 10, "threads": 1, "total_time_seconds": 0.1, "cpu_time_seconds": 0.1, "throughput_rps": 100.0}]
        scalability_rows = [{"workload_size": 10, "memory_mb": 15.0, "audit_count": 10, "nonce_cache_size": 10, "execution_time_seconds": 0.1}]
        
        export_results(tmp_path, summary_data, latency_rows, throughput_rows, scalability_rows)
        
        assert (tmp_path / "summary.json").exists()
        assert (tmp_path / "summary.md").exists()
        assert (tmp_path / "latency.csv").exists()
        assert (tmp_path / "throughput.csv").exists()
        assert (tmp_path / "memory.csv").exists()


def test_benchmark_runner_lightweight() -> None:
    """Verify the benchmark runner executes without failure on single iteration."""
    runner = BenchmarkRunner(seed=99)
    latencies = runner.measure_component_latencies(iterations=2)
    assert len(latencies) == 14
    for k, v in latencies.items():
        assert len(v) == 2
        
    total, cpu = runner.run_throughput(requests_count=5, threads=2)
    assert total > 0.0
    assert cpu >= 0.0
