"""
ACSO v2 — Statistical Metrics collection.
"""

from __future__ import annotations

import math
from typing import Sequence


def compute_percentile(data: Sequence[float], percentile: float) -> float:
    """Compute the percentile of a sorted list of numbers."""
    if not data:
        return 0.0
    sorted_data = sorted(data)
    k = (len(sorted_data) - 1) * (percentile / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_data[int(k)]
    d0 = sorted_data[int(f)] * (c - k)
    d1 = sorted_data[int(c)] * (k - f)
    return d0 + d1


def compute_metrics(
    durations_seconds: Sequence[float], total_time_seconds: float, memory_bytes: float = 0.0, cpu_seconds: float = 0.0
) -> dict[str, float]:
    """Compute benchmark statistics."""
    if not durations_seconds:
        return {
            "mean": 0.0,
            "median": 0.0,
            "min": 0.0,
            "max": 0.0,
            "std_dev": 0.0,
            "p95": 0.0,
            "p99": 0.0,
            "throughput_rps": 0.0,
            "memory_mb": 0.0,
            "cpu_time_seconds": 0.0,
        }

    n = len(durations_seconds)
    mean_val = sum(durations_seconds) / n
    variance = sum((x - mean_val) ** 2 for x in durations_seconds) / max(1, n - 1)
    std_dev = math.sqrt(variance)

    sorted_durations = sorted(durations_seconds)
    median_val = compute_percentile(sorted_durations, 50.0)
    p95 = compute_percentile(sorted_durations, 95.0)
    p99 = compute_percentile(sorted_durations, 99.0)

    throughput = n / total_time_seconds if total_time_seconds > 0 else 0.0

    return {
        "mean": mean_val,
        "median": median_val,
        "min": sorted_durations[0],
        "max": sorted_durations[-1],
        "std_dev": std_dev,
        "p95": p95,
        "p99": p99,
        "throughput_rps": throughput,
        "memory_mb": memory_bytes / (1024 * 1024),
        "cpu_time_seconds": cpu_seconds,
    }
