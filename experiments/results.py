"""
ACSO v2 — Results Export and Serialization.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Mapping


def export_results(
    base_dir: Path,
    summary_data: Mapping[str, Any],
    latency_data: list[Mapping[str, Any]],
    throughput_data: list[Mapping[str, Any]],
    memory_data: list[Mapping[str, Any]],
) -> None:
    """Export benchmark data to CSV, JSON, and Markdown summaries."""
    base_dir.mkdir(parents=True, exist_ok=True)

    # 1. Summary JSON
    summary_json_path = base_dir / "summary.json"
    with open(summary_json_path, "w", encoding="utf-8") as f:
        json.dump(summary_data, f, indent=2)

    # 2. Latency CSV
    if latency_data:
        latency_csv_path = base_dir / "latency.csv"
        with open(latency_csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=latency_data[0].keys())
            writer.writeheader()
            writer.writerows(latency_data)

    # 3. Throughput CSV
    if throughput_data:
        throughput_csv_path = base_dir / "throughput.csv"
        with open(throughput_csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=throughput_data[0].keys())
            writer.writeheader()
            writer.writerows(throughput_data)

    # 4. Memory CSV
    if memory_data:
        memory_csv_path = base_dir / "memory.csv"
        with open(memory_csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=memory_data[0].keys())
            writer.writeheader()
            writer.writerows(memory_data)

    # 5. Summary Markdown
    summary_md_path = base_dir / "summary.md"
    write_summary_md(summary_md_path, summary_data)


def write_summary_md(path: Path, summary: Mapping[str, Any]) -> None:
    """Generate Markdown summary containing metadata and core metrics tables."""
    lines = [
        "# ACSO v2 — Benchmark Summary Report",
        "",
        "## Reproducibility Metadata",
        "",
    ]
    metadata = summary.get("metadata", {})
    for k, v in metadata.items():
        lines.append(f"- **{k.replace('_', ' ').capitalize()}**: {v}")

    lines.extend([
        "",
        "## Core Latency Metrics",
        "",
        "| Component | Mean (s) | Median (s) | Min (s) | Max (s) | Std Dev (s) | p95 (s) | p99 (s) |",
        "|---|---|---|---|---|---|---|---|",
    ])

    for comp, metrics in summary.get("latencies", {}).items():
        lines.append(
            f"| {comp} | {metrics['mean']:.6f} | {metrics['median']:.6f} | "
            f"{metrics['min']:.6f} | {metrics['max']:.6f} | {metrics['std_dev']:.6f} | "
            f"{metrics['p95']:.6f} | {metrics['p99']:.6f} |"
        )

    lines.extend([
        "",
        "## Throughput and Scaling",
        "",
        "| Requests | Threads | Throughput (RPS) | CPU Time (s) |",
        "|---|---|---|---|",
    ])

    for row in summary.get("throughput", []):
        lines.append(
            f"| {row['requests']} | {row['threads']} | "
            f"{row['throughput_rps']:.2f} | {row['cpu_time_seconds']:.4f} |"
        )

    lines.extend([
        "",
        "## Resource Consumption",
        "",
        "| Workload Size | Memory Usage (MB) | Audit Count | Nonce Cache Size |",
        "|---|---|---|---|",
    ])

    for row in summary.get("scalability", []):
        lines.append(
            f"| {row['workload_size']} | {row['memory_mb']:.2f} | "
            f"{row['audit_count']} | {row['nonce_cache_size']} |"
        )

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
