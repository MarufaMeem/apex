# ACSO v2 — Cryptographic Orchestration Experiments

This document provides a guide to reproducing the experimental results and performance benchmarks of ACSO v2. The benchmark harness is designed for publication-quality validation of multi-agent security pipeline overheads.

## Design and Methodology

The experimental framework measures three core axes of the security orchestrator:

1. **Component-level Latency**: Isolates timing across all 14 principal security orchestration steps:
   - Orchestrator (E2E)
   - Risk Analysis
   - Trust Evaluation
   - Strategy Selection
   - Policy Evaluation
   - Selective Disclosure
   - ZKP Proof Generation & Verification
   - Differential Privacy
   - HMAC Sealing & Verification
   - Nonce Verification
   - Audit Log Append & Verification

2. **Throughput Scaling**: Stress-tests request handling under multithreaded concurrency (1 to 8 threads) with increasing requests volumes (up to 10,000 requests).

3. **Scalability Analysis**: Monitors memory growth, audit log state accumulation, and execution timing scaling linearly up to 100,000 requests.

## How to Run

To run the complete benchmark suite:

```bash
python -m experiments.experiment_runner
```

To run a fast validation benchmark (useful for testing correctness without waiting for large workloads):

```bash
python -m experiments.experiment_runner --fast --iterations 5
```

## Outputs

All outputs are saved deterministically under the `results/` directory:
- `latency.csv`: Raw iteration latencies per component.
- `throughput.csv`: Execution statistics per request-thread combination.
- `memory.csv`: Scalability resource utilization metrics.
- `summary.json`: Aggregated metrics dictionary with standard deviation, p95, and p99 percentiles.
- `summary.md`: A publication-ready markdown summary table.
