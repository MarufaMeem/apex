"""
ACSO v2 -- APEX behavior evaluation.

Evaluates the already-implemented APEX behavior (pipeline Stage 5b,
IU-07) by running a synthetic workload through the existing,
unmodified SecurityOrchestrator and summarizing outcomes read from its
own existing audit trail. Reuses experiments/benchmark.py's
BenchmarkRunner for orchestrator construction and
experiments/datasets.py's generate_dataset() for request generation --
does not construct a parallel orchestrator, pipeline, or dataset
generator, and does not modify acso/orchestration/pipeline.py or any
runtime service behavior.

Architectural limitation (documented, not worked around)
----------------------------------------------------------
A true "B0 -- APEX entirely disabled" baseline, as the Research
Implementation Blueprint's Part 11.3 originally envisioned, is not
achievable: no APEX_ENABLED-style on/off gate was ever implemented in
acso/orchestration/pipeline.py (confirmed by inspection -- Stage 5b's
APEXController.decide() call is unconditional once SecurityOrchestrator
is constructed; IU-07 only made the *controller instance* optional via
a backward-compatible default-construction fallback, not the *stage
itself* skippable). Adding such a gate would be a runtime behavior
change to pipeline.py, out of scope for this unit. This module
therefore reports descriptive statistics about APEX's actual, always-
on behavior across a synthetic workload -- not a before/after
comparison.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any

from acso.core.exceptions import (
    ACSORootError,
    BudgetExhausted,
    InsufficientDataError,
    PipelineAborted,
)
from experiments.benchmark import BenchmarkRunner
from experiments.datasets import generate_dataset
from experiments.reproducibility import get_reproducibility_metadata

_RESULTS_DIR = Path(__file__).parent.parent / "results"
_RATIONALE_RE = re.compile(r"rationale='([^']*)'")


def evaluate_apex_behavior(size: int = 200, seed: int = 42) -> dict[str, Any]:
    """
    Run ``size`` synthetic requests through the existing, unmodified
    SecurityOrchestrator (reused from BenchmarkRunner, not a parallel
    construction) and summarize APEX's Stage 5b decisions from the
    existing, shared audit trail.

    Parameters
    ----------
    size : int
        Number of synthetic requests to process.
    seed : int
        Seed for both request generation (datasets.generate_dataset)
        and the orchestrator's own SeededRandomnessSource (matching
        BenchmarkRunner's existing reproducibility convention).

    Returns
    -------
    dict
        Reproducibility metadata, per-request outcome counts (from the
        pipeline's own return value / raised exceptions -- not
        reimplemented decision logic), and APEX rationale counts
        parsed from the existing audit trail's own description field.
    """
    runner = BenchmarkRunner(seed=seed)
    orchestrator = runner.orchestrator
    audit_engine = runner.audit_engine

    outcomes: Counter[str] = Counter()
    for request in generate_dataset(size, seed=seed):
        runner.nonce_manager._used_nonces.clear()
        try:
            orchestrator.process(request)
            outcomes["completed"] += 1
        except PipelineAborted as exc:
            outcomes[f"aborted:{exc.reason}"] += 1
        except BudgetExhausted:
            outcomes["budget_exhausted"] += 1
        except InsufficientDataError:
            # A genuine, pre-existing characteristic of generate_dataset()
            # (experiments/datasets.py): it can produce a request whose
            # context lacks keys a chosen ZKP predicate requires. This
            # is not something this evaluation fixes or works around --
            # it is recorded as an observed outcome of the existing
            # dataset generator interacting with the existing pipeline.
            outcomes["insufficient_data"] += 1
        except ACSORootError as exc:
            outcomes[f"other_error:{type(exc).__name__}"] += 1

    apex_records = [
        r for r in audit_engine.records() if r.stage == "stage-5b-apex_control"
    ]
    rationale_counts: Counter[str] = Counter()
    for record in apex_records:
        match = _RATIONALE_RE.search(record.description)
        if match:
            rationale_counts[match.group(1)] += 1

    return {
        "metadata": get_reproducibility_metadata(seed),
        "requests_processed": size,
        "outcomes": dict(outcomes),
        "apex_decision_count": len(apex_records),
        "apex_rationale_counts": dict(rationale_counts),
        "architectural_limitation": (
            "No APEX_ENABLED gate exists in pipeline.py; this reports "
            "APEX's actual always-on behavior, not a B0-vs-APEX "
            "comparison. See module docstring."
        ),
    }


if __name__ == "__main__":
    import json

    result = evaluate_apex_behavior()
    _RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = _RESULTS_DIR / "apex_evaluation.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    print(f"[+] APEX evaluation written to {out_path}")
    print(json.dumps(result, indent=2))
