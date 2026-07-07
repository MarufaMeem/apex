"""
ACSO v2 -- Synthetic Workload Generator (APEX evaluation protocol,
Research Implementation Blueprint Part 11.1-11.2).

Generates per-subject synthetic request sequences and runs them
through the existing, live, fully-wired SecurityOrchestrator pipeline
(not an offline mock). Reuses experiments/datasets.py's existing
request-shape generation (domain/task/context choices) and
experiments/benchmark.py's existing BenchmarkRunner orchestrator-
construction pattern -- does not reimplement either, and does not
construct a parallel orchestrator or pipeline.

Architectural limitation (documented, not worked around)
----------------------------------------------------------
``mode_mix`` (target proportions among DP/ZKP/SD/PLAIN) cannot force a
request's actual security_mode: that decision belongs solely to the
existing, unmodified StrategySelector (Stage 4), based on risk, trust,
and domain -- duplicating or bypassing that logic here would violate
"do not duplicate orchestration logic". ``generate_sequence`` therefore
accepts and records ``mode_mix`` as the experiment's *target* mix (for
IU-19 to compare against the *actual* observed mode distribution after
running the sequence), not a literal control knob. This matches the
blueprint's own framing (Part 11.4 analyzes observed outcomes; it does
not claim mode_mix is enforced upstream of the pipeline).
"""

from __future__ import annotations

import random
from dataclasses import dataclass, replace
from typing import Any, Literal

from acso.core.exceptions import ACSORootError
from acso.message.format import AgentRequest
from experiments.datasets import generate_synthetic_request

ArrivalProcess = Literal["poisson", "uniform"]


@dataclass(frozen=True)
class SequenceRequest:
    """One request in a generated sequence, with its synthetic arrival offset."""

    request: AgentRequest
    arrival_offset_seconds: float


def generate_sequence(
    subject: str,
    domain: str,
    arrival_process: ArrivalProcess,
    mode_mix: dict[str, float],
    seed: int,
    length: int = 20,
) -> list[SequenceRequest]:
    """
    Generate a deterministic sequence of ``length`` synthetic requests
    for a single (subject, domain) pair (Blueprint Part 11.1).

    Parameters
    ----------
    subject : str
        ACSO agent identity used as ``requester`` for every request in
        the sequence. Unlike ``datasets.generate_dataset()`` (which
        picks a random requester per request for population-level
        benchmarking), this evaluation protocol requires a single,
        consistent subject so per-subject budget/exposure state can be
        observed evolving across the sequence.
    domain : str
        Domain for every request in the sequence.
    arrival_process : "poisson" or "uniform"
        Distribution used to synthesize each request's
        ``arrival_offset_seconds`` relative to the sequence start. This
        is metadata only -- the pipeline processes requests
        synchronously regardless of arrival time; the offset exists
        for later analysis (e.g. horizon-window bucketing), matching
        the blueprint's "configurable arrival process" wording.
    mode_mix : dict[str, float]
        Target proportions among {"DP", "ZKP", "SD", "PLAIN"}, recorded
        as this sequence's intended mix. See module docstring's
        Architectural limitation: this does not force actual
        security_mode outcomes.
    seed : int
        Seed for reproducibility (Blueprint Part 11.2).
    length : int
        Number of requests in the sequence.

    Returns
    -------
    list[SequenceRequest]
    """
    if not subject:
        raise ValueError("subject must not be empty")
    if not domain:
        raise ValueError("domain must not be empty")
    if arrival_process not in ("poisson", "uniform"):
        raise ValueError(f"Unknown arrival_process: {arrival_process!r}")
    if length < 1:
        raise ValueError("length must be >= 1")

    rng = random.Random(seed)
    sequence: list[SequenceRequest] = []
    clock = 0.0
    for i in range(length):
        req = generate_synthetic_request(i, domain=domain, seed=seed)
        req = replace(req, requester=subject, domain=domain)

        if arrival_process == "poisson":
            clock += rng.expovariate(1.0)
        else:
            clock += rng.uniform(0.0, 2.0)

        sequence.append(SequenceRequest(request=req, arrival_offset_seconds=clock))

    return sequence


def run_sequence(sequence: list[SequenceRequest]) -> list[dict[str, Any]]:
    """
    Run a generated sequence through the live, fully-wired pipeline
    (reusing experiments/benchmark.py's BenchmarkRunner construction --
    not a parallel orchestrator, not an offline mock), returning one
    outcome dict per request in sequence order (Blueprint Part 11.2).
    """
    from experiments.benchmark import BenchmarkRunner

    runner = BenchmarkRunner()
    outcomes: list[dict[str, Any]] = []
    for seq_req in sequence:
        runner.nonce_manager._used_nonces.clear()
        try:
            msg = runner.orchestrator.process(seq_req.request)
            outcomes.append({
                "transaction_id": msg.transaction_id,
                "security_mode": msg.security_mode.value,
                "arrival_offset_seconds": seq_req.arrival_offset_seconds,
                "aborted": False,
                "reason": None,
            })
        except ACSORootError as exc:
            reason = getattr(exc, "reason", type(exc).__name__)
            outcomes.append({
                "transaction_id": None,
                "security_mode": None,
                "arrival_offset_seconds": seq_req.arrival_offset_seconds,
                "aborted": True,
                "reason": reason,
            })
    return outcomes
