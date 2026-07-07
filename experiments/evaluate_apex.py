"""
ACSO v2 -- APEX Evaluation: metrics and statistical analysis
(Research Implementation Blueprint Part 11.3-11.4, 11.9).

Computes the metrics Part 11.4 defines, operating on the output of
experiments/synthetic_workload.py's generate_sequence()/run_sequence()
(IU-18) and experiments/benchmark.py's BenchmarkRunner (used by IU-12)
-- reuses both entirely; does not reimplement request generation or
pipeline execution, and does not construct a parallel orchestrator.

Architectural limitation (documented, not worked around)
----------------------------------------------------------
Blueprint Part 11.3 defines B0 as "Original ACSO (fixed epsilon=1.0,
no Exposure Ledger) -- current production behaviour." As already
established during IU-12 (experiments/apex_evaluation.py's own module
docstring), no APEX_ENABLED-style gate was ever added to
acso/orchestration/pipeline.py: Stage 5b is unconditional once
SecurityOrchestrator is constructed, and adding one is a runtime
behavior change out of scope for these experiment-layer units. A
literal B0 baseline therefore cannot be produced by running the
current, real pipeline -- every run exercises APEX (B1-B3 territory).

What IS fully achievable and implemented here without this
limitation: per-metric analysis of the always-on APEX configuration,
and the B2-vs-B3 ablation (Blueprint Part 11.5), since B2
(equal_division) and B3 (geometric_decay) differ only by the existing,
already-configurable ``allocation_rule`` setting (IU-05/14's
``configs/apex_control.yaml``). ``paired_comparison`` and
``bootstrap_ci`` below accept any two/one metric distribution(s) the
caller supplies -- they do not themselves assume a B0 distribution
exists; comparing against a genuine B0 requires a separately-recorded,
pre-APEX historical run, which this repository does not have.

No new dependency was added for the statistical analysis: `numpy` and
`scipy` are present in this environment but are NOT declared in
requirements.txt (confirmed by inspection), so relying on them would
introduce an undeclared dependency that could silently fail in a
clean install. Every function below uses only the Python standard
library (`statistics`, `random`, `math`).
"""

from __future__ import annotations

import math
import random
import statistics
from typing import Any, Sequence

from acso.audit.verifier import AuditVerifier
from acso.privacy.adaptive_allocation import (
    RiskAwareBudgetAllocator,
    TrustAwareDecisionEngine,
    estimate_horizon,
)
from acso.privacy.ledger import PrivacyBudgetLedger

TRUST_TIERS = ("VERIFIED", "ESTABLISHED", "PROVISIONAL", "RESTRICTED", "UNTRUSTED")


# --------------------------------------------------------------------------- #
# Part 11.4 metrics
# --------------------------------------------------------------------------- #

def reactive_budget_exhausted_rate(outcomes: Sequence[dict[str, Any]]) -> float:
    """
    Fraction of outcomes aborted via the OLD, reactive BudgetExhausted
    exception (as opposed to APEX's proactive 'budget_infeasible').
    Under the always-on APEX pipeline this is expected to be 0.0 --
    APEX's adaptive allocation (Theorem 1) makes this exception path
    unreachable, which is itself the intended, measurable effect.
    """
    if not outcomes:
        return 0.0
    reactive = sum(1 for o in outcomes if o.get("reason") == "BudgetExhausted")
    return reactive / len(outcomes)


def redundant_dp_rate(apex_audit_records: Sequence[Any]) -> float:
    """
    Fraction of APEX Stage 5b decisions whose rationale is
    'already_exactly_known' -- i.e. a DP request that would have
    re-noised an already-exactly-disclosed fact, which APEX's Exposure
    Ledger check (Algorithm 3, Theorem 2) blocks before it can occur.
    Reuses the same "stage-5b-apex_control" audit-record convention
    IU-11/IU-12 already established for reading APEX decisions.
    """
    import re

    relevant = [
        r for r in apex_audit_records if getattr(r, "stage", None) == "stage-5b-apex_control"
    ]
    if not relevant:
        return 0.0
    rationale_re = re.compile(r"rationale='([^']*)'")
    redundant = 0
    for r in relevant:
        match = rationale_re.search(r.description)
        if match and match.group(1) == "already_exactly_known":
            redundant += 1
    return redundant / len(relevant)


def aggregate_utility(
    outcomes: Sequence[dict[str, Any]],
    epsilons: Sequence[float],
    domain: str,
    policy_loader: Any,
) -> float:
    """
    Mean utility U(epsilon) = 1 - exp(-kappa(d) * epsilon) (Equation 13)
    across all allocated epsilon values for `domain`. `kappa` is read
    from the existing, already-loaded APEXControlConfig -- not a new,
    hardcoded constant.
    """
    if not epsilons:
        return 0.0
    kappa = policy_loader.apex_control().kappa[domain]
    utilities = [1.0 - math.exp(-kappa * eps) for eps in epsilons]
    return statistics.mean(utilities)


def mean_latency_seconds(sequence: Sequence[Any]) -> tuple[float, list[dict[str, Any]]]:
    """
    Wall-clock mean per-request latency for running `sequence` through
    the live pipeline. Times the EXISTING, unmodified
    synthetic_workload.run_sequence() from the outside -- does not
    duplicate its internal pipeline-invocation loop, and does not
    modify that (already-completed) unit's file.

    Returns (mean_seconds, outcomes) so callers needing the outcomes
    for other metrics do not have to run the sequence a second time.
    """
    import time

    from experiments.synthetic_workload import run_sequence

    start = time.perf_counter()
    outcomes = run_sequence(sequence)
    total = time.perf_counter() - start
    mean_seconds = total / len(sequence) if sequence else 0.0
    return mean_seconds, outcomes


def horizon_estimate_accuracy(
    subject_id: str, domain: str, audit_engine: Any, policy_loader: Any, actual_dp_count: int
) -> float:
    """
    Relative error between the existing estimate_horizon() (IU-05,
    reused unmodified) and the actual observed number of DP-mode
    requests for (subject_id, domain) within a sequence. 0.0 is a
    perfect estimate.
    """
    estimated = estimate_horizon(subject_id, domain, audit_engine, policy_loader)
    if estimated == 0:
        return float("inf") if actual_dp_count else 0.0
    return abs(estimated - actual_dp_count) / estimated


def trust_tier_allocation_spread(
    policy_loader: Any, domain: str, risk_score: int = 10
) -> dict[str, float]:
    """
    Allocate epsilon for the same (domain, risk_score) request across
    all configured trust tiers, holding budget/history fixed (a fresh
    ledger/audit engine per tier so results are directly comparable).
    Reuses RiskAwareBudgetAllocator.allocate() (IU-05) unmodified --
    does not duplicate its allocation logic.
    """
    trust_engine = TrustAwareDecisionEngine(policy_loader)
    results: dict[str, float] = {}
    for tier in TRUST_TIERS:
        from acso.audit.engine import AuditEngine

        ledger = PrivacyBudgetLedger(max_budget=10.0)
        audit_engine = AuditEngine()
        allocator = RiskAwareBudgetAllocator(ledger, policy_loader, audit_engine, trust_engine)
        epsilon = allocator.allocate("eval-subject", domain, risk_score=risk_score, trust_tier=tier)
        results[tier] = epsilon if epsilon is not None else 0.0
    return results


def risk_discount_effect_size(
    policy_loader: Any, domain: str, trust_tier: str = "PROVISIONAL",
    risk_scores: Sequence[int] = (0, 25, 50, 75, 100),
) -> dict[int, float]:
    """
    Allocate epsilon for the same (domain, trust_tier) request across a
    range of risk_score values, holding trust/history fixed. Reuses
    RiskAwareBudgetAllocator.allocate() (IU-05) unmodified.
    """
    trust_engine = TrustAwareDecisionEngine(policy_loader)
    results: dict[int, float] = {}
    for score in risk_scores:
        from acso.audit.engine import AuditEngine

        ledger = PrivacyBudgetLedger(max_budget=10.0)
        audit_engine = AuditEngine()
        allocator = RiskAwareBudgetAllocator(ledger, policy_loader, audit_engine, trust_engine)
        epsilon = allocator.allocate("eval-subject", domain, risk_score=score, trust_tier=trust_tier)
        results[score] = epsilon if epsilon is not None else 0.0
    return results


def audit_chain_integrity(audit_records: Sequence[Any]) -> bool:
    """
    Confirm hash-chain integrity is preserved after APEX's additional
    append() calls (Blueprint Part 11.8). Reuses the existing
    AuditVerifier.verify() (unmodified) -- does not reimplement
    hash-chain verification.
    """
    result = AuditVerifier.verify(list(audit_records))
    return result.valid


# --------------------------------------------------------------------------- #
# Part 11.9 statistical analysis (standard library only -- see module
# docstring for why numpy/scipy are not used despite being importable
# in this environment).
# --------------------------------------------------------------------------- #

def paired_t_test(a: Sequence[float], b: Sequence[float]) -> dict[str, float]:
    """
    Paired t-test on two equal-length samples (e.g. a metric computed
    per-sequence for two configurations, such as B2 vs B3). Returns
    the mean difference, its standard error, and the t-statistic.
    """
    if len(a) != len(b):
        raise ValueError("a and b must have the same length (paired samples)")
    if len(a) < 2:
        raise ValueError("at least 2 paired observations are required")

    diffs = [x - y for x, y in zip(a, b)]
    mean_diff = statistics.mean(diffs)
    stdev_diff = statistics.stdev(diffs)
    n = len(diffs)
    se = stdev_diff / math.sqrt(n) if stdev_diff > 0 else 0.0
    t_stat = mean_diff / se if se > 0 else 0.0
    return {"mean_difference": mean_diff, "standard_error": se, "t_statistic": t_stat, "n": n}


def wilcoxon_signed_rank(a: Sequence[float], b: Sequence[float]) -> dict[str, float]:
    """
    Wilcoxon signed-rank test (normal approximation), for use when
    paired differences are not normally distributed (Blueprint Part
    11.9). Implemented from scratch using only the standard library
    (rank the non-zero absolute differences, sum signed ranks, compare
    to the large-sample normal approximation) since scipy is not a
    declared dependency of this repository.
    """
    if len(a) != len(b):
        raise ValueError("a and b must have the same length (paired samples)")

    diffs = [x - y for x, y in zip(a, b) if x != y]
    n = len(diffs)
    if n < 1:
        return {"w_statistic": 0.0, "z_score": 0.0, "n": 0}

    abs_diffs = sorted(range(n), key=lambda i: abs(diffs[i]))
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and abs(diffs[abs_diffs[j + 1]]) == abs(diffs[abs_diffs[i]]):
            j += 1
        avg_rank = (i + j) / 2 + 1
        for k in range(i, j + 1):
            ranks[abs_diffs[k]] = avg_rank
        i = j + 1

    w_pos = sum(ranks[i] for i in range(n) if diffs[i] > 0)
    w_neg = sum(ranks[i] for i in range(n) if diffs[i] < 0)
    w_stat = min(w_pos, w_neg)

    mean_w = n * (n + 1) / 4
    std_w = math.sqrt(n * (n + 1) * (2 * n + 1) / 24)
    z_score = (w_stat - mean_w) / std_w if std_w > 0 else 0.0

    return {"w_statistic": w_stat, "z_score": z_score, "n": n}


def bootstrap_ci(
    data: Sequence[float], n_resamples: int = 1000, confidence: float = 0.95, seed: int | None = None
) -> tuple[float, float, float]:
    """
    Bootstrap confidence interval on the mean of `data` (Blueprint Part
    11.9). Returns (mean, lower_bound, upper_bound). Standard-library
    only (random.Random resampling with replacement).
    """
    if not data:
        return 0.0, 0.0, 0.0

    rng = random.Random(seed)
    n = len(data)
    means = []
    for _ in range(n_resamples):
        resample = [data[rng.randrange(n)] for _ in range(n)]
        means.append(statistics.mean(resample))

    means.sort()
    alpha = 1.0 - confidence
    lower_idx = int((alpha / 2) * n_resamples)
    upper_idx = int((1 - alpha / 2) * n_resamples) - 1
    lower_idx = max(0, min(lower_idx, n_resamples - 1))
    upper_idx = max(0, min(upper_idx, n_resamples - 1))

    return statistics.mean(data), means[lower_idx], means[upper_idx]


# --------------------------------------------------------------------------- #
# B2 vs B3 ablation (Blueprint Part 11.5) -- the one baseline comparison
# actually achievable without the B0 gate described above.
# --------------------------------------------------------------------------- #

def _run_sequence_with_allocation_rule(
    subject: str, domain: str, seed: int, length: int, allocation_rule: str
) -> tuple[float, list[dict[str, Any]]]:
    """
    Build a fresh, fully-wired orchestrator (reusing
    experiments/benchmark.py's BenchmarkRunner construction pattern
    unmodified) against a config copy with `allocation_rule` swapped --
    matching the exact temporary-config-copy technique IU-14's own
    test_u_alloc_10_allocate_uses_geometric_decay_when_configured
    already established -- then runs `generate_sequence()`'s output
    through it directly (not via run_sequence(), since that function
    builds its own internal BenchmarkRunner against the default config;
    reusing its per-request try/except shape here instead of importing
    it avoids constructing two orchestrators for one sequence).
    """
    import shutil
    import tempfile
    import time
    from pathlib import Path

    from acso.core.exceptions import ACSORootError
    from experiments.benchmark import BenchmarkRunner
    from experiments.synthetic_workload import generate_sequence

    project_root = Path(__file__).resolve().parent.parent
    default_config_dir = project_root / "configs"

    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir) / "configs"
        shutil.copytree(default_config_dir, config_dir)
        apex_control_path = config_dir / "apex_control.yaml"
        apex_control_path.write_text(
            apex_control_path.read_text(encoding="utf-8").replace(
                "allocation_rule: equal_division", f"allocation_rule: {allocation_rule}", 1
            ),
            encoding="utf-8",
        )

        runner = BenchmarkRunner()
        runner.loader = runner.loader.__class__(config_dir)
        runner.loader.load_all()
        # PolicyLoader is read once at BenchmarkRunner construction time
        # by every collaborator that needs it; since Python objects hold
        # references, in-place attribute mutation here is unnecessary --
        # instead rebuild the orchestrator's allocator/controller against
        # the swapped loader the same way BenchmarkRunner.__init__ already
        # does, reusing its exact collaborator wiring.
        from acso.orchestration.trust_engine import TrustEngine as _TrustEngineForAllocator
        from acso.privacy.adaptive_allocation import (
            RiskAwareBudgetAllocator as _Allocator,
            TrustAwareDecisionEngine as _TrustDecisionEngine,
        )
        from acso.orchestration.apex_layer import APEXController as _APEXController

        trust_decision_engine = _TrustDecisionEngine(runner.loader)
        allocator = _Allocator(
            runner.privacy_ledger, runner.loader, runner.audit_engine, trust_decision_engine
        )
        runner.orchestrator._apex_controller = _APEXController(
            runner.orchestrator._apex_controller._exposure_ledger,
            allocator,
            runner.audit_engine,
        )

        sequence = generate_sequence(subject, domain, "poisson", {"DP": 1.0}, seed=seed, length=length)
        outcomes: list[dict[str, Any]] = []
        start = time.perf_counter()
        for seq_req in sequence:
            runner.nonce_manager._used_nonces.clear()
            try:
                msg = runner.orchestrator.process(seq_req.request)
                outcomes.append({
                    "transaction_id": msg.transaction_id,
                    "security_mode": msg.security_mode.value,
                    "aborted": False,
                    "reason": None,
                })
            except ACSORootError as exc:
                outcomes.append({
                    "transaction_id": None,
                    "security_mode": None,
                    "aborted": True,
                    "reason": getattr(exc, "reason", type(exc).__name__),
                })
        total = time.perf_counter() - start
        mean_latency = total / len(sequence) if sequence else 0.0

    return mean_latency, outcomes


def run_b2_vs_b3_ablation(
    subject: str, domain: str, seed: int, length: int = 20
) -> dict[str, Any]:
    """
    Run the identical synthetic sequence (same subject/domain/seed)
    through both allocation rules -- equal_division (B2) and
    geometric_decay (B3) -- and report comparable per-configuration
    metrics (Blueprint Part 11.5). Reuses generate_sequence() (IU-18)
    and BenchmarkRunner's construction pattern (IU-12) unmodified for
    both runs; only the config's allocation_rule value differs, exactly
    as IU-14's own test already established is the correct way to
    switch this setting.
    """
    b2_latency, b2_outcomes = _run_sequence_with_allocation_rule(
        subject, domain, seed, length, "equal_division"
    )
    b3_latency, b3_outcomes = _run_sequence_with_allocation_rule(
        subject, domain, seed, length, "geometric_decay"
    )

    def _dp_count(outcomes: list[dict[str, Any]]) -> int:
        return sum(1 for o in outcomes if not o["aborted"] and o["security_mode"] == "DP")

    def _abort_rate(outcomes: list[dict[str, Any]]) -> float:
        return sum(1 for o in outcomes if o["aborted"]) / len(outcomes) if outcomes else 0.0

    return {
        "b2_equal_division": {
            "mean_latency_seconds": b2_latency,
            "n_dp_requests": _dp_count(b2_outcomes),
            "abort_rate": _abort_rate(b2_outcomes),
        },
        "b3_geometric_decay": {
            "mean_latency_seconds": b3_latency,
            "n_dp_requests": _dp_count(b3_outcomes),
            "abort_rate": _abort_rate(b3_outcomes),
        },
    }
