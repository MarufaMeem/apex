"""
Unit tests for acso.orchestration.trust_engine.TrustEngine.

Test IDs
--------
U-TRUST-01  Known agent loads correctly
U-TRUST-02  Unknown agent raises
U-TRUST-03  Increase updates score
U-TRUST-04  Decrease updates score
U-TRUST-05  Score clamps at 100
U-TRUST-06  Score clamps at 0
U-TRUST-07  Tier changes automatically
U-TRUST-08  Reset restores configured score
U-TRUST-09  Snapshot returns immutable view
U-TRUST-10  Returned assessment immutable
U-TRUST-11  Repeated evaluation deterministic
U-TRUST-12  Runtime mutations never modify configuration
"""

from __future__ import annotations

import dataclasses
import threading

from pathlib import Path

import pytest

from acso.core.exceptions import AgentNotRegistered
from acso.orchestration.policy_loader import PolicyLoader
from acso.orchestration.trust_engine import TrustEngine


PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG_DIR = PROJECT_ROOT / "configs"


@pytest.fixture()
def engine() -> TrustEngine:
    loader = PolicyLoader(DEFAULT_CONFIG_DIR)
    loader.load_all()
    return TrustEngine(loader)


def test_u_trust_01_known_agent_loads_correctly(engine: TrustEngine) -> None:
    """U-TRUST-01: Known agent loads correctly."""
    result = engine.evaluate("hospital-agent-01")
    assert result.agent_id == "hospital-agent-01"
    assert result.trust_score == 79
    assert result.trust_tier == "ESTABLISHED"


def test_u_trust_02_unknown_agent_raises(engine: TrustEngine) -> None:
    """U-TRUST-02: Unknown agent raises."""
    with pytest.raises(AgentNotRegistered):
        engine.evaluate("unknown-agent")


def test_u_trust_03_increase_updates_score(engine: TrustEngine) -> None:
    """U-TRUST-03: Increase updates score."""
    engine.increase_score("hospital-agent-01", 5)
    assert engine.evaluate("hospital-agent-01").trust_score == 84


def test_u_trust_04_decrease_updates_score(engine: TrustEngine) -> None:
    """U-TRUST-04: Decrease updates score."""
    engine.decrease_score("hospital-agent-01", 10)
    assert engine.evaluate("hospital-agent-01").trust_score == 69


def test_u_trust_05_score_clamps_at_100(engine: TrustEngine) -> None:
    """U-TRUST-05: Score clamps at 100."""
    engine.increase_score("insurance-agent-01", 25)
    assert engine.evaluate("insurance-agent-01").trust_score == 100


def test_u_trust_06_score_clamps_at_0(engine: TrustEngine) -> None:
    """U-TRUST-06: Score clamps at 0."""
    engine.decrease_score("legal-agent-01", 100)
    assert engine.evaluate("legal-agent-01").trust_score == 0
    assert engine.evaluate("legal-agent-01").trust_tier == "UNTRUSTED"


def test_u_trust_07_tier_changes_automatically(engine: TrustEngine) -> None:
    """U-TRUST-07: Tier changes automatically."""
    assert engine.evaluate("hospital-agent-01").trust_tier == "ESTABLISHED"
    engine.increase_score("hospital-agent-01", 1)
    assert engine.evaluate("hospital-agent-01").trust_tier == "VERIFIED"


def test_u_trust_08_reset_restores_configured_score(engine: TrustEngine) -> None:
    """U-TRUST-08: Reset restores configured score."""
    engine.decrease_score("hospital-agent-01", 20)
    engine.reset("hospital-agent-01")
    result = engine.evaluate("hospital-agent-01")
    assert result.trust_score == 79
    assert result.trust_tier == "ESTABLISHED"


def test_u_trust_09_snapshot_returns_immutable_view(engine: TrustEngine) -> None:
    """U-TRUST-09: Snapshot returns immutable view."""
    snap = engine.snapshot()
    assert snap.entries
    assert dataclasses.is_dataclass(snap)
    assert snap.__dataclass_params__.frozen is True

    with pytest.raises(TypeError):
        snap.scores["hospital-agent-01"] = 0  # type: ignore[index]

    engine.increase_score("hospital-agent-01", 5)
    old_scores = snap.scores
    assert old_scores["hospital-agent-01"] == 79


def test_u_trust_10_returned_assessment_immutable(engine: TrustEngine) -> None:
    """U-TRUST-10: Returned assessment immutable."""
    result = engine.evaluate("hospital-agent-01")
    assert dataclasses.is_dataclass(result)
    assert result.__dataclass_params__.frozen is True

    with pytest.raises(dataclasses.FrozenInstanceError):
        result.trust_score = 0  # type: ignore[misc]


def test_u_trust_11_repeated_evaluation_deterministic(engine: TrustEngine) -> None:
    """U-TRUST-11: Repeated evaluation deterministic."""
    first = engine.evaluate("insurance-agent-01")
    second = engine.evaluate("insurance-agent-01")
    assert first == second


def test_u_trust_12_runtime_mutations_never_modify_configuration(
    engine: TrustEngine,
) -> None:
    """U-TRUST-12: Runtime mutations never modify configuration."""
    loader = engine._policy_loader
    original_agent = loader.agents().agents["hospital-agent-01"]
    original_tier = loader.trust_tiers().tiers["ESTABLISHED"]

    engine.decrease_score("hospital-agent-01", 30)
    engine.increase_score("insurance-agent-01", 10)

    assert loader.agents().agents["hospital-agent-01"] == original_agent
    assert loader.trust_tiers().tiers["ESTABLISHED"] == original_tier


def test_thread_safe_concurrent_mutations(engine: TrustEngine) -> None:
    """Concurrent score updates remain within bounds."""
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            for _ in range(20):
                engine.increase_score("demo-agent-01", 1)
                engine.decrease_score("demo-agent-01", 1)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not errors
    score = engine.evaluate("demo-agent-01").trust_score
    assert 0 <= score <= 100
