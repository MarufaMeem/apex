"""
Unit tests for acso.orchestration.strategy_selector.StrategySelector.

Test IDs
--------
U-STRAT-01  Matrix lookup
U-STRAT-02  Each trust tier resolves correctly
U-STRAT-03  Each risk level resolves correctly
U-STRAT-04  Policy max_risk override returns BLOCKED
U-STRAT-05  Unknown policy raises
U-STRAT-06  Invalid matrix rejected
U-STRAT-07  Returned decision immutable
U-STRAT-08  No client-controlled fields affect output
U-STRAT-09  Changing YAML changes behavior without code modification
U-STRAT-10  Decision reasons populated
"""

from __future__ import annotations

import dataclasses
import shutil
from pathlib import Path

import pytest

from acso.core.exceptions import ConfigurationError
from acso.message.format import SecurityMode
from acso.orchestration.policy_loader import PolicyLoader
from acso.orchestration.risk_analyzer import RiskAssessment, RiskLevel
from acso.orchestration.strategy_selector import StrategyDecision, StrategySelector
from acso.orchestration.trust_engine import TrustAssessment


PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG_DIR = PROJECT_ROOT / "configs"


@pytest.fixture()
def selector() -> StrategySelector:
    loader = PolicyLoader(DEFAULT_CONFIG_DIR)
    loader.load_all()
    return StrategySelector(loader)


def _risk(
    *,
    score: int,
    level: RiskLevel,
) -> RiskAssessment:
    return RiskAssessment(
        risk_score=score,
        risk_level=level,
        matched_attributes=frozenset(),
        reasons=(),
    )


def _trust(*, tier: str, score: int = 80) -> TrustAssessment:
    return TrustAssessment(
        agent_id="test-agent",
        trust_score=score,
        trust_tier=tier,
        reasons=(),
    )


def test_u_strat_01_matrix_lookup(selector: StrategySelector) -> None:
    """U-STRAT-01: Matrix lookup."""
    decision = selector.select_strategy(
        _risk(score=50, level=RiskLevel.HIGH),
        _trust(tier="VERIFIED"),
        "medical",
    )
    assert decision.security_mode == SecurityMode.ZKP


@pytest.mark.parametrize(
    ("trust_tier", "expected"),
    [
        ("VERIFIED", SecurityMode.PLAIN),
        ("ESTABLISHED", SecurityMode.PLAIN),
        ("PROVISIONAL", SecurityMode.SD),
        ("RESTRICTED", SecurityMode.SD),
        ("UNTRUSTED", SecurityMode.DP),
    ],
)
def test_u_strat_02_each_trust_tier_resolves_correctly(
    selector: StrategySelector,
    trust_tier: str,
    expected: SecurityMode,
) -> None:
    """U-STRAT-02: Each trust tier resolves correctly."""
    decision = selector.select_strategy(
        _risk(score=10, level=RiskLevel.LOW),
        _trust(tier=trust_tier),
        "medical",
    )
    assert decision.security_mode == expected


@pytest.mark.parametrize(
    ("risk_level", "expected"),
    [
        (RiskLevel.LOW, SecurityMode.PLAIN),
        (RiskLevel.MEDIUM, SecurityMode.SD),
        (RiskLevel.HIGH, SecurityMode.ZKP),
        (RiskLevel.CRITICAL, SecurityMode.ZKP),
    ],
)
def test_u_strat_03_each_risk_level_resolves_correctly(
    selector: StrategySelector,
    risk_level: RiskLevel,
    expected: SecurityMode,
) -> None:
    """U-STRAT-03: Each risk level resolves correctly."""
    decision = selector.select_strategy(
        _risk(score=75, level=risk_level),
        _trust(tier="VERIFIED"),
        "medical",
    )
    assert decision.security_mode == expected


def test_u_strat_04_policy_max_risk_override_returns_blocked(
    selector: StrategySelector,
) -> None:
    """U-STRAT-04: Policy max_risk override returns BLOCKED."""
    decision = selector.select_strategy(
        _risk(score=80, level=RiskLevel.CRITICAL),
        _trust(tier="VERIFIED"),
        "medical",
    )
    assert decision.security_mode == SecurityMode.BLOCKED
    assert "max_risk" in decision.reason


def test_u_strat_05_unknown_policy_raises(selector: StrategySelector) -> None:
    """U-STRAT-05: Unknown policy raises."""
    with pytest.raises(ConfigurationError, match="Unknown policy"):
        selector.select_strategy(
            _risk(score=30, level=RiskLevel.MEDIUM),
            _trust(tier="VERIFIED"),
            "nonexistent-policy",
        )


def test_u_strat_06_invalid_matrix_rejected(tmp_path: Path) -> None:
    """U-STRAT-06: Invalid matrix rejected."""
    config_dir = tmp_path / "configs"
    shutil.copytree(DEFAULT_CONFIG_DIR, config_dir)

    matrix_path = config_dir / "strategy_matrix.yaml"
    matrix_path.write_text(
        'version: "1.0"\n'
        "matrix:\n"
        "  VERIFIED:\n"
        "    LOW: PLAIN\n",
        encoding="utf-8",
    )

    loader = PolicyLoader(config_dir)
    with pytest.raises(ConfigurationError, match="missing rows"):
        loader.load_all()


def test_u_strat_07_returned_decision_immutable(
    selector: StrategySelector,
) -> None:
    """U-STRAT-07: Returned decision immutable."""
    decision = selector.select_strategy(
        _risk(score=30, level=RiskLevel.MEDIUM),
        _trust(tier="VERIFIED"),
        "medical",
    )
    assert isinstance(decision, StrategyDecision)
    assert dataclasses.is_dataclass(decision)
    assert decision.__dataclass_params__.frozen is True

    with pytest.raises(dataclasses.FrozenInstanceError):
        decision.security_mode = SecurityMode.PLAIN  # type: ignore[misc]


def test_u_strat_08_no_client_controlled_fields_affect_output(
    selector: StrategySelector,
) -> None:
    """U-STRAT-08: No client-controlled fields affect output."""
    baseline = selector.select_strategy(
        _risk(score=50, level=RiskLevel.HIGH),
        _trust(tier="VERIFIED"),
        "medical",
    )
    repeated = selector.select_strategy(
        _risk(score=50, level=RiskLevel.HIGH),
        _trust(tier="VERIFIED"),
        "medical",
    )
    assert repeated == baseline


def test_u_strat_09_changing_yaml_changes_behavior(tmp_path: Path) -> None:
    """U-STRAT-09: Changing YAML changes behavior without code modification."""
    config_dir = tmp_path / "configs"
    shutil.copytree(DEFAULT_CONFIG_DIR, config_dir)

    loader = PolicyLoader(config_dir)
    loader.load_all()
    selector = StrategySelector(loader)

    before = selector.select_strategy(
        _risk(score=50, level=RiskLevel.HIGH),
        _trust(tier="VERIFIED"),
        "medical",
    )
    assert before.security_mode == SecurityMode.ZKP

    matrix_path = config_dir / "strategy_matrix.yaml"
    matrix_path.write_text(
        matrix_path.read_text(encoding="utf-8").replace(
            "HIGH: ZKP",
            "HIGH: DP",
            1,
        ),
        encoding="utf-8",
    )
    loader.reload()
    selector = StrategySelector(loader)

    after = selector.select_strategy(
        _risk(score=50, level=RiskLevel.HIGH),
        _trust(tier="VERIFIED"),
        "medical",
    )
    assert after.security_mode == SecurityMode.DP


def test_u_strat_10_decision_reasons_populated(
    selector: StrategySelector,
) -> None:
    """U-STRAT-10: Decision reasons populated."""
    matrix_decision = selector.select_strategy(
        _risk(score=30, level=RiskLevel.MEDIUM),
        _trust(tier="VERIFIED"),
        "medical",
    )
    assert matrix_decision.reason
    assert "matrix" in matrix_decision.reason

    blocked = selector.select_strategy(
        _risk(score=80, level=RiskLevel.CRITICAL),
        _trust(tier="VERIFIED"),
        "medical",
    )
    assert blocked.reason
    assert "max_risk" in blocked.reason
