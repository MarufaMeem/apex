"""
Unit tests for acso.orchestration.policy_engine.PolicyEngine.

Test IDs
--------
U-POL-01  Known policy loads
U-POL-02  Unknown policy raises
U-POL-03  Forbidden attribute blocks request
U-POL-04  Allowed request passes
U-POL-05  Disclosure schema returned correctly
U-POL-06  Returned decision immutable
U-POL-07  Client security_mode ignored
U-POL-08  BLOCKED strategy remains blocked
U-POL-09  Reasons populated
U-POL-10  Changing YAML changes behavior without code changes
"""

from __future__ import annotations

import dataclasses
import shutil
from pathlib import Path

import pytest

from acso.core.exceptions import ConfigurationError
from acso.message.format import AgentRequest, SecurityMode
from acso.orchestration.policy_engine import PolicyDecision, PolicyEngine
from acso.orchestration.policy_loader import PolicyLoader
from acso.orchestration.risk_analyzer import RiskLevel
from acso.orchestration.strategy_selector import StrategyDecision


PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG_DIR = PROJECT_ROOT / "configs"


@pytest.fixture()
def engine() -> PolicyEngine:
    loader = PolicyLoader(DEFAULT_CONFIG_DIR)
    loader.load_all()
    return PolicyEngine(loader)


def _request(**overrides: object) -> AgentRequest:
    defaults: dict[str, object] = dict(
        requester="hospital-agent-01",
        target="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        context={},
    )
    defaults.update(overrides)
    return AgentRequest(**defaults)  # type: ignore[arg-type]


def _strategy(
    *,
    mode: SecurityMode = SecurityMode.SD,
    reason: str = "matrix selected SD",
) -> StrategyDecision:
    return StrategyDecision(
        security_mode=mode,
        reason=reason,
        policy_name="medical",
        risk_level=RiskLevel.MEDIUM,
        trust_tier="ESTABLISHED",
    )


def test_u_pol_01_known_policy_loads(engine: PolicyEngine) -> None:
    """U-POL-01: Known policy loads."""
    decision = engine.evaluate("medical", _strategy(), _request())
    assert decision.policy_name == "medical"
    assert isinstance(decision, PolicyDecision)


def test_u_pol_02_unknown_policy_raises(engine: PolicyEngine) -> None:
    """U-POL-02: Unknown policy raises."""
    with pytest.raises(ConfigurationError, match="Unknown policy"):
        engine.evaluate("missing-policy", _strategy(), _request())


def test_u_pol_03_forbidden_attribute_blocks_request(
    engine: PolicyEngine,
) -> None:
    """U-POL-03: Forbidden attribute blocks request."""
    decision = engine.evaluate(
        "medical",
        _strategy(mode=SecurityMode.ZKP),
        _request(context={"disease": "asthma"}),
    )
    assert decision.allowed is False
    assert decision.security_mode == SecurityMode.BLOCKED
    assert decision.forbidden_attributes == frozenset({"disease"})


def test_u_pol_04_allowed_request_passes(engine: PolicyEngine) -> None:
    """U-POL-04: Allowed request passes."""
    decision = engine.evaluate(
        "medical",
        _strategy(mode=SecurityMode.SD),
        _request(context={"age": 35, "insurance_active": True}),
    )
    assert decision.allowed is True
    assert decision.security_mode == SecurityMode.SD
    assert not decision.forbidden_attributes


def test_u_pol_05_disclosure_schema_returned_correctly(
    engine: PolicyEngine,
) -> None:
    """U-POL-05: Disclosure schema returned correctly."""
    decision = engine.evaluate(
        "medical",
        _strategy(),
        _request(task="eligibility_check"),
    )
    assert decision.required_disclosure == frozenset(
        {"insurance_active", "age", "disease_category"}
    )


def test_u_pol_06_returned_decision_immutable(engine: PolicyEngine) -> None:
    """U-POL-06: Returned decision immutable."""
    decision = engine.evaluate("medical", _strategy(), _request())
    assert dataclasses.is_dataclass(decision)
    assert decision.__dataclass_params__.frozen is True

    with pytest.raises(dataclasses.FrozenInstanceError):
        decision.allowed = False  # type: ignore[misc]


def test_u_pol_07_client_security_mode_ignored(engine: PolicyEngine) -> None:
    """U-POL-07: Client security_mode ignored."""
    decision = engine.evaluate(
        "medical",
        _strategy(mode=SecurityMode.ZKP),
        _request(context={"security_mode": "PLAIN", "age": 35}),
    )
    assert decision.allowed is True
    assert decision.security_mode == SecurityMode.ZKP


def test_u_pol_08_blocked_strategy_remains_blocked(engine: PolicyEngine) -> None:
    """U-POL-08: BLOCKED strategy remains blocked."""
    blocked = _strategy(
        mode=SecurityMode.BLOCKED,
        reason="risk score exceeds policy max_risk",
    )
    decision = engine.evaluate(
        "medical",
        blocked,
        _request(context={"age": 35}),
    )
    assert decision.allowed is False
    assert decision.security_mode == SecurityMode.BLOCKED


def test_u_pol_09_reasons_populated(engine: PolicyEngine) -> None:
    """U-POL-09: Reasons populated."""
    allowed = engine.evaluate(
        "medical",
        _strategy(mode=SecurityMode.SD),
        _request(context={"age": 35}),
    )
    assert allowed.reason

    denied = engine.evaluate(
        "medical",
        _strategy(mode=SecurityMode.SD),
        _request(context={"ssn": "123-45-6789"}),
    )
    assert denied.reason
    assert "forbidden" in denied.reason.lower()


def test_u_pol_10_changing_yaml_changes_behavior(tmp_path: Path) -> None:
    """U-POL-10: Changing YAML changes behavior without code changes."""
    config_dir = tmp_path / "configs"
    shutil.copytree(DEFAULT_CONFIG_DIR, config_dir)

    loader = PolicyLoader(config_dir)
    loader.load_all()
    policy_engine = PolicyEngine(loader)

    before = policy_engine.evaluate(
        "medical",
        _strategy(mode=SecurityMode.SD),
        _request(context={"age": 35}),
    )
    assert before.allowed is True

    policies_path = config_dir / "security_policies.yaml"
    original = policies_path.read_text(encoding="utf-8")
    policies_path.write_text(
        original.replace(
            "  medical:\n"
            "    parent: HIPAA-Basic\n"
            "    max_risk: 75\n"
            "    min_strategy: SD\n"
            "    forbidden_attributes:\n"
            "      - disease",
            "  medical:\n"
            "    parent: HIPAA-Basic\n"
            "    max_risk: 75\n"
            "    min_strategy: SD\n"
            "    forbidden_attributes:\n"
            "      - disease\n"
            "      - age",
        ),
        encoding="utf-8",
    )
    loader.reload()
    policy_engine = PolicyEngine(loader)

    after = policy_engine.evaluate(
        "medical",
        _strategy(mode=SecurityMode.SD),
        _request(context={"age": 35}),
    )
    assert after.allowed is False
    assert "age" in after.forbidden_attributes
