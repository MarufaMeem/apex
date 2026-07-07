"""
Unit tests for acso.orchestration.risk_analyzer.RiskAnalyzer.

Test IDs
--------
U-RISK-01  Known task computes expected base score
U-RISK-02  Protected attributes increase score
U-RISK-03  Duplicate attributes counted once
U-RISK-04  Unknown attribute ignored
U-RISK-05  Unknown task raises
U-RISK-06  Unknown domain raises
U-RISK-07  Risk correctly clamps at 100
U-RISK-08  Correct RiskLevel boundaries
U-RISK-09  Reasons populated
U-RISK-10  Agent-controlled fields do NOT change risk score
U-RISK-11  Configuration values affect results without code changes
U-RISK-12  Returned RiskAssessment is immutable
"""

from __future__ import annotations

import dataclasses
import shutil
from pathlib import Path

import pytest

from acso.core.exceptions import ConfigurationError
from acso.message.format import AgentRequest
from acso.orchestration.policy_loader import PolicyLoader
from acso.orchestration.risk_analyzer import RiskAnalyzer, RiskLevel


PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG_DIR = PROJECT_ROOT / "configs"


@pytest.fixture()
def analyzer() -> RiskAnalyzer:
    loader = PolicyLoader(DEFAULT_CONFIG_DIR)
    loader.load_all()
    return RiskAnalyzer(loader)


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


def test_u_risk_01_known_task_computes_expected_base_score(
    analyzer: RiskAnalyzer,
) -> None:
    """U-RISK-01: Known task computes expected base score."""
    result = analyzer.analyze(_request())
    # eligibility_check(40) + medical(5) + ESTABLISHED(-10) = 35
    assert result.risk_score == 35


def test_u_risk_02_protected_attributes_increase_score(
    analyzer: RiskAnalyzer,
) -> None:
    """U-RISK-02: Protected attributes increase score."""
    baseline = analyzer.analyze(_request()).risk_score
    with_attr = analyzer.analyze(
        _request(context={"disease": "asthma"})
    ).risk_score
    assert with_attr == baseline + 25
    assert "disease" in analyzer.analyze(
        _request(context={"disease": "asthma"})
    ).matched_attributes


def test_u_risk_03_duplicate_attributes_counted_once(
    analyzer: RiskAnalyzer,
) -> None:
    """U-RISK-03: Duplicate attributes counted once."""
    once = analyzer.analyze(
        _request(context={"requested_attributes": ["ssn"]})
    )
    duplicated = analyzer.analyze(
        _request(context={"requested_attributes": ["ssn", "ssn", "ssn"]})
    )
    assert once.risk_score == duplicated.risk_score
    assert once.matched_attributes == frozenset({"ssn"})


def test_u_risk_04_unknown_attribute_ignored(analyzer: RiskAnalyzer) -> None:
    """U-RISK-04: Unknown attribute ignored."""
    baseline = analyzer.analyze(_request()).risk_score
    result = analyzer.analyze(
        _request(context={"unknown_custom_field": "value"})
    )
    assert result.risk_score == baseline
    assert "unknown_custom_field" not in result.matched_attributes


def test_u_risk_05_unknown_task_raises(analyzer: RiskAnalyzer) -> None:
    """U-RISK-05: Unknown task raises."""
    with pytest.raises(ConfigurationError, match="Unknown task"):
        analyzer.analyze(_request(task="nonexistent_task"))


def test_u_risk_06_unknown_domain_raises(analyzer: RiskAnalyzer) -> None:
    """U-RISK-06: Unknown domain raises."""
    with pytest.raises(ConfigurationError, match="Unknown domain"):
        analyzer.analyze(_request(domain="nonexistent_domain"))


def test_u_risk_07_risk_clamps_at_100(analyzer: RiskAnalyzer) -> None:
    """U-RISK-07: Risk correctly clamps at 100."""
    result = analyzer.analyze(
        _request(
            requester="legal-agent-01",
            task="treatment_authorisation",
            domain="financial",
            context={
                "disease": "x",
                "ssn": "y",
                "diagnosis": "z",
                "raw_diagnosis": "a",
                "name": "b",
            },
        )
    )
    assert result.risk_score == 100


def test_u_risk_08_correct_risk_level_boundaries(analyzer: RiskAnalyzer) -> None:
    """U-RISK-08: Correct RiskLevel boundaries."""
    assert analyzer.analyze(_request(task="generic_query")).risk_level == RiskLevel.LOW
    assert analyzer.analyze(_request()).risk_level == RiskLevel.MEDIUM

    high = analyzer.analyze(_request(task="treatment_authorisation"))
    assert high.risk_level == RiskLevel.HIGH

    critical = analyzer.analyze(
        _request(
            task="treatment_authorisation",
            context={"disease": "x"},
        )
    )
    assert critical.risk_level == RiskLevel.CRITICAL


def test_u_risk_09_reasons_populated(analyzer: RiskAnalyzer) -> None:
    """U-RISK-09: Reasons populated."""
    result = analyzer.analyze(_request(context={"age": 35}))
    assert result.reasons
    assert any("task" in reason for reason in result.reasons)
    assert any("domain" in reason for reason in result.reasons)
    assert any("trust tier" in reason for reason in result.reasons)


def test_u_risk_10_agent_controlled_fields_do_not_change_score(
    analyzer: RiskAnalyzer,
) -> None:
    """U-RISK-10: Agent-controlled fields do NOT change risk score."""
    baseline = analyzer.analyze(_request()).risk_score
    manipulated = analyzer.analyze(
        _request(
            context={
                "security_mode": "PLAIN",
                "proof_type": "ZKP",
                "trust_level": "VERIFIED",
                "zk_statement": "insurance_active",
                "sensitivity_hint": "low",
            }
        )
    )
    assert manipulated.risk_score == baseline


def test_u_risk_11_configuration_values_affect_results_without_code_changes(
    tmp_path: Path,
) -> None:
    """U-RISK-11: Configuration values affect results without code changes."""
    config_dir = tmp_path / "configs"
    shutil.copytree(DEFAULT_CONFIG_DIR, config_dir)

    loader = PolicyLoader(config_dir)
    loader.load_all()
    baseline = RiskAnalyzer(loader).analyze(_request()).risk_score

    risk_weights = config_dir / "risk_weights.yaml"
    risk_weights.write_text(
        risk_weights.read_text(encoding="utf-8").replace(
            "eligibility_check: 40",
            "eligibility_check: 60",
        ),
        encoding="utf-8",
    )

    loader.reload()
    updated = RiskAnalyzer(loader).analyze(_request()).risk_score
    assert updated == baseline + 20


def test_u_risk_12_returned_risk_assessment_is_immutable(
    analyzer: RiskAnalyzer,
) -> None:
    """U-RISK-12: Returned RiskAssessment is immutable."""
    result = analyzer.analyze(_request())
    assert dataclasses.is_dataclass(result)
    assert result.__dataclass_params__.frozen is True

    with pytest.raises(dataclasses.FrozenInstanceError):
        result.risk_score = 0  # type: ignore[misc]

    assert isinstance(result.matched_attributes, frozenset)
    assert isinstance(result.reasons, tuple)
