"""
Unit tests for acso.orchestration.policy_loader.PolicyLoader.

Test IDs
--------
U-CONF-01  All configs load successfully
U-CONF-02  Malformed YAML raises exception
U-CONF-03  Missing file raises exception
U-CONF-04  Duplicate keys rejected
U-CONF-05  Cache works
U-CONF-06  reload() refreshes cache
U-CONF-07  PolicyHierarchyViolation detected
U-CONF-08  Invalid security mode rejected
U-CONF-09  Invalid trust tier rejected
U-CONF-10  Accessor methods return immutable data
U-CONF-11  APEX control config loads successfully
U-CONF-12  apex_control horizons referencing unknown domain rejected
U-CONF-13  apex_control reserve_factors referencing unknown trust tier rejected
U-CONF-14  apex_control missing domain entry in horizons rejected
U-CONF-15  apex_control invalid allocation_rule rejected
U-CONF-16  apex_control risk_discount_max out of range rejected
U-CONF-17  apex_control gamma out of range rejected
U-CONF-18  APEX control accessor returns immutable data
"""

from __future__ import annotations

import dataclasses
import shutil
from pathlib import Path

import pytest

from acso.core.exceptions import (
    ConfigurationError,
    PolicyHierarchyViolation,
    PolicyParseError,
)
from acso.orchestration.policy_loader import PolicyLoader


PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG_DIR = PROJECT_ROOT / "configs"


@pytest.fixture()
def loader() -> PolicyLoader:
    return PolicyLoader(DEFAULT_CONFIG_DIR)


def _copy_configs_to(tmp_path: Path) -> Path:
    config_dir = tmp_path / "configs"
    shutil.copytree(DEFAULT_CONFIG_DIR, config_dir)
    return config_dir


def test_u_conf_01_all_configs_load_successfully(loader: PolicyLoader) -> None:
    """U-CONF-01: All configs load successfully."""
    loader.load_all()
    assert loader.trust_tiers().version == "1.0"
    assert "VERIFIED" in loader.trust_tiers().tiers
    assert loader.risk_weights().task_base_scores["eligibility_check"] == 40
    assert loader.security_policies().policies["medical"].max_risk == 75
    assert loader.dp_budgets().global_ceiling == pytest.approx(10.0)
    assert "disease" in loader.protected_attributes().always_protect
    assert loader.domains().domains["medical"].policy == "medical"
    assert loader.agents().agents["hospital-agent-01"].tier == "ESTABLISHED"
    assert loader.defaults().protocol_version == "acso-v2"


def test_u_conf_02_malformed_yaml_raises_exception(tmp_path: Path) -> None:
    """U-CONF-02: Malformed YAML raises exception."""
    config_dir = _copy_configs_to(tmp_path)
    bad_file = config_dir / "defaults.yaml"
    bad_file.write_text("version: [unclosed", encoding="utf-8")

    loader = PolicyLoader(config_dir)
    with pytest.raises(PolicyParseError):
        loader.load_all()


def test_u_conf_03_missing_file_raises_exception(tmp_path: Path) -> None:
    """U-CONF-03: Missing file raises exception."""
    config_dir = _copy_configs_to(tmp_path)
    (config_dir / "agents.yaml").unlink()

    loader = PolicyLoader(config_dir)
    with pytest.raises(ConfigurationError, match="not found"):
        loader.load_all()


def test_u_conf_04_duplicate_keys_rejected(tmp_path: Path) -> None:
    """U-CONF-04: Duplicate keys rejected."""
    config_dir = _copy_configs_to(tmp_path)
    duplicate_defaults = config_dir / "defaults.yaml"
    duplicate_defaults.write_text(
        "version: \"1.0\"\n"
        "version: \"2.0\"\n"
        "protocol_version: acso-v2\n"
        "replay_skew_seconds: 300\n"
        "session_key_bytes: 32\n"
        "default_domain: medical\n"
        "default_trust_tier: PROVISIONAL\n"
        "default_max_risk: 85\n"
        "audit_required: true\n",
        encoding="utf-8",
    )

    loader = PolicyLoader(config_dir)
    with pytest.raises(ConfigurationError, match="Duplicate key 'version'"):
        loader.load_all()


def test_u_conf_05_cache_works(loader: PolicyLoader) -> None:
    """U-CONF-05: Cache works."""
    loader.load_all()
    first = loader.trust_tiers()
    second = loader.trust_tiers()
    assert first is second


def test_u_conf_06_reload_refreshes_cache(tmp_path: Path) -> None:
    """U-CONF-06: reload() refreshes cache."""
    config_dir = _copy_configs_to(tmp_path)
    loader = PolicyLoader(config_dir)
    loader.load_all()
    original = loader.defaults()

    defaults_path = config_dir / "defaults.yaml"
    defaults_path.write_text(
        defaults_path.read_text(encoding="utf-8").replace(
            "replay_skew_seconds: 300",
            "replay_skew_seconds: 600",
        ),
        encoding="utf-8",
    )
    loader.reload()
    refreshed = loader.defaults()

    assert refreshed is not original
    assert refreshed.replay_skew_seconds == 600


def test_u_conf_07_policy_hierarchy_violation_detected(
    tmp_path: Path,
) -> None:
    """U-CONF-07: PolicyHierarchyViolation detected."""
    config_dir = _copy_configs_to(tmp_path)
    policies_path = config_dir / "security_policies.yaml"
    policies_path.write_text(
        policies_path.read_text(encoding="utf-8").replace(
            "max_risk: 75",
            "max_risk: 90",
            1,
        ),
        encoding="utf-8",
    )

    loader = PolicyLoader(config_dir)
    with pytest.raises(PolicyHierarchyViolation) as exc_info:
        loader.load_all()

    assert exc_info.value.child_name == "medical"
    assert exc_info.value.parent_name == "HIPAA-Basic"
    assert exc_info.value.field == "max_risk"
    assert exc_info.value.child_value == 90
    assert exc_info.value.parent_value == 85


def test_u_conf_08_invalid_security_mode_rejected(tmp_path: Path) -> None:
    """U-CONF-08: Invalid security mode rejected."""
    config_dir = _copy_configs_to(tmp_path)
    policies_path = config_dir / "security_policies.yaml"
    policies_path.write_text(
        policies_path.read_text(encoding="utf-8").replace(
            "min_strategy: SD",
            "min_strategy: INVALID_MODE",
            1,
        ),
        encoding="utf-8",
    )

    loader = PolicyLoader(config_dir)
    with pytest.raises(ConfigurationError, match="Invalid security mode"):
        loader.load_all()


def test_u_conf_09_invalid_trust_tier_rejected(tmp_path: Path) -> None:
    """U-CONF-09: Invalid trust tier rejected."""
    config_dir = _copy_configs_to(tmp_path)
    agents_path = config_dir / "agents.yaml"
    agents_path.write_text(
        agents_path.read_text(encoding="utf-8").replace(
            "tier: ESTABLISHED",
            "tier: UNKNOWN_TIER",
            1,
        ),
        encoding="utf-8",
    )

    loader = PolicyLoader(config_dir)
    with pytest.raises(ConfigurationError, match="unknown trust tier"):
        loader.load_all()


def test_u_conf_10_accessor_methods_return_immutable_data(
    loader: PolicyLoader,
) -> None:
    """U-CONF-10: Accessor methods return immutable data."""
    loader.load_all()

    trust_tiers = loader.trust_tiers()
    assert dataclasses.is_dataclass(trust_tiers)
    assert trust_tiers.__dataclass_params__.frozen is True

    with pytest.raises(dataclasses.FrozenInstanceError):
        trust_tiers.version = "9.9"  # type: ignore[misc]

    tiers_mapping = trust_tiers.tiers
    with pytest.raises(TypeError):
        tiers_mapping["NEW"] = trust_tiers.tiers["VERIFIED"]  # type: ignore[index]

    protected = loader.protected_attributes()
    assert isinstance(protected.always_protect, frozenset)

    policy = loader.security_policies().policies["medical"]
    assert isinstance(policy.forbidden_attributes, frozenset)


def test_u_conf_11_apex_control_config_loads_successfully(
    loader: PolicyLoader,
) -> None:
    """U-CONF-11: APEX control config loads successfully."""
    loader.load_all()
    apex_control = loader.apex_control()

    assert apex_control.version == "1.0"
    assert apex_control.horizons["medical"] == 20
    assert apex_control.kappa["financial"] == pytest.approx(2.5)
    assert apex_control.reserve_factors["VERIFIED"] == pytest.approx(0.7)
    assert apex_control.risk_discount_max == pytest.approx(0.5)
    assert apex_control.gamma == pytest.approx(0.85)
    assert apex_control.allocation_rule == "equal_division"


def test_u_conf_12_apex_control_unknown_horizon_domain_rejected(
    tmp_path: Path,
) -> None:
    """U-CONF-12: apex_control horizons referencing unknown domain rejected."""
    config_dir = _copy_configs_to(tmp_path)
    apex_control_path = config_dir / "apex_control.yaml"
    apex_control_path.write_text(
        apex_control_path.read_text(encoding="utf-8").replace(
            "medical: 20",
            "atlantis: 20",
            1,
        ),
        encoding="utf-8",
    )

    loader = PolicyLoader(config_dir)
    with pytest.raises(ConfigurationError, match="unknown domain"):
        loader.load_all()


def test_u_conf_13_apex_control_unknown_reserve_tier_rejected(
    tmp_path: Path,
) -> None:
    """U-CONF-13: apex_control reserve_factors referencing unknown trust tier rejected."""
    config_dir = _copy_configs_to(tmp_path)
    apex_control_path = config_dir / "apex_control.yaml"
    apex_control_path.write_text(
        apex_control_path.read_text(encoding="utf-8").replace(
            "VERIFIED: 0.7",
            "SUPREME: 0.7",
            1,
        ),
        encoding="utf-8",
    )

    loader = PolicyLoader(config_dir)
    with pytest.raises(ConfigurationError, match="unknown trust tier"):
        loader.load_all()


def test_u_conf_14_apex_control_missing_horizon_domain_rejected(
    tmp_path: Path,
) -> None:
    """U-CONF-14: apex_control missing domain entry in horizons rejected."""
    config_dir = _copy_configs_to(tmp_path)
    apex_control_path = config_dir / "apex_control.yaml"
    apex_control_path.write_text(
        apex_control_path.read_text(encoding="utf-8").replace(
            "  medical: 20\n",
            "",
            1,
        ),
        encoding="utf-8",
    )

    loader = PolicyLoader(config_dir)
    with pytest.raises(ConfigurationError, match="missing entries for domains"):
        loader.load_all()


def test_u_conf_15_apex_control_invalid_allocation_rule_rejected(
    tmp_path: Path,
) -> None:
    """U-CONF-15: apex_control invalid allocation_rule rejected."""
    config_dir = _copy_configs_to(tmp_path)
    apex_control_path = config_dir / "apex_control.yaml"
    apex_control_path.write_text(
        apex_control_path.read_text(encoding="utf-8").replace(
            "allocation_rule: equal_division",
            "allocation_rule: bogus_rule",
            1,
        ),
        encoding="utf-8",
    )

    loader = PolicyLoader(config_dir)
    with pytest.raises(ConfigurationError, match="allocation_rule"):
        loader.load_all()


def test_u_conf_16_apex_control_risk_discount_max_out_of_range_rejected(
    tmp_path: Path,
) -> None:
    """U-CONF-16: apex_control risk_discount_max out of range rejected."""
    config_dir = _copy_configs_to(tmp_path)
    apex_control_path = config_dir / "apex_control.yaml"
    apex_control_path.write_text(
        apex_control_path.read_text(encoding="utf-8").replace(
            "risk_discount_max: 0.5",
            "risk_discount_max: 1.5",
            1,
        ),
        encoding="utf-8",
    )

    loader = PolicyLoader(config_dir)
    with pytest.raises(ConfigurationError, match="risk_discount_max"):
        loader.load_all()


def test_u_conf_17_apex_control_gamma_out_of_range_rejected(
    tmp_path: Path,
) -> None:
    """U-CONF-17: apex_control gamma out of range rejected."""
    config_dir = _copy_configs_to(tmp_path)
    apex_control_path = config_dir / "apex_control.yaml"
    apex_control_path.write_text(
        apex_control_path.read_text(encoding="utf-8").replace(
            "gamma: 0.85",
            "gamma: 1.5",
            1,
        ),
        encoding="utf-8",
    )

    loader = PolicyLoader(config_dir)
    with pytest.raises(ConfigurationError, match="gamma"):
        loader.load_all()


def test_u_conf_18_apex_control_accessor_returns_immutable_data(
    loader: PolicyLoader,
) -> None:
    """U-CONF-18: APEX control accessor returns immutable data."""
    loader.load_all()

    apex_control = loader.apex_control()
    assert dataclasses.is_dataclass(apex_control)
    assert apex_control.__dataclass_params__.frozen is True

    with pytest.raises(dataclasses.FrozenInstanceError):
        apex_control.version = "9.9"  # type: ignore[misc]

    with pytest.raises(TypeError):
        apex_control.horizons["new_domain"] = 5  # type: ignore[index]
