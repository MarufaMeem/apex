"""
ACSO v2 — YAML configuration loader (Phase 3).

Loads, validates, and caches all orchestration configuration from ``configs/``.
The orchestrator must never hard-code policies; every threshold, tier, and
domain rule is sourced from YAML via ``PolicyLoader``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

import yaml

from acso.core.exceptions import (
    ConfigurationError,
    PolicyHierarchyViolation,
    PolicyParseError,
)
from acso.message.format import SecurityMode

_CONFIG_FILENAMES: tuple[str, ...] = (
    "trust_tiers.yaml",
    "risk_weights.yaml",
    "security_policies.yaml",
    "dp_budgets.yaml",
    "protected_attributes.yaml",
    "domains.yaml",
    "agents.yaml",
    "defaults.yaml",
    "strategy_matrix.yaml",
    "apex_control.yaml",
)

_REQUIRED_RISK_LEVELS: frozenset[str] = frozenset(
    {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
)

_VALID_SECURITY_MODES: frozenset[str] = frozenset(mode.value for mode in SecurityMode)

_VALID_ALLOCATION_RULES: frozenset[str] = frozenset(
    {"equal_division", "geometric_decay"}
)


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys."""


def _construct_unique_mapping(
    loader: _UniqueKeySafeLoader,
    node: yaml.MappingNode,
    deep: bool = False,
) -> dict[str, Any]:
    mapping: dict[str, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str):
            raise ConfigurationError(
                f"Non-string mapping key {key!r} in {loader.name}"
            )
        if key in mapping:
            raise ConfigurationError(
                f"Duplicate key {key!r} in {loader.name}"
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


@dataclass(frozen=True)
class TrustTierDefinition:
    """Definition of one agent trust tier."""

    name: str
    min_score: int
    max_score: int
    modifier: int


@dataclass(frozen=True)
class TrustTiersConfig:
    version: str
    tiers: Mapping[str, TrustTierDefinition]


@dataclass(frozen=True)
class RiskWeightsConfig:
    version: str
    task_base_scores: Mapping[str, int]
    attribute_modifiers: Mapping[str, int]
    trust_tier_modifiers: Mapping[str, int]
    thresholds: Mapping[str, int]


@dataclass(frozen=True)
class SecurityPolicyDefinition:
    name: str
    max_risk: int
    parent: str | None = None
    min_strategy: str | None = None
    forbidden_attributes: frozenset[str] = field(default_factory=frozenset)
    disclosure_schema: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    requires_consent: bool = True
    audit_required: bool = True


@dataclass(frozen=True)
class SecurityPoliciesConfig:
    version: str
    policies: Mapping[str, SecurityPolicyDefinition]


@dataclass(frozen=True)
class DomainBudgetDefinition:
    name: str
    ceiling: float


@dataclass(frozen=True)
class DPBudgetsConfig:
    version: str
    global_ceiling: float
    domains: Mapping[str, DomainBudgetDefinition]


@dataclass(frozen=True)
class ProtectedAttributesConfig:
    version: str
    always_protect: frozenset[str]
    sensitive_for_risk: frozenset[str]
    financial_identifiers: frozenset[str]


@dataclass(frozen=True)
class DomainDefinition:
    name: str
    regulation: str
    policy: str
    description: str
    risk_modifier: int


@dataclass(frozen=True)
class DomainsConfig:
    version: str
    domains: Mapping[str, DomainDefinition]


@dataclass(frozen=True)
class AgentDefinition:
    agent_id: str
    tier: str
    domain: str


@dataclass(frozen=True)
class AgentsConfig:
    version: str
    agents: Mapping[str, AgentDefinition]


@dataclass(frozen=True)
class DefaultsConfig:
    version: str
    protocol_version: str
    replay_skew_seconds: int
    session_key_bytes: int
    default_domain: str
    default_trust_tier: str
    default_max_risk: int
    audit_required: bool


@dataclass(frozen=True)
class StrategyMatrixConfig:
    version: str
    matrix: Mapping[str, Mapping[str, str]]


@dataclass(frozen=True)
class APEXControlConfig:
    """
    Tunable parameters for the APEX adaptive privacy-control layer.

    See Research Implementation Blueprint, Part 8.1. This dataclass only
    holds validated, loaded-once configuration; it contains no decision
    logic (Blueprint Part 2.2 — algorithms are implemented elsewhere).
    """

    version: str
    horizons: Mapping[str, int]
    kappa: Mapping[str, float]
    reserve_factors: Mapping[str, float]
    risk_discount_max: float
    gamma: float
    allocation_rule: str


@dataclass(frozen=True)
class _ConfigBundle:
    trust_tiers: TrustTiersConfig
    risk_weights: RiskWeightsConfig
    security_policies: SecurityPoliciesConfig
    dp_budgets: DPBudgetsConfig
    protected_attributes: ProtectedAttributesConfig
    domains: DomainsConfig
    agents: AgentsConfig
    defaults: DefaultsConfig
    strategy_matrix: StrategyMatrixConfig
    apex_control: APEXControlConfig


class PolicyLoader:
    """
    Load, validate, and cache ACSO orchestration YAML configuration.

    Parameters
    ----------
    config_dir : Path | None
        Directory containing the ten required YAML files.  Defaults to
        ``<project_root>/configs``.
    """

    def __init__(self, config_dir: Path | str | None = None) -> None:
        self._config_dir = (
            Path(config_dir)
            if config_dir is not None
            else _default_config_dir()
        )
        self._cache: _ConfigBundle | None = None

    def load_all(self) -> None:
        """Parse, validate, and cache all configuration files."""
        raw = self._read_all_files()
        bundle = _ConfigBundle(
            trust_tiers=_parse_trust_tiers(raw["trust_tiers.yaml"]),
            risk_weights=_parse_risk_weights(raw["risk_weights.yaml"]),
            security_policies=_parse_security_policies(
                raw["security_policies.yaml"]
            ),
            dp_budgets=_parse_dp_budgets(raw["dp_budgets.yaml"]),
            protected_attributes=_parse_protected_attributes(
                raw["protected_attributes.yaml"]
            ),
            domains=_parse_domains(raw["domains.yaml"]),
            agents=_parse_agents(raw["agents.yaml"]),
            defaults=_parse_defaults(raw["defaults.yaml"]),
            strategy_matrix=_parse_strategy_matrix(raw["strategy_matrix.yaml"]),
            apex_control=_parse_apex_control(raw["apex_control.yaml"]),
        )
        _validate_cross_references(bundle)
        self._cache = bundle

    def reload(self) -> None:
        """Invalidate the cache and reload all configuration from disk."""
        self._cache = None
        self.load_all()

    def trust_tiers(self) -> TrustTiersConfig:
        return self._require_cache().trust_tiers

    def risk_weights(self) -> RiskWeightsConfig:
        return self._require_cache().risk_weights

    def security_policies(self) -> SecurityPoliciesConfig:
        return self._require_cache().security_policies

    def dp_budgets(self) -> DPBudgetsConfig:
        return self._require_cache().dp_budgets

    def protected_attributes(self) -> ProtectedAttributesConfig:
        return self._require_cache().protected_attributes

    def domains(self) -> DomainsConfig:
        return self._require_cache().domains

    def agents(self) -> AgentsConfig:
        return self._require_cache().agents

    def defaults(self) -> DefaultsConfig:
        return self._require_cache().defaults

    def strategy_matrix(self) -> StrategyMatrixConfig:
        return self._require_cache().strategy_matrix

    def apex_control(self) -> APEXControlConfig:
        return self._require_cache().apex_control

    def _require_cache(self) -> _ConfigBundle:
        if self._cache is None:
            self.load_all()
        assert self._cache is not None
        return self._cache

    def _read_all_files(self) -> dict[str, Any]:
        loaded: dict[str, Any] = {}
        for filename in _CONFIG_FILENAMES:
            path = self._config_dir / filename
            if not path.is_file():
                raise ConfigurationError(
                    f"Required configuration file not found: {path}"
                )
            loaded[filename] = _load_yaml_file(path)
        return loaded


def _default_config_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "configs"


def _load_yaml_file(path: Path) -> Any:
    try:
        with path.open(encoding="utf-8") as handle:
            return yaml.load(handle, Loader=_UniqueKeySafeLoader)
    except ConfigurationError:
        raise
    except yaml.YAMLError as exc:
        raise PolicyParseError(str(path), exc) from exc


def _require_mapping(data: Any, label: str) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ConfigurationError(f"{label} must be a YAML mapping")
    return data


def _require_version(data: dict[str, Any], label: str) -> str:
    version = data.get("version")
    if not isinstance(version, str) or not version:
        raise ConfigurationError(f"{label} missing required 'version'")
    return version


def _immutable_mapping(data: dict[str, Any]) -> Mapping[str, Any]:
    return MappingProxyType(dict(data))


def _parse_trust_tiers(data: Any) -> TrustTiersConfig:
    root = _require_mapping(data, "trust_tiers.yaml")
    version = _require_version(root, "trust_tiers.yaml")
    tiers_raw = root.get("tiers")
    if not isinstance(tiers_raw, dict) or not tiers_raw:
        raise ConfigurationError("trust_tiers.yaml missing required 'tiers'")

    tiers: dict[str, TrustTierDefinition] = {}
    for name, entry in tiers_raw.items():
        tier_map = _require_mapping(entry, f"trust tier {name!r}")
        try:
            tiers[name] = TrustTierDefinition(
                name=name,
                min_score=int(tier_map["min_score"]),
                max_score=int(tier_map["max_score"]),
                modifier=int(tier_map["modifier"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigurationError(
                f"Invalid trust tier definition for {name!r}: {exc}"
            ) from exc

    return TrustTiersConfig(version=version, tiers=_immutable_mapping(tiers))


def _parse_risk_weights(data: Any) -> RiskWeightsConfig:
    root = _require_mapping(data, "risk_weights.yaml")
    version = _require_version(root, "risk_weights.yaml")
    for section in (
        "task_base_scores",
        "attribute_modifiers",
        "trust_tier_modifiers",
        "thresholds",
    ):
        if section not in root or not isinstance(root[section], dict):
            raise ConfigurationError(
                f"risk_weights.yaml missing required {section!r}"
            )

    return RiskWeightsConfig(
        version=version,
        task_base_scores=_immutable_int_mapping(
            root["task_base_scores"], "task_base_scores"
        ),
        attribute_modifiers=_immutable_int_mapping(
            root["attribute_modifiers"], "attribute_modifiers"
        ),
        trust_tier_modifiers=_immutable_int_mapping(
            root["trust_tier_modifiers"], "trust_tier_modifiers"
        ),
        thresholds=_immutable_int_mapping(root["thresholds"], "thresholds"),
    )


def _parse_security_policies(data: Any) -> SecurityPoliciesConfig:
    root = _require_mapping(data, "security_policies.yaml")
    version = _require_version(root, "security_policies.yaml")
    policies_raw = root.get("policies")
    if not isinstance(policies_raw, dict) or not policies_raw:
        raise ConfigurationError(
            "security_policies.yaml missing required 'policies'"
        )

    policies: dict[str, SecurityPolicyDefinition] = {}
    for name, entry in policies_raw.items():
        policy_map = _require_mapping(entry, f"policy {name!r}")
        try:
            max_risk = int(policy_map["max_risk"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigurationError(
                f"Policy {name!r} missing valid 'max_risk': {exc}"
            ) from exc

        min_strategy = policy_map.get("min_strategy")
        if min_strategy is not None:
            if not isinstance(min_strategy, str):
                raise ConfigurationError(
                    f"Policy {name!r} min_strategy must be a string"
                )
            _validate_security_mode(min_strategy, f"policy {name!r}")

        parent = policy_map.get("parent")
        if parent is not None and not isinstance(parent, str):
            raise ConfigurationError(
                f"Policy {name!r} parent must be a string"
            )

        forbidden = policy_map.get("forbidden_attributes", [])
        if not isinstance(forbidden, list):
            raise ConfigurationError(
                f"Policy {name!r} forbidden_attributes must be a list"
            )

        schema_raw = policy_map.get("disclosure_schema", {})
        if not isinstance(schema_raw, dict):
            raise ConfigurationError(
                f"Policy {name!r} disclosure_schema must be a mapping"
            )
        schema = {
            task: tuple(attributes)
            for task, attributes in schema_raw.items()
            if isinstance(attributes, list)
        }

        policies[name] = SecurityPolicyDefinition(
            name=name,
            max_risk=max_risk,
            parent=parent,
            min_strategy=min_strategy,
            forbidden_attributes=frozenset(str(item) for item in forbidden),
            disclosure_schema=_immutable_tuple_mapping(schema),
            requires_consent=bool(policy_map.get("requires_consent", True)),
            audit_required=bool(policy_map.get("audit_required", True)),
        )

    _validate_policy_hierarchy(policies)
    return SecurityPoliciesConfig(
        version=version,
        policies=_immutable_mapping(policies),
    )


def _parse_dp_budgets(data: Any) -> DPBudgetsConfig:
    root = _require_mapping(data, "dp_budgets.yaml")
    version = _require_version(root, "dp_budgets.yaml")
    defaults = root.get("defaults")
    if not isinstance(defaults, dict):
        raise ConfigurationError("dp_budgets.yaml missing required 'defaults'")
    try:
        global_ceiling = float(defaults["global_ceiling"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigurationError(
            f"dp_budgets.yaml defaults.global_ceiling invalid: {exc}"
        ) from exc

    domains_raw = root.get("domains")
    if not isinstance(domains_raw, dict) or not domains_raw:
        raise ConfigurationError("dp_budgets.yaml missing required 'domains'")

    domains: dict[str, DomainBudgetDefinition] = {}
    for name, entry in domains_raw.items():
        domain_map = _require_mapping(entry, f"dp budget domain {name!r}")
        try:
            domains[name] = DomainBudgetDefinition(
                name=name,
                ceiling=float(domain_map["ceiling"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigurationError(
                f"Invalid dp budget for domain {name!r}: {exc}"
            ) from exc

    return DPBudgetsConfig(
        version=version,
        global_ceiling=global_ceiling,
        domains=_immutable_mapping(domains),
    )


def _parse_protected_attributes(data: Any) -> ProtectedAttributesConfig:
    root = _require_mapping(data, "protected_attributes.yaml")
    version = _require_version(root, "protected_attributes.yaml")
    return ProtectedAttributesConfig(
        version=version,
        always_protect=_require_string_set(root, "always_protect"),
        sensitive_for_risk=_require_string_set(root, "sensitive_for_risk"),
        financial_identifiers=_require_string_set(
            root, "financial_identifiers"
        ),
    )


def _parse_domains(data: Any) -> DomainsConfig:
    root = _require_mapping(data, "domains.yaml")
    version = _require_version(root, "domains.yaml")
    domains_raw = root.get("domains")
    if not isinstance(domains_raw, dict) or not domains_raw:
        raise ConfigurationError("domains.yaml missing required 'domains'")

    domains: dict[str, DomainDefinition] = {}
    for name, entry in domains_raw.items():
        domain_map = _require_mapping(entry, f"domain {name!r}")
        try:
            domains[name] = DomainDefinition(
                name=name,
                regulation=str(domain_map["regulation"]),
                policy=str(domain_map["policy"]),
                description=str(domain_map.get("description", "")),
                risk_modifier=int(domain_map["risk_modifier"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigurationError(
                f"Invalid domain definition for {name!r}: {exc}"
            ) from exc

    return DomainsConfig(version=version, domains=_immutable_mapping(domains))


def _parse_agents(data: Any) -> AgentsConfig:
    root = _require_mapping(data, "agents.yaml")
    version = _require_version(root, "agents.yaml")
    agents_raw = root.get("agents")
    if not isinstance(agents_raw, dict) or not agents_raw:
        raise ConfigurationError("agents.yaml missing required 'agents'")

    agents: dict[str, AgentDefinition] = {}
    for agent_id, entry in agents_raw.items():
        agent_map = _require_mapping(entry, f"agent {agent_id!r}")
        try:
            agents[agent_id] = AgentDefinition(
                agent_id=agent_id,
                tier=str(agent_map["tier"]),
                domain=str(agent_map["domain"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigurationError(
                f"Invalid agent definition for {agent_id!r}: {exc}"
            ) from exc

    return AgentsConfig(version=version, agents=_immutable_mapping(agents))


def _parse_defaults(data: Any) -> DefaultsConfig:
    root = _require_mapping(data, "defaults.yaml")
    version = _require_version(root, "defaults.yaml")
    required_fields = (
        "protocol_version",
        "replay_skew_seconds",
        "session_key_bytes",
        "default_domain",
        "default_trust_tier",
        "default_max_risk",
        "audit_required",
    )
    for field_name in required_fields:
        if field_name not in root:
            raise ConfigurationError(
                f"defaults.yaml missing required {field_name!r}"
            )

    return DefaultsConfig(
        version=version,
        protocol_version=str(root["protocol_version"]),
        replay_skew_seconds=int(root["replay_skew_seconds"]),
        session_key_bytes=int(root["session_key_bytes"]),
        default_domain=str(root["default_domain"]),
        default_trust_tier=str(root["default_trust_tier"]),
        default_max_risk=int(root["default_max_risk"]),
        audit_required=bool(root["audit_required"]),
    )


def _parse_strategy_matrix(data: Any) -> StrategyMatrixConfig:
    root = _require_mapping(data, "strategy_matrix.yaml")
    version = _require_version(root, "strategy_matrix.yaml")
    matrix_raw = root.get("matrix")
    if not isinstance(matrix_raw, dict) or not matrix_raw:
        raise ConfigurationError(
            "strategy_matrix.yaml missing required 'matrix'"
        )

    matrix: dict[str, dict[str, str]] = {}
    for trust_tier, row in matrix_raw.items():
        if not isinstance(trust_tier, str):
            raise ConfigurationError(
                "strategy_matrix.yaml trust tier keys must be strings"
            )
        row_map = _require_mapping(row, f"strategy matrix row {trust_tier!r}")
        parsed_row: dict[str, str] = {}
        for risk_level, mode in row_map.items():
            if not isinstance(risk_level, str):
                raise ConfigurationError(
                    f"strategy matrix row {trust_tier!r} keys must be strings"
                )
            if not isinstance(mode, str):
                raise ConfigurationError(
                    f"strategy matrix[{trust_tier!r}][{risk_level!r}] "
                    "must be a string"
                )
            _validate_security_mode(mode, f"strategy matrix[{trust_tier!r}]")
            parsed_row[risk_level] = mode
        matrix[trust_tier] = parsed_row

    immutable_matrix = {
        tier: MappingProxyType(dict(rows)) for tier, rows in matrix.items()
    }
    return StrategyMatrixConfig(
        version=version,
        matrix=MappingProxyType(immutable_matrix),
    )


def _parse_apex_control(data: Any) -> APEXControlConfig:
    root = _require_mapping(data, "apex_control.yaml")
    version = _require_version(root, "apex_control.yaml")
    for section in ("horizons", "kappa", "reserve_factors"):
        if section not in root or not isinstance(root[section], dict):
            raise ConfigurationError(
                f"apex_control.yaml missing required {section!r}"
            )

    horizons = _immutable_int_mapping(root["horizons"], "apex_control.horizons")
    for domain_name, value in horizons.items():
        if value <= 0:
            raise ConfigurationError(
                f"apex_control.horizons[{domain_name!r}] must be > 0"
            )

    try:
        risk_discount_max = float(root["risk_discount_max"])
        gamma = float(root["gamma"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigurationError(
            f"apex_control.yaml risk_discount_max/gamma invalid: {exc}"
        ) from exc
    if not (0.0 < risk_discount_max <= 1.0):
        raise ConfigurationError(
            "apex_control.risk_discount_max must be in (0, 1]"
        )
    if not (0.0 < gamma < 1.0):
        raise ConfigurationError("apex_control.gamma must be in (0, 1)")

    allocation_rule = root.get("allocation_rule")
    if not isinstance(allocation_rule, str):
        raise ConfigurationError(
            "apex_control.yaml missing required 'allocation_rule'"
        )
    if allocation_rule not in _VALID_ALLOCATION_RULES:
        raise ConfigurationError(
            f"apex_control.allocation_rule {allocation_rule!r} invalid; "
            f"expected one of {sorted(_VALID_ALLOCATION_RULES)}"
        )

    return APEXControlConfig(
        version=version,
        horizons=horizons,
        kappa=_immutable_float_mapping(root["kappa"], "apex_control.kappa"),
        reserve_factors=_immutable_float_mapping(
            root["reserve_factors"], "apex_control.reserve_factors"
        ),
        risk_discount_max=risk_discount_max,
        gamma=gamma,
        allocation_rule=allocation_rule,
    )


def _immutable_int_mapping(data: dict[str, Any], label: str) -> Mapping[str, int]:
    parsed: dict[str, int] = {}
    for key, value in data.items():
        if not isinstance(key, str):
            raise ConfigurationError(f"{label} keys must be strings")
        try:
            parsed[key] = int(value)
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(
                f"{label}[{key!r}] must be an integer: {exc}"
            ) from exc
    return MappingProxyType(parsed)


def _immutable_float_mapping(data: dict[str, Any], label: str) -> Mapping[str, float]:
    parsed: dict[str, float] = {}
    for key, value in data.items():
        if not isinstance(key, str):
            raise ConfigurationError(f"{label} keys must be strings")
        try:
            parsed[key] = float(value)
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(
                f"{label}[{key!r}] must be a float: {exc}"
            ) from exc
    return MappingProxyType(parsed)


def _immutable_tuple_mapping(
    data: dict[str, tuple[str, ...]],
) -> Mapping[str, tuple[str, ...]]:
    return MappingProxyType(dict(data))


def _require_string_set(data: dict[str, Any], field_name: str) -> frozenset[str]:
    values = data.get(field_name)
    if not isinstance(values, list) or not values:
        raise ConfigurationError(
            f"protected_attributes.yaml missing required {field_name!r}"
        )
    return frozenset(str(item) for item in values)


def _validate_security_mode(mode: str, context: str) -> None:
    if mode not in _VALID_SECURITY_MODES:
        raise ConfigurationError(
            f"Invalid security mode {mode!r} in {context}; "
            f"expected one of {sorted(_VALID_SECURITY_MODES)}"
        )


def _validate_policy_hierarchy(
    policies: dict[str, SecurityPolicyDefinition],
) -> None:
    for name, policy in policies.items():
        if policy.parent is None:
            continue
        parent = policies.get(policy.parent)
        if parent is None:
            raise ConfigurationError(
                f"Policy {name!r} references unknown parent {policy.parent!r}"
            )
        if policy.max_risk > parent.max_risk:
            raise PolicyHierarchyViolation(
                child_name=name,
                parent_name=policy.parent,
                field="max_risk",
                child_value=policy.max_risk,
                parent_value=parent.max_risk,
            )


def _validate_cross_references(bundle: _ConfigBundle) -> None:
    tier_names = set(bundle.trust_tiers.tiers.keys())
    domain_names = set(bundle.domains.domains.keys())
    policy_names = set(bundle.security_policies.policies.keys())

    for tier_name in bundle.risk_weights.trust_tier_modifiers.keys():
        if tier_name not in tier_names:
            raise ConfigurationError(
                f"risk_weights trust_tier_modifiers references unknown tier "
                f"{tier_name!r}"
            )

    if bundle.defaults.default_trust_tier not in tier_names:
        raise ConfigurationError(
            f"defaults.default_trust_tier references unknown tier "
            f"{bundle.defaults.default_trust_tier!r}"
        )

    if bundle.defaults.default_domain not in domain_names:
        raise ConfigurationError(
            f"defaults.default_domain references unknown domain "
            f"{bundle.defaults.default_domain!r}"
        )

    for domain_name, domain in bundle.domains.domains.items():
        if domain.policy not in policy_names:
            raise ConfigurationError(
                f"domain {domain_name!r} references unknown policy "
                f"{domain.policy!r}"
            )
        if domain.regulation not in policy_names:
            raise ConfigurationError(
                f"domain {domain_name!r} references unknown regulation "
                f"{domain.regulation!r}"
            )

    for agent_id, agent in bundle.agents.agents.items():
        if agent.tier not in tier_names:
            raise ConfigurationError(
                f"agent {agent_id!r} references unknown trust tier "
                f"{agent.tier!r}"
            )
        if agent.domain not in domain_names:
            raise ConfigurationError(
                f"agent {agent_id!r} references unknown domain "
                f"{agent.domain!r}"
            )

    for domain_name in bundle.dp_budgets.domains.keys():
        if domain_name not in domain_names:
            raise ConfigurationError(
                f"dp_budgets domain {domain_name!r} not defined in domains.yaml"
            )

    _validate_strategy_matrix(bundle)
    _validate_apex_control(bundle)


def _validate_strategy_matrix(bundle: _ConfigBundle) -> None:
    tier_names = set(bundle.trust_tiers.tiers.keys())
    matrix = bundle.strategy_matrix.matrix

    missing_tiers = tier_names - set(matrix.keys())
    if missing_tiers:
        raise ConfigurationError(
            "strategy_matrix.yaml missing rows for trust tiers: "
            f"{sorted(missing_tiers)}"
        )

    unknown_tiers = set(matrix.keys()) - tier_names
    if unknown_tiers:
        raise ConfigurationError(
            "strategy_matrix.yaml references unknown trust tiers: "
            f"{sorted(unknown_tiers)}"
        )

    for trust_tier, row in matrix.items():
        missing_levels = _REQUIRED_RISK_LEVELS - set(row.keys())
        if missing_levels:
            raise ConfigurationError(
                f"strategy_matrix.yaml row {trust_tier!r} missing risk levels: "
                f"{sorted(missing_levels)}"
            )
        unknown_levels = set(row.keys()) - _REQUIRED_RISK_LEVELS
        if unknown_levels:
            raise ConfigurationError(
                f"strategy_matrix.yaml row {trust_tier!r} has invalid risk "
                f"levels: {sorted(unknown_levels)}"
            )


def _validate_apex_control(bundle: _ConfigBundle) -> None:
    domain_names = set(bundle.domains.domains.keys())
    tier_names = set(bundle.trust_tiers.tiers.keys())
    apex_control = bundle.apex_control

    for domain_name in apex_control.horizons.keys():
        if domain_name not in domain_names:
            raise ConfigurationError(
                f"apex_control.horizons references unknown domain "
                f"{domain_name!r}"
            )
    missing_horizon_domains = domain_names - set(apex_control.horizons.keys())
    if missing_horizon_domains:
        raise ConfigurationError(
            "apex_control.horizons missing entries for domains: "
            f"{sorted(missing_horizon_domains)}"
        )

    for domain_name in apex_control.kappa.keys():
        if domain_name not in domain_names:
            raise ConfigurationError(
                f"apex_control.kappa references unknown domain {domain_name!r}"
            )
    missing_kappa_domains = domain_names - set(apex_control.kappa.keys())
    if missing_kappa_domains:
        raise ConfigurationError(
            "apex_control.kappa missing entries for domains: "
            f"{sorted(missing_kappa_domains)}"
        )

    for tier_name in apex_control.reserve_factors.keys():
        if tier_name not in tier_names:
            raise ConfigurationError(
                f"apex_control.reserve_factors references unknown trust "
                f"tier {tier_name!r}"
            )
    missing_reserve_tiers = tier_names - set(apex_control.reserve_factors.keys())
    if missing_reserve_tiers:
        raise ConfigurationError(
            "apex_control.reserve_factors missing entries for trust tiers: "
            f"{sorted(missing_reserve_tiers)}"
        )
