"""
ACSO v2 — Policy Engine (Phase 3).

Enforces domain security policies after strategy selection and before
cryptographic processing.  Agents cannot bypass policy by requesting a
different security mode.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from acso.core.exceptions import ConfigurationError
from acso.message.format import AgentRequest, SecurityMode
from acso.orchestration.policy_loader import PolicyLoader, SecurityPolicyDefinition
from acso.orchestration.strategy_selector import StrategyDecision

_IGNORED_CONTEXT_KEYS: frozenset[str] = frozenset(
    {
        "security_mode",
        "proof_type",
        "trust_level",
        "trust_score",
        "zk_statement",
        "zkp_statements",
        "sensitivity_hint",
        "requested_attributes",
    }
)


@dataclass(frozen=True)
class PolicyDecision:
    """
    Immutable policy enforcement outcome for one orchestration request.

    Attributes
    ----------
    allowed : bool
        Whether the request may proceed under the selected strategy.
    security_mode : SecurityMode
        Effective mode after policy enforcement (may be ``BLOCKED``).
    policy_name : str
        Policy evaluated from ``security_policies.yaml``.
    reason : str
        Human-readable explanation of the decision.
    forbidden_attributes : frozenset[str]
        Forbidden attributes detected in the request, if any.
    required_disclosure : frozenset[str]
        Attributes permitted/required for disclosure under ``request.task``.
    """

    allowed: bool
    security_mode: SecurityMode
    policy_name: str
    reason: str
    forbidden_attributes: frozenset[str]
    required_disclosure: frozenset[str]


class PolicyEngine:
    """
    Configuration-driven domain policy enforcer.

    Parameters
    ----------
    policy_loader : PolicyLoader
        Source for ``security_policies.yaml`` definitions.
    """

    def __init__(self, policy_loader: PolicyLoader) -> None:
        self._policy_loader = policy_loader

    def evaluate(
        self,
        policy_name: str,
        strategy: StrategyDecision,
        request: AgentRequest,
    ) -> PolicyDecision:
        """
        Evaluate ``request`` against ``policy_name`` after strategy selection.

        Parameters
        ----------
        policy_name : str
            Named policy from ``security_policies.yaml``.
        strategy : StrategyDecision
            Outcome from ``StrategySelector``; the only accepted mode source.
        request : AgentRequest
            Orchestrator input whose ``context`` keys represent requested
            attributes.

        Returns
        -------
        PolicyDecision
            Immutable enforcement outcome.

        Raises
        ------
        ConfigurationError
            If ``policy_name`` is unknown.
        """
        policy = self._load_policy(policy_name)
        required_disclosure = _required_disclosure(policy, request.task)

        if strategy.security_mode == SecurityMode.BLOCKED:
            return PolicyDecision(
                allowed=False,
                security_mode=SecurityMode.BLOCKED,
                policy_name=policy_name,
                reason=strategy.reason,
                forbidden_attributes=frozenset(),
                required_disclosure=required_disclosure,
            )

        requested = _requested_attributes(request.context)
        violations = requested & policy.forbidden_attributes
        if violations:
            sorted_violations = ", ".join(sorted(violations))
            return PolicyDecision(
                allowed=False,
                security_mode=SecurityMode.BLOCKED,
                policy_name=policy_name,
                reason=(
                    f"forbidden attributes present in request: "
                    f"{sorted_violations}"
                ),
                forbidden_attributes=frozenset(violations),
                required_disclosure=required_disclosure,
            )

        return PolicyDecision(
            allowed=True,
            security_mode=strategy.security_mode,
            policy_name=policy_name,
            reason=(
                f"policy {policy_name!r} satisfied; "
                f"strategy mode {strategy.security_mode.value} approved"
            ),
            forbidden_attributes=frozenset(),
            required_disclosure=required_disclosure,
        )

    def _load_policy(self, policy_name: str) -> SecurityPolicyDefinition:
        policies = self._policy_loader.security_policies().policies
        if policy_name not in policies:
            raise ConfigurationError(f"Unknown policy: {policy_name!r}")
        return policies[policy_name]


def _requested_attributes(context: Mapping[str, Any]) -> frozenset[str]:
    """Extract unique requested attribute names, ignoring client hint keys."""
    names: set[str] = set()
    explicit = context.get("requested_attributes")
    if isinstance(explicit, list):
        for item in explicit:
            if isinstance(item, str) and item:
                names.add(item)

    for key in context:
        if key in _IGNORED_CONTEXT_KEYS:
            continue
        if isinstance(key, str) and key:
            names.add(key)

    return frozenset(names)


def _required_disclosure(
    policy: SecurityPolicyDefinition,
    task: str,
) -> frozenset[str]:
    schema = policy.disclosure_schema.get(task)
    if schema is None:
        return frozenset()
    return frozenset(schema)
