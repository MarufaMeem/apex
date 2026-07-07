"""
ACSO v2 — Risk Analyzer (BLOCKER 07 / BLOCKER 08 resolution).

Computes an objective risk score from task, requested attributes, domain,
and requester trust tier.  Agents cannot influence the score through
request fields — there are no client-controlled security hints in
``AgentRequest``.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

from acso.core.exceptions import ConfigurationError
from acso.message.format import AgentRequest
from acso.orchestration.policy_loader import PolicyLoader

# Context keys that must never influence risk scoring, even if present
# in the payload.  Agents may send these fields but they are ignored.
_IGNORED_CONTEXT_KEYS: frozenset[str] = frozenset(
    {
        "security_mode",
        "proof_type",
        "trust_level",
        "zk_statement",
        "zkp_statements",
        "sensitivity_hint",
        "requested_attributes",
    }
)


class RiskLevel(str, Enum):
    """Discrete risk band derived from the clamped numeric score."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class RiskAssessment:
    """
    Immutable outcome of a single ``RiskAnalyzer.analyze`` call.

    Attributes
    ----------
    risk_score : int
        Clamped numeric score in ``[0, 100]``.
    risk_level : RiskLevel
        Discrete band derived from ``risk_score``.
    matched_attributes : frozenset[str]
        Protected attributes from the request that contributed modifiers.
    reasons : tuple[str, ...]
        Human-readable audit trail of score components.
    """

    risk_score: int
    risk_level: RiskLevel
    matched_attributes: frozenset[str]
    reasons: tuple[str, ...]


class RiskAnalyzer:
    """
    Configuration-driven risk scorer for orchestrator requests.

    Parameters
    ----------
    policy_loader : PolicyLoader
        Source for ``risk_weights.yaml``, ``protected_attributes.yaml``,
        ``domains.yaml``, and agent trust tier lookup.
    """

    def __init__(self, policy_loader: PolicyLoader) -> None:
        self._policy_loader = policy_loader

    def analyze(self, request: AgentRequest) -> RiskAssessment:
        """
        Compute risk for ``request`` using only YAML configuration.

        Parameters
        ----------
        request : AgentRequest
            Orchestrator input.  Only ``task``, ``domain``, ``requester``,
            and attribute keys in ``context`` influence the score.

        Returns
        -------
        RiskAssessment
            Immutable score, level, matched attributes, and reasons.

        Raises
        ------
        ConfigurationError
            If ``task`` or ``domain`` is not defined in configuration.
        """
        weights = self._policy_loader.risk_weights()
        protected = self._policy_loader.protected_attributes()
        domains = self._policy_loader.domains()

        if request.task not in weights.task_base_scores:
            raise ConfigurationError(f"Unknown task: {request.task!r}")
        if request.domain not in domains.domains:
            raise ConfigurationError(f"Unknown domain: {request.domain!r}")

        reasons: list[str] = []
        score = weights.task_base_scores[request.task]
        reasons.append(
            f"task {request.task!r} base score {weights.task_base_scores[request.task]}"
        )

        protected_union = (
            protected.always_protect
            | protected.sensitive_for_risk
            | protected.financial_identifiers
        )
        requested = _requested_attributes(request.context)
        matched: set[str] = set()

        for attribute in sorted(requested):
            if attribute not in protected_union:
                continue
            modifier = weights.attribute_modifiers.get(attribute)
            if modifier is None:
                continue
            score += modifier
            matched.add(attribute)
            reasons.append(
                f"protected attribute {attribute!r} modifier +{modifier}"
            )

        domain_definition = domains.domains[request.domain]
        score += domain_definition.risk_modifier
        reasons.append(
            f"domain {request.domain!r} modifier "
            f"+{domain_definition.risk_modifier}"
        )

        tier = _requester_trust_tier(self._policy_loader, request.requester)
        trust_modifier = weights.trust_tier_modifiers.get(tier)
        if trust_modifier is None:
            raise ConfigurationError(f"Unknown trust tier: {tier!r}")
        score += trust_modifier
        reasons.append(f"trust tier {tier!r} modifier {trust_modifier:+d}")

        clamped = max(0, min(100, score))
        if clamped != score:
            reasons.append(f"score clamped from {score} to {clamped}")

        return RiskAssessment(
            risk_score=clamped,
            risk_level=_score_to_level(clamped),
            matched_attributes=frozenset(matched),
            reasons=tuple(reasons),
        )


def _requested_attributes(context: Mapping[str, Any]) -> frozenset[str]:
    """
    Extract unique requested attribute names from ``context``.

    Explicit lists under ``requested_attributes`` are de-duplicated.
    Top-level context keys are treated as present attributes except for
    ignored agent-controlled hint keys.
    """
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


def _requester_trust_tier(policy_loader: PolicyLoader, requester: str) -> str:
    agents = policy_loader.agents().agents
    agent = agents.get(requester)
    if agent is not None:
        return agent.tier
    return policy_loader.defaults().default_trust_tier


def _score_to_level(score: int) -> RiskLevel:
    if score <= 24:
        return RiskLevel.LOW
    if score <= 49:
        return RiskLevel.MEDIUM
    if score <= 74:
        return RiskLevel.HIGH
    return RiskLevel.CRITICAL
