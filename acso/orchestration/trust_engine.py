"""
ACSO v2 — Trust Engine (BLOCKER 06 resolution).

Maintains runtime trust scores for registered agents.  Trust tier and
score are derived from YAML configuration and in-memory state — agents
never declare their own trust level.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

from acso.core.exceptions import AgentNotRegistered
from acso.orchestration.policy_loader import PolicyLoader, TrustTierDefinition


@dataclass(frozen=True)
class TrustAssessment:
    """
    Immutable trust evaluation for one registered agent.

    Attributes
    ----------
    agent_id : str
        Registered agent identifier.
    trust_score : int
        Current runtime score in ``[0, 100]``.
    trust_tier : str
        Tier name derived from ``trust_tiers.yaml`` for ``trust_score``.
    reasons : tuple[str, ...]
        Audit trail explaining the assessment.
    """

    agent_id: str
    trust_score: int
    trust_tier: str
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class TrustSnapshotEntry:
    """One agent row in a :class:`TrustSnapshot`."""

    agent_id: str
    trust_score: int
    trust_tier: str
    configured_tier: str
    default_score: int


@dataclass(frozen=True)
class TrustSnapshot:
    """Immutable point-in-time view of all registered agent trust state."""

    entries: tuple[TrustSnapshotEntry, ...]
    scores: Mapping[str, int]


class TrustEngine:
    """
    Configuration-backed trust scorer with runtime mutation.

    Parameters
    ----------
    policy_loader : PolicyLoader
        Source for ``agents.yaml`` and ``trust_tiers.yaml``.  YAML files
        are never modified at runtime.
    """

    def __init__(self, policy_loader: PolicyLoader) -> None:
        self._policy_loader = policy_loader
        self._lock = threading.Lock()
        self._scores: dict[str, int] = {}
        self._default_scores: dict[str, int] = {}
        self._configured_tiers: dict[str, str] = {}
        self._initialize_from_config()

    def evaluate(self, agent_id: str) -> TrustAssessment:
        """
        Return the current trust assessment for ``agent_id``.

        Raises
        ------
        AgentNotRegistered
            If ``agent_id`` is absent from ``agents.yaml``.
        """
        with self._lock:
            score = self._require_score(agent_id)
            tier = self._tier_for_score(score)
            configured = self._configured_tiers[agent_id]
            return TrustAssessment(
                agent_id=agent_id,
                trust_score=score,
                trust_tier=tier,
                reasons=(
                    f"registered agent {agent_id!r}",
                    f"configured tier {configured!r}",
                    f"runtime score {score} maps to tier {tier!r}",
                ),
            )

    def increase_score(self, agent_id: str, amount: int) -> None:
        """Increase ``agent_id`` score by ``amount``, clamped to ``[0, 100]``."""
        if amount < 0:
            raise ValueError("amount must be >= 0")
        with self._lock:
            current = self._require_score(agent_id)
            self._scores[agent_id] = min(100, current + amount)

    def decrease_score(self, agent_id: str, amount: int) -> None:
        """Decrease ``agent_id`` score by ``amount``, clamped to ``[0, 100]``."""
        if amount < 0:
            raise ValueError("amount must be >= 0")
        with self._lock:
            current = self._require_score(agent_id)
            self._scores[agent_id] = max(0, current - amount)

    def reset(self, agent_id: str) -> None:
        """Restore ``agent_id`` to its configured tier default score."""
        with self._lock:
            if agent_id not in self._scores:
                raise AgentNotRegistered(agent_id)
            self._scores[agent_id] = self._default_scores[agent_id]

    def snapshot(self) -> TrustSnapshot:
        """Return an immutable view of all registered agents' trust state."""
        with self._lock:
            entries = tuple(
                TrustSnapshotEntry(
                    agent_id=agent_id,
                    trust_score=score,
                    trust_tier=self._tier_for_score(score),
                    configured_tier=self._configured_tiers[agent_id],
                    default_score=self._default_scores[agent_id],
                )
                for agent_id, score in sorted(self._scores.items())
            )
            return TrustSnapshot(
                entries=entries,
                scores=MappingProxyType(dict(self._scores)),
            )

    def _initialize_from_config(self) -> None:
        agents = self._policy_loader.agents().agents
        tiers = self._policy_loader.trust_tiers().tiers

        scores: dict[str, int] = {}
        defaults: dict[str, int] = {}
        configured: dict[str, str] = {}

        for agent_id, agent in agents.items():
            tier_name = agent.tier
            if tier_name not in tiers:
                raise AgentNotRegistered(agent_id)
            tier_def = tiers[tier_name]
            default_score = tier_def.max_score
            scores[agent_id] = default_score
            defaults[agent_id] = default_score
            configured[agent_id] = tier_name

        self._scores = scores
        self._default_scores = defaults
        self._configured_tiers = configured

    def _require_score(self, agent_id: str) -> int:
        if agent_id not in self._scores:
            raise AgentNotRegistered(agent_id)
        return self._scores[agent_id]

    def _tier_for_score(self, score: int) -> str:
        tiers = self._policy_loader.trust_tiers().tiers
        clamped = max(0, min(100, score))
        for name, tier in sorted(
            tiers.items(),
            key=lambda item: item[1].min_score,
            reverse=True,
        ):
            if tier.min_score <= clamped <= tier.max_score:
                return name
        return _lowest_tier_name(tiers)


def _lowest_tier_name(tiers: Mapping[str, TrustTierDefinition]) -> str:
    return min(tiers.items(), key=lambda item: item[1].min_score)[0]
