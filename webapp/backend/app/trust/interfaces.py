"""Abstract interfaces for the Trust Engine subsystem.

Concrete implementation will live in acso/orchestration/trust_engine.py.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from app.models.trust import TrustMutationEvent, TrustScore, TrustTier


class TrustEngineInterface(ABC):
    """Interface for the trust computation engine."""

    @abstractmethod
    def tier_for(self, agent_id: str) -> TrustTier:
        """Return the current trust tier for an agent.

        Always returns PROVISIONAL for unknown agents — never VERIFIED.
        """

    @abstractmethod
    def score_for(self, agent_id: str) -> TrustScore:
        """Return the full trust score record for an agent."""

    @abstractmethod
    def mutate(
        self,
        agent_id: str,
        event: TrustMutationEvent,
        transaction_id: str | None = None,
    ) -> TrustScore:
        """Apply a trust mutation event and return updated score."""


class TrustEngineStub(TrustEngineInterface):
    """Stub — returns PROVISIONAL defaults until Phase 3 trust engine is implemented."""

    def tier_for(self, agent_id: str) -> TrustTier:
        return TrustTier.PROVISIONAL

    def score_for(self, agent_id: str) -> TrustScore:
        return TrustScore(agent_id=agent_id)

    def mutate(
        self,
        agent_id: str,
        event: TrustMutationEvent,
        transaction_id: str | None = None,
    ) -> TrustScore:
        from app.core.exceptions import NotImplementedYetError
        raise NotImplementedYetError("Trust score mutation")
