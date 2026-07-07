"""Trust management service — wired to the production acso TrustEngine."""

from __future__ import annotations

from app.core.logging import get_logger
from app.models.trust import TrustMutation, TrustMutationEvent, TrustScore, TrustTier

_log = get_logger("services.trust")

# POSITIVE events → increase score; everything else → decrease.
_INCREASE_EVENTS = {TrustMutationEvent.PROOF_VERIFIED}


def _acso_trust_engine():
    from app.services.verification_service import get_orchestrator
    return get_orchestrator()._trust_engine


def _assessment_to_score(assessment) -> TrustScore:
    score = TrustScore(
        agent_id=assessment.agent_id,
        numeric_score=assessment.trust_score / 100.0,
        tier=TrustTier(assessment.trust_tier),
    )
    # TrustScore.model_post_init recomputes tier from numeric_score using its own
    # thresholds, which silently discards the authoritative tier from the acso
    # TrustEngine (derived from configs/trust_tiers.yaml). Restore it here.
    score.tier = TrustTier(assessment.trust_tier)
    return score


def _entry_to_score(entry) -> TrustScore:
    score = TrustScore(
        agent_id=entry.agent_id,
        numeric_score=entry.trust_score / 100.0,
        tier=TrustTier(entry.trust_tier),
    )
    score.tier = TrustTier(entry.trust_tier)
    return score


class TrustService:
    def get_score(self, agent_id: str) -> TrustScore:
        from acso.core.exceptions import AgentNotRegistered
        try:
            return _assessment_to_score(_acso_trust_engine().evaluate(agent_id))
        except AgentNotRegistered:
            return TrustScore(agent_id=agent_id)

    def get_tier(self, agent_id: str) -> TrustTier:
        return self.get_score(agent_id).tier

    def list_all_scores(self) -> list[TrustScore]:
        snap = _acso_trust_engine().snapshot()
        return [_entry_to_score(e) for e in snap.entries]

    def mutate(self, mutation: TrustMutation) -> TrustScore:
        from acso.core.exceptions import AgentNotRegistered
        engine = _acso_trust_engine()

        if mutation.event == TrustMutationEvent.MANUAL_ADJUSTMENT and mutation.delta == 0:
            # A zero-delta manual adjustment is an explicit no-op, not a decrease.
            _log.info(
                "Trust mutation: %s agent=%s delta=%+.2f (no-op)",
                mutation.event.value, mutation.agent_id, mutation.delta,
            )
            return self.get_score(mutation.agent_id)

        amount = max(1, round(abs(mutation.delta) * 100))
        is_increase = (
            mutation.event in _INCREASE_EVENTS
            or (mutation.event == TrustMutationEvent.MANUAL_ADJUSTMENT and mutation.delta > 0)
        )
        try:
            if is_increase:
                engine.increase_score(mutation.agent_id, amount)
            else:
                engine.decrease_score(mutation.agent_id, amount)
        except AgentNotRegistered:
            _log.warning("Trust mutation for unknown agent: %s", mutation.agent_id)
            return TrustScore(agent_id=mutation.agent_id)
        _log.info(
            "Trust mutation: %s agent=%s delta=%+.2f",
            mutation.event.value, mutation.agent_id, mutation.delta,
        )
        return self.get_score(mutation.agent_id)

    def get_system_summary(self) -> dict[str, int]:
        snap = _acso_trust_engine().snapshot()
        counts: dict[str, int] = {tier.value: 0 for tier in TrustTier}
        for entry in snap.entries:
            tier_val = entry.trust_tier
            if tier_val in counts:
                counts[tier_val] += 1
        return counts
