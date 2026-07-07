"""Policy management service — wired to the production acso PolicyLoader and PolicyEngine."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from app.core.logging import get_logger
from app.models.policy import (
    DisclosurePolicy,
    PolicyCreate,
    PolicyDomain,
    PolicyEvaluationResult,
    PolicyRegulation,
    PolicyUpdate,
    StrategyOverride,
)
from app.storage.repository import get_repository

_log = get_logger("services.policy")

# Map policy names from YAML to app PolicyDomain enum.
_DOMAIN_MAP: dict[str, PolicyDomain] = {
    "medical": PolicyDomain.MEDICAL,
    "financial": PolicyDomain.FINANCIAL,
    "legal": PolicyDomain.LEGAL,
    "generic": PolicyDomain.GENERIC,
    "HIPAA-Basic": PolicyDomain.GENERIC,
}

# Deterministic UUID namespace for YAML-sourced policies so IDs are stable across restarts.
_POLICY_NS = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")  # uuid.NAMESPACE_URL

_OVERRIDE_MODE_MAP: dict[StrategyOverride, str] = {
    StrategyOverride.FORCE_ZKP: "ZKP",
    StrategyOverride.FORCE_SD: "SD",
    StrategyOverride.FORCE_DP: "DP",
    StrategyOverride.FORCE_PLAIN: "PLAIN",
}


def _policy_id_for(name: str) -> str:
    return str(uuid.uuid5(_POLICY_NS, f"acso:policy:{name}"))


def _get_loader():
    from app.services.verification_service import get_policy_loader
    return get_policy_loader()


_MIN_STRATEGY_TO_OVERRIDE: dict[str, StrategyOverride] = {
    "ZKP": StrategyOverride.FORCE_ZKP,
    "SD": StrategyOverride.FORCE_SD,
    "DP": StrategyOverride.FORCE_DP,
    "PLAIN": StrategyOverride.FORCE_PLAIN,
    "BLOCKED": StrategyOverride.BLOCK,
}


def _yaml_to_disclosure_policy(name: str, defn) -> DisclosurePolicy:
    domain = _DOMAIN_MAP.get(name, PolicyDomain.GENERIC)
    regulation = PolicyRegulation.HIPAA if name in ("HIPAA-Basic", "medical") else PolicyRegulation.NONE
    strategy_override = _MIN_STRATEGY_TO_OVERRIDE.get(
        getattr(defn, "min_strategy", None), StrategyOverride.NONE
    )
    return DisclosurePolicy(
        id=_policy_id_for(name),
        name=name,
        domain=domain,
        regulation=regulation,
        max_risk_allowed=getattr(defn, "max_risk", 85),
        forbidden_attributes=list(getattr(defn, "forbidden_attributes", [])),
        disclosure_schema=dict(getattr(defn, "disclosure_schema", {})),
        requires_consent=getattr(defn, "requires_consent", True),
        audit_required=getattr(defn, "audit_required", True),
        strategy_override=strategy_override,
        strategy_override_source="config" if strategy_override != StrategyOverride.NONE else None,
    )


class PolicyService:
    def create(self, payload: PolicyCreate) -> DisclosurePolicy:
        policy = DisclosurePolicy(
            **payload.model_dump(),
            strategy_override_source="admin" if payload.strategy_override != StrategyOverride.NONE else None,
        )
        get_repository().policies.save(policy)
        _log.info("Policy created: %s (%s)", policy.name, policy.domain.value)
        return policy

    def get(self, policy_id: str) -> DisclosurePolicy:
        from app.core.exceptions import NotFoundError

        # Check user-created policies first.
        try:
            return get_repository().policies.get_or_raise(policy_id, "Policy")
        except NotFoundError:
            pass
        # Fall back to YAML config policies.
        cfg = _get_loader().security_policies()
        for name, defn in cfg.policies.items():
            if _policy_id_for(name) == policy_id:
                return _yaml_to_disclosure_policy(name, defn)
        raise NotFoundError("Policy", policy_id)

    def list_all(self) -> list[DisclosurePolicy]:
        # YAML config policies first, then user-created.
        cfg = _get_loader().security_policies()
        yaml_policies = [
            _yaml_to_disclosure_policy(name, defn)
            for name, defn in cfg.policies.items()
        ]
        repo_policies = get_repository().policies.list_all()
        return yaml_policies + repo_policies

    def evaluate(
        self,
        policy_id: str,
        task: str,
        attributes: list[str],
        risk_score: int,
    ) -> PolicyEvaluationResult:
        """Evaluate a policy: check forbidden attributes and risk ceiling."""
        policy = self.get(policy_id)

        if policy.strategy_override == StrategyOverride.BLOCK:
            return PolicyEvaluationResult(
                policy_id=policy_id,
                policy_name=policy.name,
                allowed=False,
                recommended_mode="BLOCKED",
                blocked_reason="Policy strategy override: BLOCK",
                attribute_restrictions=[],
            )

        forbidden = set(policy.forbidden_attributes)
        blocked_attrs = [a for a in attributes if a in forbidden]
        if blocked_attrs:
            return PolicyEvaluationResult(
                policy_id=policy_id,
                policy_name=policy.name,
                allowed=False,
                recommended_mode="BLOCKED",
                blocked_reason=f"Forbidden attributes: {', '.join(blocked_attrs)}",
                attribute_restrictions=blocked_attrs,
            )

        if risk_score > policy.max_risk_allowed:
            return PolicyEvaluationResult(
                policy_id=policy_id,
                policy_name=policy.name,
                allowed=False,
                recommended_mode="BLOCKED",
                blocked_reason=f"Risk score {risk_score} exceeds policy ceiling {policy.max_risk_allowed}",
                attribute_restrictions=[],
            )

        mode = _OVERRIDE_MODE_MAP.get(policy.strategy_override, "SD")
        if policy.disclosure_schema:
            schema = policy.disclosure_schema.get(task, [])
            allowed_attrs = [a for a in attributes if a in schema]
        else:
            allowed_attrs = attributes

        return PolicyEvaluationResult(
            policy_id=policy_id,
            policy_name=policy.name,
            allowed=True,
            recommended_mode=mode,
            attribute_restrictions=[a for a in attributes if a not in allowed_attrs],
        )

    def update(self, policy_id: str, payload: PolicyUpdate) -> DisclosurePolicy:
        """Update a user-created policy. YAML-sourced policies cannot be updated."""
        existing = get_repository().policies.get_or_raise(policy_id, "Policy")
        updates = payload.model_dump(exclude_none=True)
        if "strategy_override" in updates:
            updates["strategy_override_source"] = (
                "admin" if updates["strategy_override"] != StrategyOverride.NONE else None
            )
        updates["updated_at"] = datetime.now(timezone.utc)
        updated = existing.model_copy(update=updates)
        get_repository().policies.save(updated)
        _log.info("Policy updated: %s", policy_id)
        return updated

    def delete(self, policy_id: str) -> bool:
        return get_repository().policies.delete(policy_id)
