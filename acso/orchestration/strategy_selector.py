"""
ACSO v2 — Strategy Selector (Phase 3).

Autonomously maps risk and trust assessments plus domain policy to a
``SecurityMode``.  Agents cannot influence this decision.
"""

from __future__ import annotations

from dataclasses import dataclass

from acso.core.exceptions import ConfigurationError
from acso.message.format import SecurityMode
from acso.orchestration.policy_loader import PolicyLoader
from acso.orchestration.risk_analyzer import RiskAssessment, RiskLevel
from acso.orchestration.trust_engine import TrustAssessment


@dataclass(frozen=True)
class StrategyDecision:
    """
    Immutable security strategy outcome for one orchestration request.

    Attributes
    ----------
    security_mode : SecurityMode
        Selected strategy (or ``BLOCKED`` when policy ceiling is exceeded).
    reason : str
        Human-readable explanation of the decision path.
    policy_name : str
        Domain policy that governed the selection.
    risk_level : RiskLevel
        Risk band supplied to the matrix lookup.
    trust_tier : str
        Trust tier supplied to the matrix lookup.
    """

    security_mode: SecurityMode
    reason: str
    policy_name: str
    risk_level: RiskLevel
    trust_tier: str


class StrategySelector:
    """
    Configuration-driven security strategy selector.

    Parameters
    ----------
    policy_loader : PolicyLoader
        Source for ``strategy_matrix.yaml`` and ``security_policies.yaml``.
    """

    def __init__(self, policy_loader: PolicyLoader) -> None:
        self._policy_loader = policy_loader

    def select_strategy(
        self,
        risk: RiskAssessment,
        trust: TrustAssessment,
        policy_name: str,
    ) -> StrategyDecision:
        """
        Determine the security mode for a request.

        Parameters
        ----------
        risk : RiskAssessment
            Objective risk evaluation from ``RiskAnalyzer``.
        trust : TrustAssessment
            Trust evaluation from ``TrustEngine``.
        policy_name : str
            Named entry from ``security_policies.yaml``.

        Returns
        -------
        StrategyDecision
            Immutable strategy outcome with audit reason.

        Raises
        ------
        ConfigurationError
            If ``policy_name`` is unknown or the matrix lookup fails.
        """
        policies = self._policy_loader.security_policies().policies
        if policy_name not in policies:
            raise ConfigurationError(f"Unknown policy: {policy_name!r}")

        policy = policies[policy_name]
        trust_tier = trust.trust_tier
        risk_level = risk.risk_level

        if risk.risk_score > policy.max_risk:
            return StrategyDecision(
                security_mode=SecurityMode.BLOCKED,
                reason=(
                    f"risk score {risk.risk_score} exceeds policy "
                    f"{policy_name!r} max_risk {policy.max_risk}"
                ),
                policy_name=policy_name,
                risk_level=risk_level,
                trust_tier=trust_tier,
            )

        matrix_mode = self._matrix_lookup(trust_tier, risk_level)
        return StrategyDecision(
            security_mode=matrix_mode,
            reason=(
                f"matrix[{trust_tier!r}][{risk_level.value}] -> "
                f"{matrix_mode.value}"
            ),
            policy_name=policy_name,
            risk_level=risk_level,
            trust_tier=trust_tier,
        )

    def _matrix_lookup(
        self,
        trust_tier: str,
        risk_level: RiskLevel,
    ) -> SecurityMode:
        matrix = self._policy_loader.strategy_matrix().matrix
        row = matrix.get(trust_tier)
        if row is None:
            raise ConfigurationError(
                f"strategy matrix missing trust tier row: {trust_tier!r}"
            )
        mode_value = row.get(risk_level.value)
        if mode_value is None:
            raise ConfigurationError(
                f"strategy matrix missing entry for "
                f"{trust_tier!r}/{risk_level.value}"
            )
        return SecurityMode(mode_value)
