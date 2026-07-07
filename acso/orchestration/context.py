"""
ACSO v2 — Orchestrator pipeline context (Phase 3).

``OrchestratorContext`` is the single mutable state object passed through
all twelve SecurityOrchestrator stages.  It accumulates assessments,
decisions, cryptographic outputs, and audit events until the final
``ACSOMessage`` is produced.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from acso.core.exceptions import PipelineAborted
from acso.message.format import ACSOMessage, AgentRequest, SecurityMode
from acso.orchestration.policy_engine import PolicyDecision
from acso.orchestration.risk_analyzer import RiskAssessment
from acso.orchestration.strategy_selector import StrategyDecision
from acso.orchestration.trust_engine import TrustAssessment


@dataclass(slots=True)
class OrchestratorContext:
    """
    Mutable accumulator for one orchestrator pipeline run.

    This is the only intentionally mutable orchestration type in ``acso/``.
    """

    request: AgentRequest
    policy_name: str
    risk_assessment: RiskAssessment | None = None
    trust_assessment: TrustAssessment | None = None
    strategy_decision: StrategyDecision | None = None
    policy_decision: PolicyDecision | None = None
    security_mode: SecurityMode | None = None
    protected_payload: dict[str, Any] | None = None
    proof: object | None = None
    privacy_cost: float | None = None
    message: ACSOMessage | None = None
    started_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    completed_at: datetime | None = None

    def set_risk(
        self,
        assessment: RiskAssessment,
        *,
        overwrite: bool = False,
    ) -> OrchestratorContext:
        """Record the risk analysis result."""
        if not isinstance(assessment, RiskAssessment):
            raise TypeError("assessment must be a RiskAssessment")
        _guard_overwrite("risk_assessment", self.risk_assessment, overwrite, self)
        self.risk_assessment = assessment
        return self

    def set_trust(
        self,
        assessment: TrustAssessment,
        *,
        overwrite: bool = False,
    ) -> OrchestratorContext:
        """Record the trust evaluation result."""
        if not isinstance(assessment, TrustAssessment):
            raise TypeError("assessment must be a TrustAssessment")
        _guard_overwrite("trust_assessment", self.trust_assessment, overwrite, self)
        self.trust_assessment = assessment
        return self

    def set_strategy(
        self,
        decision: StrategyDecision,
        *,
        overwrite: bool = False,
    ) -> OrchestratorContext:
        """Record the strategy selection outcome."""
        if not isinstance(decision, StrategyDecision):
            raise TypeError("decision must be a StrategyDecision")
        _guard_overwrite("strategy_decision", self.strategy_decision, overwrite, self)
        self.strategy_decision = decision
        return self

    def set_policy(
        self,
        decision: PolicyDecision,
        *,
        overwrite: bool = False,
    ) -> OrchestratorContext:
        """Record the policy enforcement outcome."""
        if not isinstance(decision, PolicyDecision):
            raise TypeError("decision must be a PolicyDecision")
        _guard_overwrite("policy_decision", self.policy_decision, overwrite, self)
        self.policy_decision = decision
        return self

    def set_security_result(
        self,
        *,
        security_mode: SecurityMode,
        protected_payload: dict[str, Any] | None = None,
        proof: object | None = None,
        privacy_cost: float | None = None,
    ) -> OrchestratorContext:
        """Record cryptographic processing outputs for the selected mode."""
        if not isinstance(security_mode, SecurityMode):
            raise TypeError("security_mode must be a SecurityMode")
        if protected_payload is not None and not isinstance(protected_payload, dict):
            raise TypeError("protected_payload must be a dict or None")
        if privacy_cost is not None and not isinstance(privacy_cost, (int, float)):
            raise TypeError("privacy_cost must be a number or None")

        self.security_mode = security_mode
        self.protected_payload = protected_payload
        self.proof = proof
        self.privacy_cost = float(privacy_cost) if privacy_cost is not None else None
        return self

    def set_message(
        self,
        message: ACSOMessage,
        *,
        overwrite: bool = False,
    ) -> OrchestratorContext:
        """Record the final secured wire message."""
        if not isinstance(message, ACSOMessage):
            raise TypeError("message must be an ACSOMessage")
        _guard_overwrite("message", self.message, overwrite, self)
        self.message = message
        return self

    def complete(self) -> OrchestratorContext:
        """Mark the pipeline run as completed."""
        self.completed_at = datetime.now(timezone.utc)
        return self

    def duration_ms(self) -> float:
        """
        Return elapsed milliseconds from ``started_at`` to ``completed_at``.

        If the run is not yet completed, elapsed time is measured against
        the current UTC time.
        """
        end = self.completed_at or datetime.now(timezone.utc)
        return (end - self.started_at).total_seconds() * 1000.0


def _pipeline_id(request: AgentRequest) -> str:
    return f"{request.requester}->{request.target}:{request.task}"


def _guard_overwrite(
    field_name: str,
    current: object | None,
    overwrite: bool,
    context: OrchestratorContext,
) -> None:
    if current is not None and not overwrite:
        raise PipelineAborted(
            f"{field_name} already set",
            _pipeline_id(context.request),
        )
