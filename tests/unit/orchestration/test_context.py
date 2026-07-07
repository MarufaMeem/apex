"""
Unit tests for acso.orchestration.context.OrchestratorContext.

Test IDs
--------
U-CTX-01  Initial state
U-CTX-02  Risk assignment
U-CTX-03  Trust assignment
U-CTX-04  Strategy assignment
U-CTX-05  Policy assignment
U-CTX-06  Overwrite rejected
U-CTX-07  Overwrite allowed
U-CTX-08  Audit event ordering
U-CTX-09  Completion timestamp
U-CTX-10  Duration calculation
U-CTX-11  Message assignment
U-CTX-12  Type validation
"""

from __future__ import annotations

import dataclasses
from datetime import datetime, timedelta, timezone

import pytest

from acso.core.exceptions import PipelineAborted
from acso.message.format import ACSOMessage, AgentRequest, SecurityMode
from acso.orchestration.context import OrchestratorContext
from acso.orchestration.policy_engine import PolicyDecision
from acso.orchestration.risk_analyzer import RiskAssessment, RiskLevel
from acso.orchestration.strategy_selector import StrategyDecision
from acso.orchestration.trust_engine import TrustAssessment


def _request() -> AgentRequest:
    return AgentRequest(
        requester="hospital-agent-01",
        target="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
    )


def _context() -> OrchestratorContext:
    return OrchestratorContext(request=_request(), policy_name="medical")


def _risk() -> RiskAssessment:
    return RiskAssessment(
        risk_score=35,
        risk_level=RiskLevel.MEDIUM,
        matched_attributes=frozenset(),
        reasons=("task base",),
    )


def _trust() -> TrustAssessment:
    return TrustAssessment(
        agent_id="hospital-agent-01",
        trust_score=79,
        trust_tier="ESTABLISHED",
        reasons=("registered agent",),
    )


def _strategy() -> StrategyDecision:
    return StrategyDecision(
        security_mode=SecurityMode.SD,
        reason="matrix selected SD",
        policy_name="medical",
        risk_level=RiskLevel.MEDIUM,
        trust_tier="ESTABLISHED",
    )


def _policy() -> PolicyDecision:
    return PolicyDecision(
        allowed=True,
        security_mode=SecurityMode.SD,
        policy_name="medical",
        reason="policy satisfied",
        forbidden_attributes=frozenset(),
        required_disclosure=frozenset({"age"}),
    )


def _message() -> ACSOMessage:
    return ACSOMessage(
        transaction_id="txn-001",
        nonce="a" * 64,
        timestamp_iso="2026-07-01T12:00:00+00:00",
        protocol_version="acso-v2",
        requester_id="hospital-agent-01",
        target_id="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        security_mode=SecurityMode.SD,
    )


def test_u_ctx_01_initial_state() -> None:
    """U-CTX-01: Initial state."""
    ctx = _context()
    assert ctx.risk_assessment is None
    assert ctx.trust_assessment is None
    assert ctx.strategy_decision is None
    assert ctx.policy_decision is None
    assert ctx.message is None
    assert ctx.completed_at is None


def test_u_ctx_02_risk_assignment() -> None:
    """U-CTX-02: Risk assignment."""
    ctx = _context().set_risk(_risk())
    assert ctx.risk_assessment is not None
    assert ctx.risk_assessment.risk_score == 35


def test_u_ctx_03_trust_assignment() -> None:
    """U-CTX-03: Trust assignment."""
    ctx = _context().set_trust(_trust())
    assert ctx.trust_assessment is not None
    assert ctx.trust_assessment.trust_tier == "ESTABLISHED"


def test_u_ctx_04_strategy_assignment() -> None:
    """U-CTX-04: Strategy assignment."""
    ctx = _context().set_strategy(_strategy())
    assert ctx.strategy_decision is not None
    assert ctx.strategy_decision.security_mode == SecurityMode.SD


def test_u_ctx_05_policy_assignment() -> None:
    """U-CTX-05: Policy assignment."""
    ctx = _context().set_policy(_policy())
    assert ctx.policy_decision is not None
    assert ctx.policy_decision.allowed is True


def test_u_ctx_06_overwrite_rejected() -> None:
    """U-CTX-06: Overwrite rejected."""
    with pytest.raises(PipelineAborted):
        _context().set_risk(_risk()).set_risk(_risk())

    with pytest.raises(PipelineAborted):
        _context().set_trust(_trust()).set_trust(_trust())

    with pytest.raises(PipelineAborted):
        _context().set_strategy(_strategy()).set_strategy(_strategy())

    with pytest.raises(PipelineAborted):
        _context().set_policy(_policy()).set_policy(_policy())

    with pytest.raises(PipelineAborted):
        _context().set_message(_message()).set_message(_message())


def test_u_ctx_07_overwrite_allowed() -> None:
    """U-CTX-07: Overwrite allowed."""
    replacement = RiskAssessment(
        risk_score=80,
        risk_level=RiskLevel.CRITICAL,
        matched_attributes=frozenset({"disease"}),
        reasons=("updated",),
    )
    ctx = _context().set_risk(_risk()).set_risk(replacement, overwrite=True)
    assert ctx.risk_assessment == replacement


def test_u_ctx_09_completion_timestamp() -> None:
    """U-CTX-09: Completion timestamp."""
    ctx = _context().complete()
    assert ctx.completed_at is not None
    assert ctx.completed_at.tzinfo is not None


def test_u_ctx_10_duration_calculation() -> None:
    """U-CTX-10: Duration calculation."""
    started = datetime(2026, 7, 1, 12, 0, 0, tzinfo=timezone.utc)
    completed = started + timedelta(milliseconds=250)
    ctx = OrchestratorContext(
        request=_request(),
        policy_name="medical",
        started_at=started,
        completed_at=completed,
    )
    assert ctx.duration_ms() == pytest.approx(250.0)


def test_u_ctx_11_message_assignment() -> None:
    """U-CTX-11: Message assignment."""
    ctx = _context().set_message(_message())
    assert ctx.message is not None
    assert ctx.message.transaction_id == "txn-001"


def test_u_ctx_12_type_validation() -> None:
    """U-CTX-12: Type validation."""
    ctx = _context()

    with pytest.raises(TypeError):
        ctx.set_risk("not-a-risk")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        ctx.set_trust("not-a-trust")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        ctx.set_strategy("not-a-strategy")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        ctx.set_policy("not-a-policy")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        ctx.set_message("not-a-message")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        ctx.set_security_result(security_mode="PLAIN")  # type: ignore[arg-type]


    ctx.set_risk(_risk())
    assert dataclasses.is_dataclass(ctx.risk_assessment)
    assert ctx.risk_assessment.__dataclass_params__.frozen is True
