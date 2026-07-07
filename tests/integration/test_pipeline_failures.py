"""
Pipeline Failures Tests for ACSO v2.
"""

import pytest

from acso.audit.engine import AuditEngine
from acso.core.exceptions import PipelineAborted
from acso.message.format import AgentRequest
from acso.orchestration.pipeline import SecurityOrchestrator
from acso.privacy.ledger import PrivacyBudgetLedger


def test_scenario_5_policy_violation(
    orchestrator: SecurityOrchestrator, audit_engine: AuditEngine
) -> None:
    """Scenario 5: Policy violation triggers PipelineAborted."""
    request = AgentRequest(
        requester="hospital-agent-01",
        target="insurance-agent-01",
        task="generic_query",
        domain="medical",
        context={"disease": "cancer"},
    )
    
    with pytest.raises(PipelineAborted):
        orchestrator.process(request)

    assert audit_engine.verify().valid is True
    # Audit should record failure
    records = audit_engine.records()
    assert any("allowed=False" in r.description for r in records)


def test_scenario_9_budget_exhaustion(
    orchestrator: SecurityOrchestrator, privacy_ledger: PrivacyBudgetLedger
) -> None:
    """
    Scenario 9: DP budget exhaustion stops pipeline.

    APEX's adaptive allocator (Stage 5b) proactively allocates epsilon
    within whatever budget remains, rather than always requesting a
    fixed amount, so a *near*-exhausted budget no longer raises
    BudgetExhausted (Theorem 1's intended effect). A *fully* exhausted
    budget still halts the pipeline, now via PipelineAborted from
    APEX's Conflict Resolution ('budget_infeasible'), since the
    allocator returns None before the ledger's own consume() is ever
    reached.
    """
    # Fully exhaust the budget.
    privacy_ledger.consume("legal-agent-01", 10.0)

    # This request evaluates to DP mode
    request = AgentRequest(
        requester="legal-agent-01",
        target="insurance-agent-01",
        task="generic_query",
        domain="legal",
        context={"age": 40},
    )
    with pytest.raises(PipelineAborted) as exc:
        orchestrator.process(request)
    assert exc.value.reason == "budget_infeasible"
