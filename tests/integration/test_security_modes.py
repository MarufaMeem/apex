"""
Security Modes Tests for ACSO v2.
"""

from acso.audit.engine import AuditEngine
from acso.message.format import AgentRequest, SecurityMode
from acso.orchestration.pipeline import SecurityOrchestrator
from acso.privacy.ledger import PrivacyBudgetLedger


def test_scenario_2_medical_record_sharing(
    orchestrator: SecurityOrchestrator, audit_engine: AuditEngine
) -> None:
    """Scenario 2: Medical record sharing evaluates to SD."""
    # Requester: hospital-agent-01 (ESTABLISHED -> -10)
    # Task: eligibility_check (base 40)
    # Context: age (5), insurance_active (10)
    # Total risk = 40 + 5 + 10 - 10 = 45 (MEDIUM -> SD)
    request = AgentRequest(
        requester="hospital-agent-01",
        target="insurance-agent-01",
        task="eligibility_check",
        domain="medical",
        context={"age": 45, "insurance_active": True},
    )
    msg = orchestrator.process(request)
    
    assert msg.security_mode == SecurityMode.SD
    assert msg.secured_payload is not None
    assert audit_engine.verify().valid is True


def test_scenario_3_population_statistics(
    orchestrator: SecurityOrchestrator, 
    audit_engine: AuditEngine, 
    privacy_ledger: PrivacyBudgetLedger
) -> None:
    """Scenario 3: Population statistics evaluates to DP."""
    # Requester: legal-agent-01 (RESTRICTED -> 15)
    # Task: generic_query (base 20)
    # Context: age (5)
    # Total risk = 20 + 5 + 15 = 40 (MEDIUM -> DP because legal-agent-01 is RESTRICTED)
    request = AgentRequest(
        requester="legal-agent-01",
        target="insurance-agent-01",
        task="generic_query",
        domain="legal",
        context={"age": 40},
    )
    
    msg = orchestrator.process(request)

    assert msg.security_mode == SecurityMode.DP
    assert msg.secured_payload is not None
    assert msg.secured_payload["age"] != 40
    assert audit_engine.verify().valid is True
    assert privacy_ledger.remaining_budget("legal-agent-01") < 10.0
