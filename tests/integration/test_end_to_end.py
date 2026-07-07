"""
End-to-End Integration Tests for ACSO v2.
"""

import threading

import pytest

from acso.audit.engine import AuditEngine
from acso.core.exceptions import AgentNotRegistered
from acso.message.format import AgentRequest, SecurityMode
from acso.orchestration.pipeline import SecurityOrchestrator


def test_scenario_1_insurance_eligibility(
    orchestrator: SecurityOrchestrator, audit_engine: AuditEngine
) -> None:
    """Scenario 1: ZKP mode for insurance eligibility."""
    # Requester: hospital-agent-01 (ESTABLISHED -> -10)
    # Task: claim_verification (base 55)
    # Context: insurance_active (10), age (5)
    # Total risk = 55 + 10 + 5 + 5 (domain) - 10 = 65 (HIGH -> ZKP)
    request = AgentRequest(
        requester="hospital-agent-01",
        target="insurance-agent-01",
        task="claim_verification",
        domain="medical",
        context={"insurance_active": True, "age": 45},
    )
    msg = orchestrator.process(request)

    assert msg.security_mode == SecurityMode.ZKP
    assert msg.proof is not None

    # Audit valid
    assert audit_engine.verify().valid is True
    records = audit_engine.records()
    stages = [r.stage for r in records]
    assert "stage-1-validation" in stages
    assert "stage-11-audit" in stages


def test_scenario_4_low_risk_public_request(
    orchestrator: SecurityOrchestrator, audit_engine: AuditEngine
) -> None:
    """Scenario 4: PLAIN mode for low-risk public request."""
    # Requester: hospital-agent-01 (ESTABLISHED -> -10)
    # Task: generic_query (base 20)
    # Total risk = 20 - 10 = 10 (LOW -> PLAIN)
    request = AgentRequest(
        requester="hospital-agent-01",
        target="insurance-agent-01",
        task="generic_query",
        domain="medical",
        context={},
    )
    msg = orchestrator.process(request)

    assert msg.security_mode == SecurityMode.PLAIN
    assert msg.secured_payload == {}
    assert audit_engine.verify().valid is True


def test_scenario_10_unknown_agent(orchestrator: SecurityOrchestrator) -> None:
    """Scenario 10: Unknown agent raises exception."""
    request = AgentRequest(
        requester="unknown-agent",
        target="insurance-agent-01",
        task="generic_query",
        domain="medical",
        context={},
    )
    with pytest.raises(AgentNotRegistered):
        orchestrator.process(request)


def test_concurrency_many_orchestrators(
    policy_loader, privacy_ledger, nonce_manager
) -> None:
    """Concurrency: Run many orchestrators simultaneously."""

    def worker(i: int) -> None:
        audit = AuditEngine()
        from acso.crypto.selective_disclosure.engine import SelectiveDisclosureEngine, SimpleDomainPolicy
        from acso.crypto.zkp.protocol import ZKPProtocol
        from acso.orchestration.policy_engine import PolicyEngine
        from acso.orchestration.risk_analyzer import RiskAnalyzer
        from acso.orchestration.strategy_selector import StrategySelector
        from acso.orchestration.trust_engine import TrustEngine
        from acso.privacy.mechanisms import DifferentialPrivacyMechanism
        from acso.privacy.randomness import SeededRandomnessSource
        from acso.transport.integrity import MessageIntegrityLayer

        orch = SecurityOrchestrator(
            policy_loader=policy_loader,
            risk_analyzer=RiskAnalyzer(policy_loader),
            trust_engine=TrustEngine(policy_loader),
            strategy_selector=StrategySelector(policy_loader),
            policy_engine=PolicyEngine(policy_loader),
            sd_engine=SelectiveDisclosureEngine(SimpleDomainPolicy()),
            zkp_protocol=ZKPProtocol(session_id=f"session-{i}", randomness=SeededRandomnessSource(i, _research_mode_override=True)),
            dp_mechanism=DifferentialPrivacyMechanism(randomness=SeededRandomnessSource(i, _research_mode_override=True)),
            dp_budget_ledger=privacy_ledger,
            integrity_layer=MessageIntegrityLayer(),
            nonce_manager=nonce_manager,
            audit_engine=audit,
            shared_secret=b"super-secret-integration-key-32b!",
        )

        request = AgentRequest(
            requester="hospital-agent-01",
            target=f"target-{i}",
            task="generic_query",
            domain="medical",
            context={},
        )
        msg = orch.process(request)
        assert msg.security_mode == SecurityMode.PLAIN
        assert audit.verify().valid is True

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
