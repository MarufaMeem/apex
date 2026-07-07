"""
Replay and Integrity Tests for ACSO v2.
"""

import dataclasses

import pytest

from acso.audit.engine import AuditEngine
from acso.core.exceptions import PipelineAborted
from acso.message.format import ACSOMessage, AgentRequest, SecurityMode
from acso.orchestration.pipeline import SecurityOrchestrator
from acso.transport.integrity import MessageIntegrityLayer
from acso.transport.nonce import NonceManager


def test_scenario_6_replay_attack(
    orchestrator: SecurityOrchestrator, nonce_manager: NonceManager
) -> None:
    """Scenario 6: Nonce reuse is caught by nonce manager."""
    request = AgentRequest(
        requester="hospital-agent-01",
        target="insurance-agent-01",
        task="generic_query",
        domain="medical",
        context={},
    )
    msg = orchestrator.process(request)

    # Attempt to consume the same nonce again simulating replay.
    with pytest.raises(Exception): # Usually ValueError from NonceManager
        nonce_manager.consume(msg.nonce)


def test_scenario_7_integrity_attack(orchestrator: SecurityOrchestrator) -> None:
    """Scenario 7: Tampered message fails integrity verification."""
    request = AgentRequest(
        requester="hospital-agent-01",
        target="insurance-agent-01",
        task="generic_query",
        domain="medical",
        context={},
    )
    msg = orchestrator.process(request)

    # Simulate intercept and modify security mode
    tampered_msg = ACSOMessage(
        transaction_id=msg.transaction_id,
        nonce=msg.nonce,
        timestamp_iso=msg.timestamp_iso,
        protocol_version=msg.protocol_version,
        requester_id=msg.requester_id,
        target_id=msg.target_id,
        task=msg.task,
        domain=msg.domain,
        security_mode=SecurityMode.SD,  # Changed from PLAIN
        secured_payload=msg.secured_payload,
        proof=msg.proof,
        hmac_tag=msg.hmac_tag,
    )

    integrity = MessageIntegrityLayer()
    from acso.core.exceptions import IntegrityCheckFailed
    with pytest.raises(IntegrityCheckFailed):
        integrity.verify(tampered_msg, b"super-secret-integration-key-32b!")


def test_scenario_8_tampered_audit(
    orchestrator: SecurityOrchestrator, audit_engine: AuditEngine
) -> None:
    """Scenario 8: Audit tampering fails verification."""
    request = AgentRequest(
        requester="hospital-agent-01",
        target="insurance-agent-01",
        task="generic_query",
        domain="medical",
        context={},
    )
    orchestrator.process(request)

    # Tamper with the internal records
    records = audit_engine._records
    tampered = dataclasses.replace(records[1], description="tampered description")
    records[1] = tampered

    assert audit_engine.verify().valid is False
