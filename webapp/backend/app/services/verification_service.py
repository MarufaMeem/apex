"""Verification orchestration service.

This service coordinates the verification pipeline using the production SecurityOrchestrator.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from pathlib import Path

from app.audit.engine import get_audit_engine
from app.core.logging import get_logger
from app.models.audit import AuditEventType
from app.models.verification import (
    RiskLevel,
    VerificationMode,
    VerificationRequest,
    VerificationRequestCreate,
    VerificationStatus,
    VerificationProcessResult,
)
from app.storage.repository import get_repository

# ACSO Production imports
from acso.orchestration.policy_loader import PolicyLoader
from acso.orchestration.risk_analyzer import RiskAnalyzer
from acso.orchestration.trust_engine import TrustEngine
from acso.orchestration.strategy_selector import StrategySelector
from acso.orchestration.policy_engine import PolicyEngine
from acso.crypto.selective_disclosure.engine import SelectiveDisclosureEngine, SimpleDomainPolicy
from acso.crypto.zkp.protocol import ZKPProtocol
from acso.privacy.mechanisms import DifferentialPrivacyMechanism
from acso.privacy.ledger import PrivacyBudgetLedger
from acso.privacy.randomness import CryptographicRandomnessSource
from acso.transport.integrity import MessageIntegrityLayer
from acso.transport.nonce import NonceManager
from acso.audit.engine import AuditEngine as ProdAuditEngine
from acso.orchestration.pipeline import SecurityOrchestrator
from acso.message.format import AgentRequest as ProdAgentRequest
from acso.core.exceptions import PipelineAborted
from app.core.config import get_settings

_log = get_logger("services.verification")

# Resolve configuration directory relative to this file
_CONFIG_DIR = Path(__file__).resolve().parents[4] / "configs"
_SETTINGS = get_settings()

# Initialize production subsystems as long-lived module-level singletons
_policy_loader = PolicyLoader(_CONFIG_DIR)
_policy_loader.load_all()

_rng = CryptographicRandomnessSource()
_audit_engine = ProdAuditEngine()
_nonce_manager = NonceManager(max_clock_skew_seconds=300)
_privacy_ledger = PrivacyBudgetLedger(max_budget=10.0)

_orchestrator = SecurityOrchestrator(
    policy_loader=_policy_loader,
    risk_analyzer=RiskAnalyzer(_policy_loader),
    trust_engine=TrustEngine(_policy_loader),
    strategy_selector=StrategySelector(_policy_loader),
    policy_engine=PolicyEngine(_policy_loader),
    sd_engine=SelectiveDisclosureEngine(SimpleDomainPolicy()),
    zkp_protocol=ZKPProtocol(session_id="acso-platform-session", randomness=_rng),
    dp_mechanism=DifferentialPrivacyMechanism(randomness=_rng),
    dp_budget_ledger=_privacy_ledger,
    integrity_layer=MessageIntegrityLayer(),
    nonce_manager=_nonce_manager,
    audit_engine=_audit_engine,
    shared_secret=_SETTINGS.secret_key.encode(),
)


def get_orchestrator() -> SecurityOrchestrator:
    """Expose the production orchestrator to other services."""
    return _orchestrator


def get_privacy_ledger() -> PrivacyBudgetLedger:
    """Expose the privacy budget ledger to other services."""
    return _privacy_ledger


def get_policy_loader() -> PolicyLoader:
    """Expose the policy loader (YAML config) to other services."""
    return _policy_loader


class VerificationService:
    def create_request(self, payload: VerificationRequestCreate) -> VerificationRequest:
        repo = get_repository()
        transaction_id = f"tx-{secrets.token_hex(8)}"
        request = VerificationRequest(
            **payload.model_dump(),
            transaction_id=transaction_id,
            status=VerificationStatus.PENDING,
        )
        repo.verification_requests.save(request)
        get_audit_engine().record(
            AuditEventType.VERIFICATION_REQUESTED,
            transaction_id=transaction_id,
            actor_id=payload.requester_id,
            subject_id=payload.target_id,
            task=payload.task,
            domain=payload.domain,
        )
        _log.info("Verification request created: %s", request.id)
        return request

    def get_request(self, request_id: str) -> VerificationRequest:
        return get_repository().verification_requests.get_or_raise(
            request_id, "VerificationRequest"
        )

    def list_requests(self) -> list[VerificationRequest]:
        return get_repository().verification_requests.list_all()

    def process(self, request_id: str) -> VerificationProcessResult:
        """Execute the verification pipeline for a request using the production orchestrator."""
        request = self.get_request(request_id)
        
        prod_request = ProdAgentRequest(
            requester=request.requester_id,
            target=request.target_id,
            task=request.task,
            domain=request.domain,
            context=request.context,
        )

        try:
            # Execute 12-stage production orchestrator
            message = _orchestrator.process(prod_request)

            # Verify integrity & validate audit chain
            _orchestrator._integrity_layer.verify(message, _SETTINGS.secret_key.encode())
            integrity_verified = True

            audit_chain_valid = _audit_engine.verify().valid
            proof_present = bool(message.proof)

            # Auto-mutate trust: small increase for successful verification
            try:
                _orchestrator._trust_engine.increase_score(request.requester_id, 2)
            except Exception:
                pass

            # Record ZKP proofs from the pipeline for the /zkp/recent endpoint
            if message.security_mode.value == "ZKP" and message.proof:
                from app.services.zkp_service import add_proof_record
                for pf in message.proof.get("proofs", []):
                    add_proof_record({
                        "statement": pf.get("statement", ""),
                        "proof": pf,
                        "verified": True,
                        "source": "pipeline",
                        "transaction_id": message.transaction_id,
                        "timestamp": message.timestamp_iso,
                    })

            # Record SD presentations from the pipeline for the /sd/recent endpoint
            if message.security_mode.value == "SD" and message.secured_payload:
                from app.services.sd_service import add_disclosure_record
                payload = message.secured_payload
                add_disclosure_record({
                    "requester_id": request.requester_id,
                    "target_id": request.target_id,
                    "task": request.task,
                    "domain": request.domain,
                    "disclosed_count": len(payload.get("disclosed_attributes", {})),
                    "redacted_count": len(payload.get("redacted_keys", [])),
                    "presentation": payload,
                    "source": "pipeline",
                    "transaction_id": message.transaction_id,
                    "timestamp": message.timestamp_iso,
                })

            # Update request in storage
            updated_req = request.model_copy(update={
                "status": VerificationStatus.COMPLETED,
                "mode": VerificationMode(message.security_mode.value),
                "risk_level": RiskLevel(message.audit_metadata.get("risk_level", "LOW")),
                "transaction_id": message.transaction_id,
            })
            get_repository().verification_requests.save(updated_req)

            # Return serialized result values
            return VerificationProcessResult(
                transaction_id=message.transaction_id,
                security_mode=message.security_mode.value,
                risk_level=message.audit_metadata.get("risk_level", "UNKNOWN"),
                risk_score=message.audit_metadata.get("risk_score", 0),
                trust_tier=message.audit_metadata.get("trust_tier", "UNKNOWN"),
                allowed=True,
                timestamp=message.timestamp_iso,
                nonce=message.nonce,
                integrity_verified=integrity_verified,
                audit_chain_valid=audit_chain_valid,
                proof_present=proof_present,
            )

        except PipelineAborted as exc:
            try:
                _orchestrator._trust_engine.decrease_score(request.requester_id, 3)
            except Exception:
                pass
            updated_req = request.model_copy(update={
                "status": VerificationStatus.BLOCKED,
                "mode": VerificationMode.BLOCKED,
                "transaction_id": exc.transaction_id,
            })
            get_repository().verification_requests.save(updated_req)
            raise

        except Exception:
            updated_req = request.model_copy(update={
                "status": VerificationStatus.FAILED,
            })
            get_repository().verification_requests.save(updated_req)
            raise

    def get_system_stats(self) -> dict[str, int]:
        repo = get_repository()
        requests = repo.verification_requests.list_all()
        return {
            "total": len(requests),
            "pending": sum(1 for r in requests if r.status == VerificationStatus.PENDING),
            "completed": sum(1 for r in requests if r.status == VerificationStatus.COMPLETED),
            "failed": sum(1 for r in requests if r.status == VerificationStatus.FAILED),
            "blocked": sum(1 for r in requests if r.status == VerificationStatus.BLOCKED),
        }

