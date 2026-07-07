"""ZKP service — wraps the production acso ZKPProtocol and ZKPVerifier."""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any

from app.core.logging import get_logger

_log = get_logger("services.zkp")

_MAX_RECENT = 50
_recent_proofs: list[dict[str, Any]] = []

# Module-level verifier singleton (lazy-init to avoid circular imports)
_verifier = None


def _get_protocol():
    from app.services.verification_service import get_orchestrator
    return get_orchestrator()._zkp_protocol


def _get_verifier():
    global _verifier
    if _verifier is None:
        from acso.crypto.zkp.verifier import ZKPVerifier
        _verifier = ZKPVerifier(_get_protocol().get_verification_key())
    return _verifier


def add_proof_record(record: dict[str, Any]) -> None:
    """Add a proof record from the pipeline. Called by verification_service."""
    global _recent_proofs
    _recent_proofs.append(record)
    if len(_recent_proofs) > _MAX_RECENT:
        _recent_proofs = _recent_proofs[-_MAX_RECENT:]


class ZKPService:
    def statements_for(self, task: str) -> list[str]:
        from acso.crypto.zkp.statement_map import ZKPTaskStatementMapper
        return ZKPTaskStatementMapper.statements_for(task)

    def prove(self, statement: str, working_data: dict[str, Any]) -> dict[str, Any]:
        """
        Generate a standalone ZKP proof (not part of the full pipeline).

        IU-09 scope note: this method deliberately does NOT record a
        disclosure fact in ``acso.privacy.exposure_state.
        ExposureLedgerManager``. Investigation confirmed a genuine
        blocker rather than an oversight:

        - ``ProveRequest`` (webapp/backend/app/api/routes/zkp.py) and
          this method's own signature carry no ACSO agent identity --
          only ``statement`` and ``working_data`` (arbitrary predicate-
          evaluation data with no guaranteed subject field; confirmed
          against the pipeline's own convention, where ``working_data``
          is ``dict(request.context)`` and subject identity is carried
          separately via ``AgentRequest.requester``, never as a
          ``working_data`` key).
        - The only identity available at the route layer is the
          authenticated webapp user (``require_auth`` /
          ``app.security.auth``, e.g. ``"usr-001"``) -- a different
          namespace entirely from the ACSO agent IDs
          (``configs/agents.yaml``, e.g. ``"hospital-agent-01"``) that
          ``ExposureLedgerManager`` and every other APEX subject_id
          usage assume. No mapping between the two namespaces exists
          anywhere in this codebase (checked ``app.models.user``,
          ``app.security.auth``, ``app.api.deps``).
        - Extending the public request schema to add an agent-identity
          field, or fabricating one from the wrong namespace, were both
          ruled out (see IU-09 delivery report).

        The full pipeline's ZKP path already has Exposure Ledger
        coverage via ``APEXController.decide()`` at pipeline Stage 5b
        (IU-06/IU-07), since ``AgentRequest.requester`` is available
        there. Only this standalone endpoint lacks coverage, and it
        remains an open item pending an authoritative decision on a
        user-to-agent identity mapping, not a defect in this method.
        """
        from acso.crypto.zkp.verifier import ZKPVerifier as _ZKPVerifier
        protocol = _get_protocol()
        nonce = secrets.token_hex(16)  # 32 hex chars — required by ZKPProof
        proof = protocol.prove(statement=statement, working_data=working_data, nonce=nonce)
        proof_dict = proof.to_dict()

        # Self-verify with a disposable verifier so the singleton's nonce set is unaffected.
        # This lets callers subsequently call /zkp/verify on the same proof once.
        try:
            temp_verifier = _ZKPVerifier(protocol.get_verification_key())
            result = temp_verifier.verify(proof)
            valid = result.valid
        except Exception as exc:
            _log.warning("Standalone ZKP self-verification failed: %s", exc)
            valid = False

        record: dict[str, Any] = {
            "statement": statement,
            "proof": proof_dict,
            "verified": valid,
            "source": "standalone",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        add_proof_record(record)
        _log.info("ZKP proof generated: statement=%r verified=%s", statement, valid)
        return {"proof": proof_dict, "verified": valid, "statement": statement}

    def verify(self, proof_dict: dict[str, Any]) -> dict[str, Any]:
        from acso.crypto.zkp.types import ZKPProof
        from acso.core.exceptions import ReplayDetected
        try:
            proof = ZKPProof.from_dict(proof_dict)
            result = _get_verifier().verify(proof)
            return {"valid": result.valid, "statement": result.statement, "reason": result.reason}
        except ReplayDetected as exc:
            return {"valid": False, "statement": proof_dict.get("statement", ""), "reason": f"Replay detected: {exc}"}
        except Exception as exc:
            return {"valid": False, "statement": proof_dict.get("statement", ""), "reason": str(exc)}

    def get_recent(self) -> list[dict[str, Any]]:
        return list(_recent_proofs)
