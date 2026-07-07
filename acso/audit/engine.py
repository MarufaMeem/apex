"""
ACSO v2 — Audit Engine.
"""

from __future__ import annotations

import hashlib
import threading
import uuid
from typing import Sequence

from acso.audit.types import AuditRecord, AuditVerificationResult
from acso.audit.verifier import AuditVerifier


class AuditEngine:
    """
    Append-only, thread-safe, tamper-evident audit engine.
    """

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []
        self._lock = threading.Lock()
        self._genesis_hash = "0" * 64

    def append(
        self,
        *,
        transaction_id: str,
        timestamp: str,
        stage: str,
        actor: str,
        event_type: str,
        description: str,
        security_mode: str,
        risk_score: int | None = None,
        trust_tier: str = "UNKNOWN",
        policy_name: str = "UNKNOWN",
    ) -> AuditRecord:
        """Append a new record to the audit chain in a thread-safe manner."""
        with self._lock:
            previous_hash = (
                self._records[-1].record_hash if self._records else self._genesis_hash
            )

            # Strict hash formula as per specification:
            # SHA256(previous_hash, transaction_id, timestamp, stage, event_type, description, security_mode)
            h = hashlib.sha256()
            for field in [
                previous_hash,
                transaction_id,
                timestamp,
                stage,
                event_type,
                description,
                security_mode,
            ]:
                h.update(str(field).encode("utf-8"))
            
            record_hash = h.hexdigest()

            record = AuditRecord(
                record_id=str(uuid.uuid4()),
                transaction_id=transaction_id,
                timestamp=timestamp,
                stage=stage,
                actor=actor,
                event_type=event_type,
                description=description,
                security_mode=security_mode,
                risk_score=risk_score,
                trust_tier=trust_tier,
                policy_name=policy_name,
                previous_hash=previous_hash,
                record_hash=record_hash,
            )
            self._records.append(record)
            return record

    def verify(self) -> AuditVerificationResult:
        """Verify the integrity of the audit chain."""
        with self._lock:
            return AuditVerifier.verify(self._records, self._genesis_hash)

    def records(self) -> Sequence[AuditRecord]:
        """Return a copy of the current audit records."""
        with self._lock:
            return list(self._records)

    def latest(self) -> AuditRecord | None:
        """Return the most recent audit record."""
        with self._lock:
            return self._records[-1] if self._records else None

    def clear(self) -> None:
        """Clear the audit chain (for testing/reset)."""
        with self._lock:
            self._records.clear()

    def count(self) -> int:
        """Return the number of records in the chain."""
        with self._lock:
            return len(self._records)
