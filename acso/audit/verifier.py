"""
ACSO v2 — Audit Verifier.
"""

from __future__ import annotations

import hashlib
from typing import Sequence

from acso.audit.types import AuditRecord, AuditVerificationResult


class AuditVerifier:
    """Verifies the integrity of an audit chain."""

    @staticmethod
    def verify(
        records: Sequence[AuditRecord], genesis_hash: str = "0" * 64
    ) -> AuditVerificationResult:
        """
        Verify the entire chain of audit records.
        Returns AuditVerificationResult; never raises on integrity failure.
        """
        expected_previous_hash = genesis_hash

        for i, record in enumerate(records):
            if record.previous_hash != expected_previous_hash:
                return AuditVerificationResult(
                    valid=False,
                    failed_index=i,
                    reason=f"Previous hash mismatch. Expected {expected_previous_hash}, got {record.previous_hash}",
                )

            h = hashlib.sha256()
            for field in [
                record.previous_hash,
                record.transaction_id,
                record.timestamp,
                record.stage,
                record.event_type,
                record.description,
                record.security_mode,
            ]:
                h.update(str(field).encode("utf-8"))
            
            expected_record_hash = h.hexdigest()

            if record.record_hash != expected_record_hash:
                return AuditVerificationResult(
                    valid=False,
                    failed_index=i,
                    reason=f"Record hash mismatch. Expected {expected_record_hash}, got {record.record_hash}",
                )

            expected_previous_hash = record.record_hash

        return AuditVerificationResult(
            valid=True,
            failed_index=None,
            reason=None,
        )
