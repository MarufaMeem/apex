"""
Unit tests for AuditVerifier.
"""

import dataclasses

from acso.audit.engine import AuditEngine
from acso.audit.types import AuditRecord
from acso.audit.verifier import AuditVerifier


def _create_chain(count: int = 3) -> list[AuditRecord]:
    engine = AuditEngine()
    for i in range(count):
        engine.append(
            transaction_id=f"tx-{i}",
            timestamp="2026-07-01T12:00:00Z",
            stage=f"stage-{i}",
            actor="agent-1",
            event_type="test-event",
            description=f"desc-{i}",
            security_mode="PLAIN",
        )
    return list(engine.records())


def test_u_aud_04_chain_verification() -> None:
    """U-AUD-04: Chain verification."""
    records = _create_chain(5)
    result = AuditVerifier.verify(records)
    assert result.valid is True
    assert result.failed_index is None


def test_u_aud_05_tampered_description_detected() -> None:
    """U-AUD-05: Tampered description detected."""
    records = _create_chain(3)
    # Tamper with the middle record's description
    tampered = dataclasses.replace(records[1], description="tampered")
    records[1] = tampered

    result = AuditVerifier.verify(records)
    assert result.valid is False
    assert result.failed_index == 1
    assert "Record hash mismatch" in str(result.reason)


def test_u_aud_06_tampered_security_mode_detected() -> None:
    """U-AUD-06: Tampered security mode detected."""
    records = _create_chain(3)
    tampered = dataclasses.replace(records[2], security_mode="SD")
    records[2] = tampered

    result = AuditVerifier.verify(records)
    assert result.valid is False
    assert result.failed_index == 2
    assert "Record hash mismatch" in str(result.reason)


def test_u_aud_07_tampered_previous_hash_detected() -> None:
    """U-AUD-07: Tampered previous hash detected."""
    records = _create_chain(3)
    # Modify the previous_hash field directly
    tampered = dataclasses.replace(records[1], previous_hash="bad_hash")
    records[1] = tampered

    result = AuditVerifier.verify(records)
    assert result.valid is False
    assert result.failed_index == 1
    assert "Previous hash mismatch" in str(result.reason)


def test_u_aud_08_deleted_record_detected() -> None:
    """U-AUD-08: Deleted record detected."""
    records = _create_chain(4)
    # Delete a middle record
    del records[1]

    result = AuditVerifier.verify(records)
    assert result.valid is False
    assert result.failed_index == 1
    assert "Previous hash mismatch" in str(result.reason)


def test_u_aud_09_inserted_record_detected() -> None:
    """U-AUD-09: Inserted record detected."""
    records = _create_chain(3)
    
    # Try to insert a duplicate of the first record
    records.insert(1, records[0])

    result = AuditVerifier.verify(records)
    assert result.valid is False
    assert result.failed_index == 1
    assert "Previous hash mismatch" in str(result.reason)
