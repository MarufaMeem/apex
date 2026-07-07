"""
Unit tests for AuditEngine.
"""

import threading
from datetime import datetime, timezone

import pytest
from acso.audit.engine import AuditEngine
from acso.audit.types import AuditRecord


def test_u_aud_01_genesis_record() -> None:
    """U-AUD-01: Genesis record has previous_hash of 64 zeros."""
    engine = AuditEngine()
    record = engine.append(
        transaction_id="tx-1",
        timestamp="2026-07-01T12:00:00Z",
        stage="test",
        actor="agent-1",
        event_type="test-event",
        description="test",
        security_mode="PLAIN",
    )
    assert record.previous_hash == "0" * 64
    assert engine.count() == 1


def test_u_aud_02_multiple_appends() -> None:
    """U-AUD-02: Multiple appends."""
    engine = AuditEngine()
    for i in range(5):
        engine.append(
            transaction_id=f"tx-{i}",
            timestamp="2026-07-01T12:00:00Z",
            stage=f"stage-{i}",
            actor="agent-1",
            event_type="test-event",
            description="test",
            security_mode="PLAIN",
        )
    assert engine.count() == 5
    records = engine.records()
    assert len(records) == 5


def test_u_aud_03_hash_chaining() -> None:
    """U-AUD-03: Hash chaining."""
    engine = AuditEngine()
    r1 = engine.append(
        transaction_id="tx-1",
        timestamp="2026-07-01T12:00:00Z",
        stage="test",
        actor="agent-1",
        event_type="test-event",
        description="test",
        security_mode="PLAIN",
    )
    r2 = engine.append(
        transaction_id="tx-2",
        timestamp="2026-07-01T12:00:00Z",
        stage="test2",
        actor="agent-1",
        event_type="test-event",
        description="test",
        security_mode="PLAIN",
    )
    assert r2.previous_hash == r1.record_hash


def test_u_aud_10_thread_safe_concurrent_append() -> None:
    """U-AUD-10: Thread-safe concurrent append."""
    engine = AuditEngine()
    n_threads = 10
    appends_per_thread = 100

    def worker(agent_id: str) -> None:
        for i in range(appends_per_thread):
            engine.append(
                transaction_id=f"tx-{agent_id}-{i}",
                timestamp="2026-07-01T12:00:00Z",
                stage="concurrent",
                actor=agent_id,
                event_type="event",
                description="test",
                security_mode="PLAIN",
            )

    threads = [
        threading.Thread(target=worker, args=(f"agent-{i}",)) for i in range(n_threads)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert engine.count() == n_threads * appends_per_thread
    result = engine.verify()
    assert result.valid is True


def test_u_aud_11_records_immutable() -> None:
    """U-AUD-11: Records immutable."""
    engine = AuditEngine()
    record = engine.append(
        transaction_id="tx-1",
        timestamp="2026-07-01T12:00:00Z",
        stage="test",
        actor="agent-1",
        event_type="test",
        description="test",
        security_mode="PLAIN",
    )
    
    with pytest.raises(Exception):  # FrozenInstanceError
        record.description = "tampered"  # type: ignore[misc]
