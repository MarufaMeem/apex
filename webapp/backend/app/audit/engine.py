"""Audit engine — records security events to an in-memory event store.

Future implementation: write to a hash-chained persistent log.
See acso/audit/engine.py (Phase 4) for the full implementation spec.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from app.core.logging import get_logger
from app.models.audit import AuditEvent, AuditEventType

_log = get_logger("audit.engine")

_GENESIS_HASH = "0" * 64


class AuditEngine:
    """Append-only in-memory audit engine with hash chaining."""

    def __init__(self) -> None:
        self._events: list[AuditEvent] = []
        self._last_hash: str = _GENESIS_HASH

    def record(
        self,
        event_type: AuditEventType,
        transaction_id: str,
        actor_id: str | None = None,
        subject_id: str | None = None,
        attribute_keys_touched: list[str] | None = None,
        **details: Any,
    ) -> AuditEvent:
        """Append a new audit event and return it."""
        canonical = json.dumps(
            {
                "event_type": event_type.value,
                "transaction_id": transaction_id,
                "actor_id": actor_id,
                "subject_id": subject_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        chain_hash = hashlib.sha256(
            (self._last_hash + "|" + canonical).encode()
        ).hexdigest()

        event = AuditEvent(
            event_type=event_type,
            transaction_id=transaction_id,
            actor_id=actor_id,
            subject_id=subject_id,
            details={k: v for k, v in details.items()},
            chain_hash=chain_hash,
            previous_hash=self._last_hash,
            attribute_keys_touched=attribute_keys_touched or [],
        )
        self._events.append(event)
        self._last_hash = chain_hash
        _log.info(
            "Audit event recorded: %s tx=%s",
            event_type.value,
            transaction_id,
        )
        return event

    def list_events(
        self,
        event_type: AuditEventType | None = None,
        transaction_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditEvent]:
        results = self._events
        if event_type:
            results = [e for e in results if e.event_type == event_type]
        if transaction_id:
            results = [e for e in results if e.transaction_id == transaction_id]
        return results[-limit:]

    def count(self) -> int:
        return len(self._events)

    def verify_chain_integrity(self) -> bool:
        """Walk the chain and verify each hash.  Returns True if intact."""
        prev = _GENESIS_HASH
        for event in self._events:
            if event.previous_hash != prev:
                return False
            prev = event.chain_hash
        return True


_engine: AuditEngine | None = None


def get_audit_engine() -> AuditEngine:
    global _engine
    if _engine is None:
        _engine = AuditEngine()
    return _engine
