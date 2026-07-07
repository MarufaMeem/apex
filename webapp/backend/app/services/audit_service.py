"""Audit log service — wraps the AuditEngine."""

from __future__ import annotations

from app.audit.engine import get_audit_engine
from app.models.audit import AuditEvent, AuditEventType


class AuditService:
    def list_events(
        self,
        event_type: AuditEventType | None = None,
        transaction_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditEvent]:
        return get_audit_engine().list_events(
            event_type=event_type,
            transaction_id=transaction_id,
            limit=limit,
        )

    def count(self) -> int:
        return get_audit_engine().count()

    def chain_integrity_ok(self) -> bool:
        return get_audit_engine().verify_chain_integrity()

    def get_stats(self) -> dict:
        events = get_audit_engine().list_events(limit=10_000)
        by_type: dict[str, int] = {}
        for e in events:
            key = e.event_type.value
            by_type[key] = by_type.get(key, 0) + 1
        return {
            "total_events": len(events),
            "chain_intact": self.chain_integrity_ok(),
            "by_type": by_type,
        }
