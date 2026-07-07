"""Audit log endpoints."""

from fastapi import APIRouter, Depends, Query

from app.api.deps import get_audit_service, require_auth
from app.models.audit import AuditEventType
from app.models.base import APIResponse
from app.services.audit_service import AuditService

router = APIRouter(prefix="/audit", tags=["Audit Logs"])


@router.get("/", response_model=APIResponse)
async def list_events(
    event_type: AuditEventType | None = Query(default=None),
    transaction_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    _: dict = Depends(require_auth),
    svc: AuditService = Depends(get_audit_service),
) -> APIResponse:
    matching = svc.list_events(event_type=event_type, transaction_id=transaction_id, limit=10_000_000)
    events = matching[-limit:]
    return APIResponse.ok({"events": [e.model_dump() for e in events], "total": len(matching)})


@router.get("/stats", response_model=APIResponse)
async def get_stats(
    _: dict = Depends(require_auth),
    svc: AuditService = Depends(get_audit_service),
) -> APIResponse:
    return APIResponse.ok(svc.get_stats())


@router.get("/integrity", response_model=APIResponse)
async def check_integrity(
    _: dict = Depends(require_auth),
    svc: AuditService = Depends(get_audit_service),
) -> APIResponse:
    return APIResponse.ok({"chain_intact": svc.chain_integrity_ok()})
