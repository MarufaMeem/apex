"""ZKP API routes — proof generation and verification."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.api.deps import require_auth
from app.models.base import APIResponse
from app.services.zkp_service import ZKPService

router = APIRouter(prefix="/zkp", tags=["ZKP"])


class ProveRequest(BaseModel):
    statement: str = Field(..., min_length=1)
    working_data: dict[str, Any] = Field(default_factory=dict)


class VerifyRequest(BaseModel):
    proof: dict[str, Any]


def _zkp() -> ZKPService:
    return ZKPService()


@router.get("/statements/{task}", response_model=APIResponse)
async def get_statements(task: str, _: dict = Depends(require_auth)) -> APIResponse:
    try:
        stmts = _zkp().statements_for(task)
        return APIResponse.ok({"task": task, "statements": stmts})
    except Exception as exc:
        return APIResponse.fail(f"No statements for task {task!r}: {exc}", "UNKNOWN_TASK")


@router.post("/prove", response_model=APIResponse)
async def prove(body: ProveRequest, _: dict = Depends(require_auth)) -> APIResponse:
    result = _zkp().prove(statement=body.statement, working_data=body.working_data)
    return APIResponse.ok(result)


@router.post("/verify", response_model=APIResponse)
async def verify(body: VerifyRequest, _: dict = Depends(require_auth)) -> APIResponse:
    result = _zkp().verify(body.proof)
    return APIResponse.ok(result)


@router.get("/recent", response_model=APIResponse)
async def get_recent(_: dict = Depends(require_auth)) -> APIResponse:
    records = _zkp().get_recent()
    return APIResponse.ok({"proofs": records, "count": len(records)})
