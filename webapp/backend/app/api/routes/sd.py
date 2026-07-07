"""Selective Disclosure API routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.api.deps import require_auth
from app.models.base import APIResponse
from app.services.sd_service import SDService

router = APIRouter(prefix="/sd", tags=["Selective Disclosure"])


class DiscloseRequest(BaseModel):
    requester_id: str = Field(..., min_length=1)
    target_id: str = Field(..., min_length=1)
    task: str = Field(..., min_length=1)
    domain: str = Field(default="generic")
    context: dict[str, Any] = Field(default_factory=dict)


def _sd() -> SDService:
    return SDService()


@router.post("/disclose", response_model=APIResponse)
async def disclose(body: DiscloseRequest, _: dict = Depends(require_auth)) -> APIResponse:
    result = _sd().disclose(
        requester_id=body.requester_id,
        target_id=body.target_id,
        task=body.task,
        domain=body.domain,
        data=body.context,
    )
    return APIResponse.ok(result)


@router.get("/recent", response_model=APIResponse)
async def get_recent(_: dict = Depends(require_auth)) -> APIResponse:
    records = _sd().get_recent()
    return APIResponse.ok({"disclosures": records, "count": len(records)})
