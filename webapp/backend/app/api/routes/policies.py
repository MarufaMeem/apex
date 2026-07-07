"""Policy management endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import Field

from app.api.deps import get_policy_service, require_auth
from app.models.base import ACSORootModel, APIResponse
from app.models.policy import PolicyCreate, PolicyUpdate
from app.services.policy_service import PolicyService

router = APIRouter(prefix="/policies", tags=["Policies"])


class PolicyEvaluateRequest(ACSORootModel):
    task: str
    attributes: list[str] = Field(default_factory=list)
    risk_score: int = 0


@router.get("/", response_model=APIResponse)
async def list_policies(
    _: dict = Depends(require_auth),
    svc: PolicyService = Depends(get_policy_service),
) -> APIResponse:
    return APIResponse.ok({"policies": [p.model_dump() for p in svc.list_all()]})


@router.post("/", response_model=APIResponse)
async def create_policy(
    payload: PolicyCreate,
    _: dict = Depends(require_auth),
    svc: PolicyService = Depends(get_policy_service),
) -> APIResponse:
    policy = svc.create(payload)
    return APIResponse.ok({"policy": policy.model_dump()})


@router.get("/{policy_id}", response_model=APIResponse)
async def get_policy(
    policy_id: str,
    _: dict = Depends(require_auth),
    svc: PolicyService = Depends(get_policy_service),
) -> APIResponse:
    return APIResponse.ok({"policy": svc.get(policy_id).model_dump()})


@router.put("/{policy_id}", response_model=APIResponse)
async def update_policy(
    policy_id: str,
    payload: PolicyUpdate,
    _: dict = Depends(require_auth),
    svc: PolicyService = Depends(get_policy_service),
) -> APIResponse:
    policy = svc.update(policy_id, payload)
    return APIResponse.ok({"policy": policy.model_dump()})


@router.post("/{policy_id}/evaluate", response_model=APIResponse)
async def evaluate_policy(
    policy_id: str,
    payload: PolicyEvaluateRequest,
    _: dict = Depends(require_auth),
    svc: PolicyService = Depends(get_policy_service),
) -> APIResponse:
    result = svc.evaluate(
        policy_id=policy_id,
        task=payload.task,
        attributes=payload.attributes,
        risk_score=payload.risk_score,
    )
    return APIResponse.ok(result.model_dump())


@router.delete("/{policy_id}", response_model=APIResponse)
async def delete_policy(
    policy_id: str,
    _: dict = Depends(require_auth),
    svc: PolicyService = Depends(get_policy_service),
) -> APIResponse:
    deleted = svc.delete(policy_id)
    return APIResponse.ok({"deleted": deleted})
