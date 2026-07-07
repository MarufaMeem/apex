"""Trust engine endpoints."""

from fastapi import APIRouter, Depends

from app.api.deps import get_trust_service, require_auth
from app.models.base import APIResponse
from app.models.trust import TrustMutation
from app.services.trust_service import TrustService

router = APIRouter(prefix="/trust", tags=["Trust Engine"])


@router.get("/", response_model=APIResponse)
async def list_scores(
    _: dict = Depends(require_auth),
    svc: TrustService = Depends(get_trust_service),
) -> APIResponse:
    return APIResponse.ok({"scores": [s.model_dump() for s in svc.list_all_scores()]})


@router.get("/summary", response_model=APIResponse)
async def get_summary(
    _: dict = Depends(require_auth),
    svc: TrustService = Depends(get_trust_service),
) -> APIResponse:
    return APIResponse.ok(svc.get_system_summary())


@router.get("/{agent_id}", response_model=APIResponse)
async def get_score(
    agent_id: str,
    _: dict = Depends(require_auth),
    svc: TrustService = Depends(get_trust_service),
) -> APIResponse:
    return APIResponse.ok({"score": svc.get_score(agent_id).model_dump()})


@router.post("/{agent_id}/mutate", response_model=APIResponse)
async def mutate_score(
    agent_id: str,
    mutation: TrustMutation,
    _: dict = Depends(require_auth),
    svc: TrustService = Depends(get_trust_service),
) -> APIResponse:
    mutation.agent_id = agent_id
    updated = svc.mutate(mutation)
    return APIResponse.ok({"score": updated.model_dump()})
