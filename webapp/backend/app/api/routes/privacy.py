"""Differential privacy and budget endpoints."""

from fastapi import APIRouter, Depends

from app.api.deps import get_privacy_service, require_auth
from app.models.base import APIResponse
from app.services.privacy_service import PrivacyService

router = APIRouter(prefix="/privacy", tags=["Differential Privacy"])


@router.get("/budgets", response_model=APIResponse)
async def list_budgets(
    _: dict = Depends(require_auth),
    svc: PrivacyService = Depends(get_privacy_service),
) -> APIResponse:
    return APIResponse.ok({"budgets": [b.model_dump() for b in svc.list_budgets()]})


@router.get("/budgets/{subject_id}", response_model=APIResponse)
async def get_budget(
    subject_id: str,
    _: dict = Depends(require_auth),
    svc: PrivacyService = Depends(get_privacy_service),
) -> APIResponse:
    budget = svc.get_budget(subject_id)
    return APIResponse.ok({
        "budget": budget.model_dump(),
        "remaining": svc.remaining_budget(subject_id),
    })


@router.post("/sanitize", response_model=APIResponse)
async def sanitize_data(
    payload: dict,
    _: dict = Depends(require_auth),
    svc: PrivacyService = Depends(get_privacy_service),
) -> APIResponse:
    result = svc.sanitize(
        data=payload.get("data", {}),
        subject_id=payload.get("subject_id", ""),
        transaction_id=payload.get("transaction_id", ""),
    )
    return APIResponse.ok({"result": result})


@router.get("/exposure/{subject_id}", response_model=APIResponse)
async def get_exposure(
    subject_id: str,
    _: dict = Depends(require_auth),
    svc: PrivacyService = Depends(get_privacy_service),
) -> APIResponse:
    return APIResponse.ok(svc.get_exposure(subject_id))


@router.get("/apex/decisions", response_model=APIResponse)
async def get_apex_decisions(
    _: dict = Depends(require_auth),
    svc: PrivacyService = Depends(get_privacy_service),
) -> APIResponse:
    return APIResponse.ok({"decisions": svc.get_apex_decisions()})
