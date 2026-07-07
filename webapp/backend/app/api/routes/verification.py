"""Verification request endpoints."""

from fastapi import APIRouter, Depends

from app.api.deps import get_verification_service, require_auth
from app.models.base import APIResponse
from app.models.verification import VerificationRequestCreate
from app.services.verification_service import VerificationService

router = APIRouter(prefix="/verification", tags=["Verification"])


@router.get("/", response_model=APIResponse)
async def list_requests(
    _: dict = Depends(require_auth),
    svc: VerificationService = Depends(get_verification_service),
) -> APIResponse:
    return APIResponse.ok({"requests": [r.model_dump() for r in svc.list_requests()]})


@router.post("/", response_model=APIResponse)
async def create_request(
    payload: VerificationRequestCreate,
    _: dict = Depends(require_auth),
    svc: VerificationService = Depends(get_verification_service),
) -> APIResponse:
    request = svc.create_request(payload)
    return APIResponse.ok({"request": request.model_dump()})


@router.get("/stats", response_model=APIResponse)
async def get_stats(
    _: dict = Depends(require_auth),
    svc: VerificationService = Depends(get_verification_service),
) -> APIResponse:
    return APIResponse.ok(svc.get_system_stats())


@router.get("/{request_id}", response_model=APIResponse)
async def get_request(
    request_id: str,
    _: dict = Depends(require_auth),
    svc: VerificationService = Depends(get_verification_service),
) -> APIResponse:
    return APIResponse.ok({"request": svc.get_request(request_id).model_dump()})


@router.post("/{request_id}/process", response_model=APIResponse)
async def process_request(
    request_id: str,
    _: dict = Depends(require_auth),
    svc: VerificationService = Depends(get_verification_service),
) -> APIResponse:
    result = svc.process(request_id)
    return APIResponse.ok({"result": result.model_dump()})
