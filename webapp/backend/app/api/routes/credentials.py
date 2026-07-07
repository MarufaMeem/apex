"""Credential management endpoints."""

from fastapi import APIRouter, Depends

from app.api.deps import get_credential_service, require_auth
from app.models.base import APIResponse
from app.models.credential import CredentialCreate
from app.services.credential_service import CredentialService

router = APIRouter(prefix="/credentials", tags=["Credentials"])


@router.get("/", response_model=APIResponse)
async def list_credentials(
    _: dict = Depends(require_auth),
    svc: CredentialService = Depends(get_credential_service),
) -> APIResponse:
    return APIResponse.ok({"credentials": [c.model_dump() for c in svc.list_all_summaries()]})


@router.post("/", response_model=APIResponse)
async def create_credential(
    payload: CredentialCreate,
    _: dict = Depends(require_auth),
    svc: CredentialService = Depends(get_credential_service),
) -> APIResponse:
    credential = svc.create(payload)
    return APIResponse.ok({"credential": credential.model_dump()})


@router.get("/{credential_id}", response_model=APIResponse)
async def get_credential(
    credential_id: str,
    _: dict = Depends(require_auth),
    svc: CredentialService = Depends(get_credential_service),
) -> APIResponse:
    return APIResponse.ok({"credential": svc.get(credential_id).model_dump()})


@router.post("/{credential_id}/revoke", response_model=APIResponse)
async def revoke_credential(
    credential_id: str,
    _: dict = Depends(require_auth),
    svc: CredentialService = Depends(get_credential_service),
) -> APIResponse:
    credential = svc.revoke(credential_id)
    return APIResponse.ok({"credential": credential.model_dump()})
