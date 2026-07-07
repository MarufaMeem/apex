"""Authentication endpoints."""

from fastapi import APIRouter, Depends

from app.api.deps import get_auth_service, require_auth
from app.models.base import APIResponse
from app.models.user import LoginRequest
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login", response_model=APIResponse)
async def login(
    payload: LoginRequest,
    svc: AuthService = Depends(get_auth_service),
) -> APIResponse:
    user, token = svc.login(payload)
    return APIResponse.ok({"user": user.model_dump(), "token": token.model_dump()})


@router.post("/logout", response_model=APIResponse)
async def logout(
    ctx: dict = Depends(require_auth),
    svc: AuthService = Depends(get_auth_service),
) -> APIResponse:
    svc.logout(ctx["user_id"])
    return APIResponse.ok({"message": "Logged out successfully."})


@router.get("/me", response_model=APIResponse)
async def current_user(ctx: dict = Depends(require_auth)) -> APIResponse:
    return APIResponse.ok(ctx)
