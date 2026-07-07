"""Authentication service."""

from __future__ import annotations

import secrets

from app.audit.engine import get_audit_engine
from app.core.logging import get_logger
from app.models.audit import AuditEventType
from app.models.user import LoginRequest, TokenResponse, UserPublic
from app.security.auth import authenticate_user, create_access_token

_log = get_logger("services.auth")


class AuthService:
    def login(self, request: LoginRequest) -> tuple[UserPublic, TokenResponse]:
        user = authenticate_user(request.email, request.password)
        token = create_access_token(user)

        get_audit_engine().record(
            AuditEventType.USER_LOGIN,
            transaction_id=f"tx-{secrets.token_hex(8)}",
            actor_id=user.id,
            email=user.email,
        )

        return (
            UserPublic(
                id=user.id,
                email=user.email,
                display_name=user.display_name,
                role=user.role,
                status=user.status,
            ),
            token,
        )

    def logout(self, user_id: str) -> None:
        get_audit_engine().record(
            AuditEventType.USER_LOGOUT,
            transaction_id=f"tx-{secrets.token_hex(8)}",
            actor_id=user_id,
        )
        _log.info("User logged out: %s", user_id)