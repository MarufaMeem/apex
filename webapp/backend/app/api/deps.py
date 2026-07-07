"""FastAPI dependency injection factories."""

from __future__ import annotations

from fastapi import Depends, Header

from app.core.exceptions import AuthenticationError
from app.services.auth_service import AuthService
from app.services.audit_service import AuditService
from app.services.credential_service import CredentialService
from app.services.policy_service import PolicyService
from app.services.privacy_service import PrivacyService
from app.services.sd_service import SDService
from app.services.trust_service import TrustService
from app.services.verification_service import VerificationService
from app.services.zkp_service import ZKPService


def get_auth_service() -> AuthService:
    return AuthService()


def get_audit_service() -> AuditService:
    return AuditService()


def get_credential_service() -> CredentialService:
    return CredentialService()


def get_policy_service() -> PolicyService:
    return PolicyService()


def get_privacy_service() -> PrivacyService:
    return PrivacyService()


def get_trust_service() -> TrustService:
    return TrustService()


def get_verification_service() -> VerificationService:
    return VerificationService()


def get_zkp_service() -> ZKPService:
    return ZKPService()


def get_sd_service() -> SDService:
    return SDService()


async def require_auth(authorization: str = Header(default="")) -> dict:
    """Validate Bearer token.  Returns user context dict."""
    if not authorization.startswith("Bearer "):
        raise AuthenticationError("Missing or invalid Authorization header.")
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        raise AuthenticationError("Empty token.")
    # Mock: accept any non-empty token in development
    from app.core.config import get_settings
    if get_settings().is_development:
        return {"user_id": "usr-001", "role": "admin"}
    from app.security.auth import decode_token
    return decode_token(token)
