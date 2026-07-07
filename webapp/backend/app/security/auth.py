"""Mock authentication layer.

In this prototype, authentication is simulated.  A real implementation
would use proper password hashing (bcrypt) and a persistent user store.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError
from app.core.logging import get_logger
from app.models.user import TokenResponse, User, UserRole

_log = get_logger("security.auth")
_settings = get_settings()

# Mock user store — replaced by database in production
_MOCK_USERS: dict[str, dict[str, Any]] = {
    "admin@acso.research": {
        "id": "usr-001",
        "email": "admin@acso.research",
        "display_name": "ACSO Administrator",
        "role": UserRole.ADMIN,
        "password_hash": hashlib.sha256(b"admin-dev-password").hexdigest(),
    },
    "researcher@acso.research": {
        "id": "usr-002",
        "email": "researcher@acso.research",
        "display_name": "Research Engineer",
        "role": UserRole.RESEARCHER,
        "password_hash": hashlib.sha256(b"researcher-dev-password").hexdigest(),
    },
}


def _hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def authenticate_user(email: str, password: str) -> User:
    """Validate credentials and return a User.  Raises AuthenticationError on failure."""
    record = _MOCK_USERS.get(email.lower())
    if record is None:
        raise AuthenticationError("Invalid credentials.")
    expected = record["password_hash"]
    actual = _hash_password(password)
    if not hmac.compare_digest(expected, actual):
        _log.warning("Failed login attempt for %s", email)
        raise AuthenticationError("Invalid credentials.")
    _log.info("Successful login: %s (role=%s)", email, record["role"])
    return User(**{k: v for k, v in record.items() if k != "password_hash"})


def _token_signature(user_id: str, email: str, role: str, nonce: str) -> str:
    payload = f"{user_id}:{email}:{role}:{nonce}"
    return hashlib.sha256((payload + _settings.secret_key).encode()).hexdigest()


def create_access_token(user: User) -> TokenResponse:
    """Create a mock signed token.  In production use python-jose properly."""
    nonce = secrets.token_hex(8)
    signature = _token_signature(user.id, user.email, user.role, nonce)
    token = f"{nonce}.{signature}"
    return TokenResponse(
        access_token=token,
        expires_in=_settings.access_token_expire_minutes * 60,
    )


def decode_token(token: str) -> dict[str, Any]:
    """Decode and validate an access token.  Returns user metadata.

    Raises AuthenticationError if the token is malformed, unsigned by this
    server, or does not match any known user.
    """
    # Mock token store: in production use python-jose jwt.decode()
    try:
        nonce, signature = token.split(".", 1)
    except ValueError:
        raise AuthenticationError("Malformed token.")

    for record in _MOCK_USERS.values():
        expected = _token_signature(record["id"], record["email"], record["role"], nonce)
        if hmac.compare_digest(expected, signature):
            return {"user_id": record["id"], "role": record["role"]}

    raise AuthenticationError("Invalid or expired token.")
