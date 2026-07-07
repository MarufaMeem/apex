"""Centralised application configuration via Pydantic Settings.

All configuration is read from environment variables or a .env file.
No constants are hardcoded anywhere else in the codebase.
"""

from __future__ import annotations

from enum import Enum
from functools import lru_cache

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Environment(str, Enum):
    DEVELOPMENT = "development"
    TESTING = "testing"
    PRODUCTION = "production"


_DEFAULT_SECRET_KEY = "REPLACE_IN_PRODUCTION_WITH_SECRETS_TOKEN_HEX_64"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="ACSO_",
        case_sensitive=False,
    )

    # ── Application ───────────────────────────────────────────────────────────
    app_name: str = "ACSO Research Platform"
    app_version: str = "0.1.0"
    environment: Environment = Environment.DEVELOPMENT
    debug: bool = True

    # ── Server ────────────────────────────────────────────────────────────────
    host: str = "0.0.0.0"
    port: int = 8000
    allowed_origins: list[str] = Field(
        default=["http://localhost:5173", "http://localhost:3000"]
    )

    # ── Security ──────────────────────────────────────────────────────────────
    secret_key: str = _DEFAULT_SECRET_KEY
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 30

    # ── Logging ───────────────────────────────────────────────────────────────
    log_level: str = "INFO"
    log_format: str = "json"
    audit_log_path: str = "logs/audit.jsonl"

    # ── Storage ───────────────────────────────────────────────────────────────
    storage_backend: str = "memory"  # memory | sqlite | postgres

    # ── ZKP (placeholder — filled in Phase 1 completion) ─────────────────────
    zkp_protocol_version: str = "acso-zkp-v2"
    zkp_hkdf_salt: str = "acso-zkp-salt-v2"

    # ── Privacy ───────────────────────────────────────────────────────────────
    dp_global_epsilon_ceiling: float = 10.0
    dp_default_epsilon: float = 1.0

    # ── Trust ─────────────────────────────────────────────────────────────────
    trust_default_tier: str = "PROVISIONAL"
    trust_score_decay_per_hour: float = 0.01

    @property
    def is_production(self) -> bool:
        return self.environment == Environment.PRODUCTION

    @property
    def is_development(self) -> bool:
        return self.environment == Environment.DEVELOPMENT

    @model_validator(mode="after")
    def _require_real_secret_in_production(self) -> "Settings":
        if self.environment == Environment.PRODUCTION and self.secret_key == _DEFAULT_SECRET_KEY:
            raise ValueError(
                "ACSO_SECRET_KEY must be set to a real secret when ACSO_ENVIRONMENT=production "
                "(the default placeholder key is publicly known and unsafe to use). "
                'Generate one with: python -c "import secrets; print(secrets.token_hex(32))"'
            )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached singleton settings. Use this everywhere instead of instantiating Settings()."""
    return Settings()
