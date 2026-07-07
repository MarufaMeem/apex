"""ACSO Platform — FastAPI application entry point."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.middleware.error_handler import acso_exception_handler, unhandled_exception_handler
from app.api.middleware.logging import RequestLoggingMiddleware
from app.api.router import api_router
from app.audit.engine import get_audit_engine
from app.core.config import get_settings
from app.core.exceptions import ACSORootAPIError
from app.core.logging import configure_logging, get_logger
from app.models.audit import AuditEventType

_log = get_logger("main")
_settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    configure_logging()
    _log.info(
        "ACSO Platform starting — environment=%s version=%s",
        _settings.environment.value,
        _settings.app_version,
    )
    get_audit_engine().record(
        AuditEventType.SYSTEM_STARTUP,
        transaction_id="startup",
        version=_settings.app_version,
        environment=_settings.environment.value,
    )
    yield
    _log.info("ACSO Platform shutting down.")


def create_app() -> FastAPI:
    app = FastAPI(
        title=_settings.app_name,
        version=_settings.app_version,
        description=(
            "Adaptive Cryptographic Security Orchestration — research platform API. "
            "See /docs for the interactive OpenAPI reference."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    # ── CORS ──────────────────────────────────────────────────────────────────
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_settings.allowed_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ── Request logging ───────────────────────────────────────────────────────
    app.add_middleware(RequestLoggingMiddleware)

    # ── Exception handlers ────────────────────────────────────────────────────
    app.add_exception_handler(ACSORootAPIError, acso_exception_handler)
    
    from acso.core.exceptions import (
        AgentNotRegistered,
        PipelineAborted,
        ReplayDetected,
        BudgetExhausted,
        ConfigurationError,
        IntegrityCheckFailed,
        MessageExpired,
        InvalidNonceError,
    )
    from app.api.middleware.error_handler import (
        pipeline_aborted_handler,
        replay_detected_handler,
        budget_exhausted_handler,
        agent_not_registered_handler,
        configuration_error_handler,
        integrity_check_failed_handler,
        message_expired_handler,
        invalid_nonce_handler,
    )
    app.add_exception_handler(PipelineAborted, pipeline_aborted_handler)
    app.add_exception_handler(ReplayDetected, replay_detected_handler)
    app.add_exception_handler(BudgetExhausted, budget_exhausted_handler)
    app.add_exception_handler(AgentNotRegistered, agent_not_registered_handler)
    app.add_exception_handler(ConfigurationError, configuration_error_handler)
    app.add_exception_handler(IntegrityCheckFailed, integrity_check_failed_handler)
    app.add_exception_handler(MessageExpired, message_expired_handler)
    app.add_exception_handler(InvalidNonceError, invalid_nonce_handler)

    app.add_exception_handler(Exception, unhandled_exception_handler)

    # ── Routes ────────────────────────────────────────────────────────────────
    app.include_router(api_router)

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host=_settings.host,
        port=_settings.port,
        reload=_settings.is_development,
    )
