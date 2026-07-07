"""Centralised exception → HTTP response mapping middleware."""

from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse

from app.core.exceptions import ACSORootAPIError
from app.core.logging import get_logger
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

_log = get_logger("api.error_handler")


async def acso_exception_handler(request: Request, exc: ACSORootAPIError) -> JSONResponse:
    _log.warning(
        "API error: %s — %s %s",
        exc.error_code,
        request.method,
        request.url.path,
    )
    return JSONResponse(
        status_code=exc.http_status,
        content={
            "success": False,
            "error": exc.detail,
            "error_code": exc.error_code,
        },
    )


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    _log.error(
        "Unhandled exception on %s %s: %s",
        request.method,
        request.url.path,
        exc,
        exc_info=True,
    )
    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "error": "An internal server error occurred.",
            "error_code": "INTERNAL_ERROR",
        },
    )


async def pipeline_aborted_handler(request: Request, exc: PipelineAborted) -> JSONResponse:
    _log.warning("Pipeline aborted: %s (tx: %s)", exc.reason, exc.transaction_id)
    return JSONResponse(
        status_code=403,
        content={
            "success": False,
            "error": exc.reason,
            "error_code": "PIPELINE_ABORTED",
            "transaction_id": exc.transaction_id,
        },
    )


async def replay_detected_handler(request: Request, exc: ReplayDetected) -> JSONResponse:
    _log.warning("Replay detected: nonce %s already consumed", exc.nonce)
    return JSONResponse(
        status_code=409,
        content={
            "success": False,
            "error": str(exc),
            "error_code": "REPLAY_DETECTED",
        },
    )


async def budget_exhausted_handler(request: Request, exc: BudgetExhausted) -> JSONResponse:
    _log.warning("DP Budget exhausted for subject %s", exc.subject_id)
    return JSONResponse(
        status_code=429,
        content={
            "success": False,
            "error": str(exc),
            "error_code": "BUDGET_EXHAUSTED",
        },
    )


async def agent_not_registered_handler(request: Request, exc: AgentNotRegistered) -> JSONResponse:
    _log.warning("Agent not registered: %s", exc.agent_id)
    return JSONResponse(
        status_code=404,
        content={
            "success": False,
            "error": str(exc),
            "error_code": "AGENT_NOT_REGISTERED",
        },
    )


async def configuration_error_handler(request: Request, exc: ConfigurationError) -> JSONResponse:
    _log.error("Configuration error: %s", exc, exc_info=True)
    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "error": "Internal configuration error: " + str(exc),
            "error_code": "CONFIGURATION_ERROR",
        },
    )


async def integrity_check_failed_handler(request: Request, exc: IntegrityCheckFailed) -> JSONResponse:
    _log.warning("Integrity check failed: %s", exc.reason)
    return JSONResponse(
        status_code=400,
        content={
            "success": False,
            "error": str(exc),
            "error_code": "INTEGRITY_CHECK_FAILED",
        },
    )


async def message_expired_handler(request: Request, exc: MessageExpired) -> JSONResponse:
    _log.warning("Message expired: nonce %s", exc.nonce)
    return JSONResponse(
        status_code=400,
        content={
            "success": False,
            "error": str(exc),
            "error_code": "MESSAGE_EXPIRED",
        },
    )


async def invalid_nonce_handler(request: Request, exc: InvalidNonceError) -> JSONResponse:
    _log.warning("Invalid nonce: %s", exc.nonce)
    return JSONResponse(
        status_code=400,
        content={
            "success": False,
            "error": str(exc),
            "error_code": "INVALID_NONCE",
        },
    )
