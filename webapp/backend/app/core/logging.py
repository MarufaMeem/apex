"""Structured logging framework for the ACSO platform.

Provides four logging targets:
  - application  General app lifecycle events
  - api          Request/response logging (method, path, status, latency)
  - audit        Security-relevant events (immutable audit trail)
  - error        Exceptions with full context

Usage:
    from app.core.logging import get_logger
    log = get_logger("module_name")
    log.info("event", key=value, ...)
"""

from __future__ import annotations

import logging
import sys
from typing import Any

from app.core.config import get_settings

_settings = get_settings()

_LEVEL_MAP = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}


def _build_formatter() -> logging.Formatter:
    if _settings.log_format == "json":
        try:
            import structlog  # optional structured logging
            return None  # structlog handles its own formatting
        except ImportError:
            pass
    return logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )


def configure_logging() -> None:
    """Call once at application startup (from main.py lifespan)."""
    level = _LEVEL_MAP.get(_settings.log_level.upper(), logging.INFO)
    formatter = _build_formatter()

    handler = logging.StreamHandler(sys.stdout)
    if formatter:
        handler.setFormatter(formatter)

    root = logging.getLogger()
    root.setLevel(level)
    root.handlers.clear()
    root.addHandler(handler)

    # Silence noisy third-party loggers in production
    if _settings.is_production:
        logging.getLogger("uvicorn.access").setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    """Return a named logger.  All ACSO loggers sit under the 'acso' namespace."""
    return logging.getLogger(f"acso.{name}")


class AuditLogger:
    """Append-only audit event logger.

    All security-relevant events are written here.  Future implementations
    should persist these to a tamper-evident store (hash chain, etc.).
    """

    def __init__(self) -> None:
        self._log = get_logger("audit")

    def record(self, event_type: str, **fields: Any) -> None:
        self._log.info(
            "AUDIT",
            extra={"event_type": event_type, **fields},
        )


audit_logger = AuditLogger()
