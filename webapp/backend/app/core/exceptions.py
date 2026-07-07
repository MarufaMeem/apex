"""Domain exceptions for the ACSO platform API layer.

These are distinct from the acso/ package exceptions which live in
acso/core/exceptions.py.  These exceptions map to HTTP status codes.
"""

from __future__ import annotations

from http import HTTPStatus


class ACSORootAPIError(Exception):
    """Base class for all ACSO API exceptions."""

    http_status: int = HTTPStatus.INTERNAL_SERVER_ERROR
    error_code: str = "INTERNAL_ERROR"

    def __init__(self, detail: str = "An unexpected error occurred.") -> None:
        self.detail = detail
        super().__init__(detail)


class NotFoundError(ACSORootAPIError):
    http_status = HTTPStatus.NOT_FOUND
    error_code = "NOT_FOUND"

    def __init__(self, resource: str, identifier: str) -> None:
        super().__init__(f"{resource} '{identifier}' not found.")


class ConflictError(ACSORootAPIError):
    http_status = HTTPStatus.CONFLICT
    error_code = "CONFLICT"


class AuthenticationError(ACSORootAPIError):
    http_status = HTTPStatus.UNAUTHORIZED
    error_code = "AUTHENTICATION_FAILED"


class AuthorizationError(ACSORootAPIError):
    http_status = HTTPStatus.FORBIDDEN
    error_code = "AUTHORIZATION_FAILED"


class ValidationError(ACSORootAPIError):
    http_status = HTTPStatus.UNPROCESSABLE_ENTITY
    error_code = "VALIDATION_ERROR"


class NotImplementedYetError(ACSORootAPIError):
    """Raised by service stubs that are not yet implemented."""

    http_status = HTTPStatus.NOT_IMPLEMENTED
    error_code = "NOT_IMPLEMENTED"

    def __init__(self, feature: str) -> None:
        super().__init__(
            f"'{feature}' is not yet implemented. "
            "See docs/NEXT_STEPS.md for the implementation roadmap."
        )


class ServiceUnavailableError(ACSORootAPIError):
    http_status = HTTPStatus.SERVICE_UNAVAILABLE
    error_code = "SERVICE_UNAVAILABLE"
