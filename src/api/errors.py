"""Structured API errors: {code, message, request_id} per design spec section 7."""

import logging

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from src.core.errors import CoreError, Transient

logger = logging.getLogger(__name__)

# core.errors code -> HTTP status (spec section 7).
ERROR_STATUS: dict[str, int] = {
    "not_found": 404,
    "not_authorized": 403,
    "self_approval": 403,
    "invalid_state": 409,
    "offboarded_since_approval": 409,
    "policy_violation": 422,
    "idempotency_conflict": 409,
    "transient": 503,
    "ruleset_version_conflict": 409,
    "sync_cooldown": 409,
    "provider_disabled": 409,
    "core_error": 500,
}

DEFAULT_STATUS = 500

#: ``Transient.reason_code`` values that mean "lost a race or hit a throttle: retry in a moment", so the
#: 503 carries ``Retry-After``. Deliberately narrow: any other transient (a downstream outage) has no
#: honest estimate to offer.
RETRY_AFTER_REASONS = frozenset({"sandbox_request_conflict", "sandbox_store_throttled"})
RETRY_AFTER_SECONDS = "2"


class ApiError(Exception):
    """An API-layer error with no core equivalent (bad filter, bad token, ...)."""

    def __init__(self, code: str, message: str, status: int) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def error_body(code: str, message: str, request_id: str) -> dict:
    return {"code": code, "message": message, "request_id": request_id}


def status_for(error: Exception) -> int:
    code = getattr(error, "code", None)
    if isinstance(code, str) and code in ERROR_STATUS:
        return ERROR_STATUS[code]
    if isinstance(error, CoreError):
        return ERROR_STATUS.get(error.code, DEFAULT_STATUS)
    return DEFAULT_STATUS


def _correlation_id(request: Request) -> str:
    return getattr(request.state, "request_id", "unknown")


def install_exception_handlers(app) -> None:
    """Register the four handlers that guarantee every response is enveloped."""

    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError):
        return JSONResponse(
            status_code=exc.status,
            content=error_body(exc.code, exc.message, _correlation_id(request)),
        )

    @app.exception_handler(CoreError)
    async def _core_error(request: Request, exc: CoreError):
        headers = None
        if isinstance(exc, Transient) and exc.reason_code in RETRY_AFTER_REASONS:
            headers = {"Retry-After": RETRY_AFTER_SECONDS}
        return JSONResponse(
            status_code=status_for(exc),
            content=error_body(exc.code, str(exc), _correlation_id(request)),
            headers=headers,
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=422,
            content=error_body(
                "invalid_request",
                "Request parameters failed validation",
                _correlation_id(request),
            ),
        )

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        # Never leak internals: the correlation id is the operator's join key.
        logger.error(
            "Unhandled API exception (exception_class=%s request_id=%s)",
            type(exc).__name__,
            _correlation_id(request),
            exc_info=True,
        )
        return JSONResponse(
            status_code=500,
            content=error_body("internal_error", "Internal server error", _correlation_id(request)),
        )
