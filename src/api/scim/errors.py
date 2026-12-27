"""RFC 7644 section 3.12 error bodies.

Two corrections to the common misreading, both load-bearing:

* ``status`` is a JSON **string**, not a number.
* Only ``schemas`` and ``status`` are REQUIRED. ``detail`` and ``scimType`` are
  OPTIONAL -- we still send ``detail`` because JumpCloud surfaces it in its
  connector logs, which is the only debugging channel an IdP admin has.

``detail`` therefore must never contain a secret, and must never echo an
attacker-supplied string verbatim beyond the attribute name involved.
"""

from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse

SCIM_ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
SCIM_MEDIA_TYPE = "application/scim+json"


class ScimError(Exception):
    """A SCIM-shaped failure. ``scim_type`` is one of RFC 7644 3.12's values."""

    def __init__(self, status: int, detail: str | None = None, scim_type: str | None = None) -> None:
        super().__init__(detail or f"scim error {status}")
        self.status = status
        self.detail = detail
        self.scim_type = scim_type


def scim_error_body(status: int, detail: str | None = None, scim_type: str | None = None) -> dict:
    body: dict = {"schemas": [SCIM_ERROR_SCHEMA], "status": str(status)}
    if scim_type:
        body["scimType"] = scim_type
    if detail:
        body["detail"] = detail
    return body


def scim_error_response(status: int, detail: str | None = None, scim_type: str | None = None) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content=scim_error_body(status, detail, scim_type),
        media_type=SCIM_MEDIA_TYPE,
    )


def install_scim_exception_handlers(app) -> None:
    """Map ScimError (and ApiError raised on a /scim path) to SCIM error bodies.

    The platform-wide handlers installed by ``src.api.errors`` emit the
    ``{code, message, request_id}`` envelope, which an IdP cannot parse. This
    registers a ScimError handler and re-shapes ApiError for SCIM paths only, so
    the /v1 envelope is untouched everywhere else.

    Scope note: this covers errors raised from inside the FastAPI application --
    a SCIM router, or ``require_scim_principal`` running as a dependency. It
    does NOT cover ``PrincipalMiddleware``'s own path-binding rejection, which
    short-circuits before any app-level handler can run and therefore builds its
    SCIM body directly (see ``PrincipalMiddleware.dispatch``).
    """
    # Imported here, not at module scope: src.api.auth imports this module, and
    # src.api.scim.auth imports src.api.errors -- keeping this local removes any
    # chance of an import cycle regardless of which module is loaded first.
    from src.api.errors import ApiError, error_body
    from src.api.scim.auth import is_scim_path

    @app.exception_handler(ScimError)
    async def _scim_error(request: Request, exc: ScimError):
        return scim_error_response(exc.status, exc.detail, exc.scim_type)

    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError):
        # ``exc.status`` -- NOT ``status_code``; src.api.errors.ApiError has no
        # such attribute (see this task's test-file header note).
        if is_scim_path(request.url.path):
            return scim_error_response(exc.status, exc.message)
        # Off a SCIM path, reproduce src.api.errors' envelope exactly rather
        # than inventing a second shape.
        return JSONResponse(
            status_code=exc.status,
            content=error_body(
                exc.code,
                exc.message,
                getattr(request.state, "request_id", "unknown"),
            ),
        )
