"""CloudFront origin verification (2026-09-01 minimal public-exposure
reduction spec, step 7).

CloudFront adds a secret custom header to every request it forwards to this
API's origin; this middleware checks it. Three modes, driven by env:

  off      (DEFAULT -- env unset, blank, or unrecognised) pure pass-through.
           The code ships inert so nothing breaks before the CloudFront
           cutover exists.
  log      a missing/incorrect header is logged and the request PROCEEDS.
           This is the soak mode: it answers "would enforcing break anything?"
           against real traffic before it can break anything.
  enforce  a missing/incorrect header gets a 403.

WHAT THIS IS AND IS NOT. The load-bearing network control is CloudFront being
the ONLY path to the API (disable_execute_api_endpoint, applied after the soak).
This header is defense in depth on top of that -- it catches a caller who
learned the origin's regional domain name before the default endpoint was
disabled. Per spec section 1 this claim is deliberately modest: a header is not
authentication, and every real authorization decision still happens in
PrincipalMiddleware and the scope checks behind it.

FAILS OPEN when enforce is configured with no secret, and logs an error on
every request. A misconfigured secret must not black-hole the entire API --
including the SCIM endpoint an IdP is driving on a schedule nobody is watching.

compare_digest, never ==: the header carries a shared secret, and == on a
secret is a timing oracle.

NEVER LOGS THE HEADER VALUE, in any mode. Only present-or-absent and the
request path.
"""

import hmac
import logging
import os

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from src.api.errors import error_body

logger = logging.getLogger(__name__)

ORIGIN_VERIFY_HEADER = "x-origin-verify"
ORIGIN_VERIFY_SECRET_ENV = "ORIGIN_VERIFY_SECRET"
ORIGIN_VERIFY_MODE_ENV = "ORIGIN_VERIFY_MODE"

_MODES = frozenset({"off", "log", "enforce"})


def origin_verify_mode() -> str:
    """The configured mode, defaulting to "off".

    An UNRECOGNISED value is "off", not an error: a typo in a Lambda env var
    must not turn into a 403 on every request, and "off" is the only default
    that cannot break a live API.
    """
    raw = os.environ.get(ORIGIN_VERIFY_MODE_ENV, "")
    mode = raw.strip().casefold() if isinstance(raw, str) else ""
    return mode if mode in _MODES else "off"


def _configured_secret() -> str:
    secret = os.environ.get(ORIGIN_VERIFY_SECRET_ENV, "")
    return secret.strip() if isinstance(secret, str) else ""


def _matches(presented: str, secret: str) -> bool:
    # ASGI/Starlette decodes header bytes as latin-1 (RFC 7230's own
    # historical wire encoding), so an attacker byte in 0x80-0xFF survives
    # here as a non-ASCII str. hmac.compare_digest raises TypeError on
    # non-ASCII str operands -- comparing as utf-8/surrogateescape-encoded
    # bytes instead accepts any header value without ever raising, so a
    # crafted header degrades to "wrong secret", not an unhandled 500.
    #
    # secret ALSO needs "surrogateescape", not plain "utf-8" (fix-wave
    # finding, IMPORTANT): os.environ decodes POSIX env bytes with
    # surrogateescape (PEP 383), so a secret containing a byte that isn't
    # valid UTF-8 comes back as a str with a lone surrogate codepoint.
    # Plain .encode("utf-8") raises UnicodeEncodeError on that surrogate
    # -- an unhandled 500 in enforce mode, the exact failure mode this
    # module's docstring says a misconfigured secret must never cause.
    # Mirroring the presented side's error handler makes both encodes
    # total functions of their inputs.
    return bool(presented) and hmac.compare_digest(
        presented.encode("utf-8", "surrogateescape"),
        secret.encode("utf-8", "surrogateescape"),
    )


def arrived_through_edge(presented: str) -> bool:
    """True only when a secret is configured and ``presented`` equals it.

    Independent of the mode: it answers where a request came from, not whether
    to refuse it.
    """
    secret = _configured_secret()
    return bool(secret) and _matches(presented, secret)


def origin_allowed(presented: str, path: str) -> bool:
    """Apply the configured mode to one request. False only in enforce mode."""
    mode = origin_verify_mode()
    if mode == "off":
        return True

    secret = _configured_secret()
    if not secret:
        logger.error(
            "origin_verify.misconfigured mode=%s path=%s -- failing OPEN",
            mode,
            path,
        )
        return True

    if _matches(presented, secret):
        return True

    if mode == "log":
        logger.warning(
            "origin_verify.absent_or_wrong mode=log path=%s header_present=%s",
            path,
            bool(presented),
        )
        return True

    logger.warning(
        "origin_verify.rejected mode=enforce path=%s header_present=%s",
        path,
        bool(presented),
    )
    return False


def rejection_body(request_id: str) -> dict:
    return error_body(
        "origin_verification_failed",
        "This request did not arrive through the expected edge.",
        request_id,
    )


class OriginVerifyMiddleware(BaseHTTPMiddleware):
    """Registered LAST in create_app() so it is OUTERMOST (src/api/app.py's own
    comment on add_middleware/build_middleware_stack ordering): a forged request
    is rejected before CORS answers a preflight and before any auth work runs.
    """

    async def dispatch(self, request, call_next):
        if origin_allowed(request.headers.get(ORIGIN_VERIFY_HEADER, ""), request.url.path):
            return await call_next(request)
        request_id = getattr(request.state, "request_id", "unknown")
        return JSONResponse(status_code=403, content=rejection_body(request_id))
