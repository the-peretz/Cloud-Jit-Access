"""Pure request readers shared by the web boundary and the api-key authority.

Stdlib only, so both can import it without forming an import cycle.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from typing import Any


class IngressError(Exception):
    """A programmer or configuration fault. Carries no ``.reason``, and must
    propagate rather than be folded into a rejection."""


class IngressRejected(IngressError):
    """A request or assertion this boundary refuses.

    ``reason`` is a STABLE MACHINE CODE, safe for logs and metrics.
    ``message`` may carry request-derived detail, so callers log ``.reason``
    and never ``str(exc)``, ``logger.exception`` or ``exc_info`` -- all three
    format ``__cause__``, which can still hold raw request material.
    """

    def __init__(self, reason: str, message: str = "") -> None:
        super().__init__(message or reason)
        self.reason = reason
        self.message = message or reason


def raw_body_bytes(event: Mapping[str, Any]) -> bytes:
    """The exact request bytes, base64-decoded when the gateway encoded them.

    No JSON round-trip and no re-encode: the digest must cover the bytes the
    handler will actually parse, and any normalisation here would make a
    genuine request fail its own binding.
    """
    body = event.get("body")
    if body is None:
        return b""
    if event.get("isBase64Encoded"):
        if not isinstance(body, str):
            raise IngressRejected("malformed_body", "base64 body must be a string")
        try:
            return base64.b64decode(body, validate=True)
        except Exception as error:
            raise IngressRejected("malformed_body", "body is not valid base64") from error
    if isinstance(body, bytes):
        return body
    if isinstance(body, str):
        return body.encode()
    raise IngressRejected("malformed_body", f"unsupported body type {type(body).__name__}")


def request_method(event: Mapping[str, Any]) -> str:
    context = event.get("requestContext") or {}
    http = context.get("http") if isinstance(context, Mapping) else None
    if isinstance(http, Mapping) and isinstance(http.get("method"), str):
        return http["method"].upper()
    method = event.get("httpMethod")
    return method.upper() if isinstance(method, str) else ""


def normalize_route(path: str) -> str:
    """The one spelling of a path that both sides of the boundary agree on.

    PERCENT-DECODED, because Mangum decodes it. Mangum builds the ASGI
    ``scope["path"]`` by unquoting the event's ``rawPath`` (verified
    empirically: ``/v1/it%40em`` arrives as ``/v1/it@em``), so the general
    API, which sees only the ASGI scope, can never reproduce the raw
    spelling. Binding the raw form here would make every percent-encoded
    path fail its own binding -- and the natural "fix" for that is to stop
    checking the route, which is exactly the replay this field prevents.
    Deciding it in ONE function is what keeps the two sides from drifting.

    Trailing slashes are collapsed for the same reason: ``/v1/grants`` and
    ``/v1/grants/`` reach one router entry, so they must produce one binding.
    """
    from urllib.parse import unquote

    decoded = unquote(path)
    if len(decoded) > 1 and decoded.endswith("/"):
        decoded = decoded.rstrip("/") or "/"
    return decoded


class AmbiguousPath(ValueError):
    """The request path has more than one reading; the boundary refuses it."""


def _has_control(text: str) -> bool:
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in text)


def canonical_path(path: str) -> str:
    """Percent-decode ``path`` exactly once, refusing any path with a second reading.

    The boundary's route matchers and the general API (Mangum decodes once)
    must see one spelling. Refused: a '%' surviving the decode (double
    encoding), an encoded or literal backslash or encoded slash, dot segments,
    and invalid UTF-8.
    """
    from urllib.parse import unquote

    upper = path.upper()
    if _has_control(path):
        raise AmbiguousPath("control character")
    if "%2F" in upper or "%5C" in upper or "\\" in path:
        raise AmbiguousPath("encoded path separator")
    try:
        decoded = unquote(path, errors="strict")
    except UnicodeDecodeError as error:
        raise AmbiguousPath("invalid UTF-8") from error
    if _has_control(decoded):
        raise AmbiguousPath("control character")
    if "%" in decoded:
        raise AmbiguousPath("residual percent sign")
    if "\\" in decoded or any(segment in (".", "..") for segment in decoded.split("/")):
        raise AmbiguousPath("dot segment or backslash")
    return decoded


def canonicalize_event(event: Mapping[str, Any]) -> dict:
    """A copy of ``event`` whose every path field holds the canonical path."""
    out = dict(event)
    raw = event.get("rawPath")
    context = event.get("requestContext")
    http = context.get("http") if isinstance(context, Mapping) else None
    if isinstance(raw, str) and raw:
        out["rawPath"] = canonical_path(raw)
    if isinstance(http, Mapping) and isinstance(http.get("path"), str):
        out["requestContext"] = {**context, "http": {**http, "path": canonical_path(http["path"])}}
    if isinstance(event.get("path"), str):
        out["path"] = canonical_path(event["path"])
    return out


def request_route(event: Mapping[str, Any]) -> str:
    path = event.get("rawPath")
    if not isinstance(path, str) or not path:
        context = event.get("requestContext") or {}
        http = context.get("http") if isinstance(context, Mapping) else None
        path = http.get("path") if isinstance(http, Mapping) else None
    if not isinstance(path, str) or not path:
        path = event.get("path") if isinstance(event.get("path"), str) else ""
    return normalize_route(path)


def request_query(event: Mapping[str, Any]) -> str:
    raw = event.get("rawQueryString")
    return raw if isinstance(raw, str) else ""
