"""One place that decides how a successful SCIM response is serialized.

Every SCIM response body -- resource, ListResponse, or error -- must carry
``Content-Type: application/scim+json`` (RFC 7644 sections 3.1 and 8.1). The
error side already goes through ``errors.scim_error_response``; this is the
success side, so no route has to remember the media type and none can
accidentally answer ``application/json``.

Returning a ``JSONResponse`` explicitly (rather than a plain dict and a
``response_class=``) is what keeps the media type attached to the ONE object
that carries the body, which matters for the 201 path where a ``Location``
header travels with it.
"""

from __future__ import annotations

from fastapi.responses import JSONResponse

from src.api.scim.errors import SCIM_MEDIA_TYPE


def scim_json(document: dict, *, status_code: int = 200, headers: dict | None = None) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=document,
        media_type=SCIM_MEDIA_TYPE,
        headers=headers,
    )
